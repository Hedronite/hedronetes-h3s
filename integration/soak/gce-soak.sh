#!/usr/bin/env bash
# Reusable GCE proof: 3 h3s servers on Postgres 18 TLS verify-full, 2 agents,
# KP-42 idle RSS, three kill -9 leader failovers, and Pod/ConfigMap/Secret churn.
#
# Required environment:
#   PROJECT       GCP project ID (never hardcode)
#   ZONE          GCE zone (for example us-central1-a)
#   RUN_ID        unique lowercase run suffix used on every resource label
#   H3S_BINARY    path to the static musl linux-amd64 h3s binary
# Optional:
#   YOUI_BINARY   path to a verified youki binary (built on first agent if unset)
#   INSTALL_RUNTIME path to integration/install-runtime.sh
#   SOAK_SECONDS  churn duration (default 660 = 11 minutes)
#   QUIET_SECONDS quiet settle duration (default 120 = 2 minutes)
#   IDLE_SECONDS  idle RSS sampling duration (default 60)
#   IMAGE         restricted-v1 test image (default python:3.12-alpine)
#
# Every VM, boot disk and custom firewall rule carries label h3s-soak=$RUN_ID
# and is deleted by the EXIT/INT/TERM trap.
set -euo pipefail
umask 077

: "${PROJECT:?PROJECT is required}"
: "${ZONE:?ZONE is required}"
: "${RUN_ID:?RUN_ID is required}"
: "${H3S_BINARY:?H3S_BINARY is required}"

H3S_BINARY="$(cd "$(dirname "$H3S_BINARY")" && pwd)/$(basename "$H3S_BINARY")"
[[ -f "$H3S_BINARY" ]] || { echo "H3S_BINARY not found: $H3S_BINARY" >&2; exit 1; }
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_RUNTIME="${INSTALL_RUNTIME:-$SCRIPT_DIR/../install-runtime.sh}"
[[ -f "$INSTALL_RUNTIME" ]] || { echo "install-runtime.sh not found: $INSTALL_RUNTIME" >&2; exit 1; }
YOUI_BINARY="${YOUI_BINARY:-}"
SOAK_SECONDS="${SOAK_SECONDS:-660}"
QUIET_SECONDS="${QUIET_SECONDS:-120}"
IDLE_SECONDS="${IDLE_SECONDS:-60}"
IMAGE="${IMAGE:-python:3.12-alpine}"

PREFIX="h3s-soak-$RUN_ID"
PG="$PREFIX-pg"
S1="$PREFIX-s1"
S2="$PREFIX-s2"
S3="$PREFIX-s3"
A1="$PREFIX-a1"
A2="$PREFIX-a2"
LABEL="h3s-soak=$RUN_ID"
TAG="$PREFIX"
FW="$PREFIX-internal"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/h3s-gce-soak.XXXXXX")"
ADMIN_KUBECONFIG="$WORK/admin.kubeconfig"

cleanup() {
  set +e
  gcloud compute instances delete "$A1" "$A2" "$S1" "$S2" "$S3" "$PG" \
    --zone "$ZONE" --project "$PROJECT" --quiet >/dev/null 2>&1
  gcloud compute firewall-rules delete "$FW" --project "$PROJECT" --quiet >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

log() { printf '%s\n' "$*"; }
gssh() {
  local vm="$1"
  shift
  gcloud compute ssh "$vm" --zone "$ZONE" --project "$PROJECT" --quiet --command "$*"
}
gscp() {
  local src="$1" vm="$2" dst="$3"
  gcloud compute scp "$src" "$vm:$dst" --zone "$ZONE" --project "$PROJECT" --quiet >/dev/null
}
gscp_down() {
  local vm="$1" src="$2" dst="$3"
  gcloud compute scp "$vm:$src" "$dst" --zone "$ZONE" --project "$PROJECT" --quiet >/dev/null
}
internal_ip() {
  gcloud compute instances describe "$1" --zone "$ZONE" --project "$PROJECT" \
    --format='value(networkInterfaces[0].networkIP)'
}
SSH_KEY="${HOME}/.ssh/google_compute_engine"
REMOTE_USER="${REMOTE_USER:-$(id -un)}"
ip_for_vm() {
  case "$1" in
    "$PG") printf '%s\n' "$PG_IP" ;;
    "$S1") printf '%s\n' "$S1_IP" ;;
    "$S2") printf '%s\n' "$S2_IP" ;;
    "$S3") printf '%s\n' "$S3_IP" ;;
    "$A1") printf '%s\n' "$A1_IP" ;;
    "$A2") printf '%s\n' "$A2_IP" ;;
  esac
}
relay_run() {
  local vm="$1" cmd="$2" ip
  ip="$(ip_for_vm "$vm")"
  gssh "$S1" "ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/gkey $REMOTE_USER@$ip '$cmd'"
}
run_on_vm() {
  local vm="$1" cmd="$2"
  if [[ "$vm" == "$S2" || "$vm" == "$S3" ]]; then
    relay_run "$vm" "$cmd"
  else
    gssh "$vm" "$cmd"
  fi
}
relay_scp() {
  local vm="$1" src="$2" dst="$3" ip base
  ip="$(ip_for_vm "$vm")"
  base="relay-$(basename "$src")-$(date +%s%N)"
  gscp "$src" "$S1" "/tmp/$base"
  gssh "$S1" "scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/gkey /tmp/$base $REMOTE_USER@$ip:$dst"
}
relay_scp_down() {
  local vm="$1" src="$2" dst="$3" ip base
  ip="$(ip_for_vm "$vm")"
  base="down-$(basename "$src")-$(date +%s%N)"
  gssh "$S1" "scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i /tmp/gkey $REMOTE_USER@$ip:$src /tmp/$base"
  gscp_down "$S1" "/tmp/$base" "$dst"
}
fetch_file() {
  local vm="$1" src="$2" dst="$3"
  if [[ "$vm" == "$S2" || "$vm" == "$S3" ]]; then
    relay_scp_down "$vm" "$src" "$dst"
  else
    gscp_down "$vm" "$src" "$dst"
  fi
}
wait_relay_ssh() {
  local vm="$1" out
  for _ in $(seq 1 90); do
    if out="$(relay_run "$vm" true 2>&1)"; then
      return 0
    fi
    sleep 2
  done
  echo "relay SSH did not become ready on $vm: $out" >&2
  return 1
}
wait_ssh() {
  local vm="$1"
  for _ in $(seq 1 90); do
    if gssh "$vm" true >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "SSH did not become ready on $vm" >&2
  return 1
}
wait_readyz() {
  local ip="$1"
  for _ in $(seq 1 90); do
    if gssh "$S1" "curl -fsS --max-time 2 http://$ip:6444/readyz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "readyz did not become ready on $ip" >&2
  return 1
}
wait_leader() {
  for _ in $(seq 1 60); do
    local holder
    holder="$(kctl "get lease h3s-controller-leader -n kube-system -o jsonpath='{.spec.holderIdentity}'" 2>/dev/null || true)"
    if [[ -n "$holder" ]]; then
      printf '%s\n' "$holder"
      return 0
    fi
    sleep 1
  done
  echo "leader lease was not acquired" >&2
  return 1
}
kctl() {
  local server="${KCTL_SERVER:-}"
  local extra=""
  if [[ -n "$server" ]]; then
    extra="--server https://$server:6443"
  fi
  gssh "$S1" "kubectl --kubeconfig /tmp/admin.kubeconfig $extra --request-timeout=15s $*"
}
run_kubectl() {
  local vm="$1" args="$2"
  run_on_vm "$vm" "kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=15s $args"
}
kctl_any() {
  local args="$*" vm out
  for vm in "$S1" "$S2" "$S3"; do
    if out="$(run_kubectl "$vm" "$args" 2>/dev/null)"; then
      printf '%s\n' "$out"
      return 0
    fi
  done
  return 1
}

if [[ -z "$YOUI_BINARY" ]]; then
  log "YOUI_BINARY unset: building youki v0.7.0 on $A1 after provisioning"
fi

log "=== PROVISION ($RUN_ID) ==="
gcloud compute firewall-rules create "$FW" --project "$PROJECT" --network default \
  --direction INGRESS --action ALLOW --rules tcp:6443,tcp:5432,tcp:10250 \
  --source-tags "$TAG" --target-tags "$TAG" --description "h3s-soak=$RUN_ID" --quiet >/dev/null

create_vm() {
  local name="$1" machine="$2" disk="$3" address="${4:-external}" addr_arg=""
  if [[ "$address" == "none" ]]; then addr_arg="--no-address"; fi
  gcloud compute instances create "$name" --zone "$ZONE" --project "$PROJECT" \
    --machine-type "$machine" --image-family ubuntu-2404-lts-amd64 \
    --image-project ubuntu-os-cloud --boot-disk-size "$disk" --boot-disk-type pd-standard \
    --labels "$LABEL" --tags "$TAG" --quiet $addr_arg >/dev/null
}
# Four external addresses stay within the default regional IN_USE_ADDRESSES quota;
# the two extra servers are reached through S1 over the internal network.
create_vm "$PG" e2-medium 20GB external
create_vm "$S1" e2-medium 20GB external
create_vm "$S2" e2-medium 20GB none
create_vm "$S3" e2-medium 20GB none
create_vm "$A1" e2-medium 30GB external
create_vm "$A2" e2-medium 30GB external
PG_IP="$(internal_ip "$PG")"
S1_IP="$(internal_ip "$S1")"
S2_IP="$(internal_ip "$S2")"
S3_IP="$(internal_ip "$S3")"
A1_IP="$(internal_ip "$A1")"
A2_IP="$(internal_ip "$A2")"

for vm in "$PG" "$S1" "$A1" "$A2"; do
  wait_ssh "$vm"
done
gscp "$SSH_KEY" "$S1" /tmp/gkey
gssh "$S1" 'chmod 600 /tmp/gkey'
for vm in "$S2" "$S3"; do
  wait_relay_ssh "$vm"
done
TLS_SANS="$S1_IP,$S2_IP,$S3_IP"
log "VMs ready: pg=$PG_IP servers=$S1_IP,$S2_IP,$S3_IP agents=$A1_IP,$A2_IP"

log "=== BASE PACKAGES ==="
for vm in "$PG" "$S1" "$A1" "$A2"; do
  gssh "$vm" 'set -euo pipefail; sudo apt-get update -y >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates openssl openssh-client >/dev/null 2>&1'
done

log "=== POSTGRES 18 TLS ==="
mkdir -p "$WORK/certs"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/certs/pg-ca.key" \
  -out "$WORK/certs/pg-ca.crt" -days 2 -sha256 -subj "/CN=h3s-soak-pg-ca" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$WORK/certs/pg-server.key" \
  -out "$WORK/certs/pg-server.csr" -subj "/CN=$PG_IP" >/dev/null 2>&1
cat > "$WORK/certs/pg-server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$PG_IP
authorityKeyIdentifier=keyid,issuer
subjectKeyIdentifier=hash
EOF
openssl x509 -req -in "$WORK/certs/pg-server.csr" -CA "$WORK/certs/pg-ca.crt" \
  -CAkey "$WORK/certs/pg-ca.key" -CAcreateserial -out "$WORK/certs/pg-server.crt" \
  -days 2 -sha256 -extfile "$WORK/certs/pg-server.ext" >/dev/null 2>&1
chmod 600 "$WORK/certs/pg-ca.key" "$WORK/certs/pg-server.key"
gscp "$WORK/certs/pg-ca.crt" "$PG" /tmp/pg-ca.crt
gscp "$WORK/certs/pg-server.crt" "$PG" /tmp/pg-server.crt
gscp "$WORK/certs/pg-server.key" "$PG" /tmp/pg-server.key
gscp "$WORK/certs/pg-ca.crt" "$S1" /tmp/pg-ca.crt
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$WORK/certs/pg-ca.crt" /tmp/pg-ca.crt
done
cat > "$WORK/setup_pg.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sudo install -d -m 0755 /usr/share/postgresql-common/pgdg
sudo curl -fsSL -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc https://www.postgresql.org/media/keys/ACCC4CF8.asc
echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt noble-pgdg main" | sudo tee /etc/apt/sources.list.d/pgdg.list >/dev/null
sudo apt-get update -y >/dev/null 2>&1
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql-18 >/dev/null 2>&1
sudo install -d -m 0700 /etc/postgresql/h3s
sudo install -m 0644 /tmp/pg-server.crt /etc/postgresql/h3s/server.crt
sudo install -m 0600 /tmp/pg-server.key /etc/postgresql/h3s/server.key
sudo install -m 0644 /tmp/pg-ca.crt /etc/postgresql/h3s/pg-ca.crt
sudo chown -R postgres:postgres /etc/postgresql/h3s
sudo tee /etc/postgresql/18/main/pg_hba.conf >/dev/null <<'HBA'
local all all trust
host all all 0.0.0.0/0 trust
HBA
sudo tee -a /etc/postgresql/18/main/postgresql.conf >/dev/null <<CONF
listen_addresses = '*'
port = 5432
ssl = on
ssl_cert_file = '/etc/postgresql/h3s/server.crt'
ssl_key_file = '/etc/postgresql/h3s/server.key'
ssl_ca_file = '/etc/postgresql/h3s/pg-ca.crt'
CONF
sudo systemctl restart postgresql
for _ in $(seq 1 30); do
  if sudo -u postgres psql -Atc 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
sudo -u postgres psql -Atc "SELECT version()"
sudo -u postgres psql -v ON_ERROR_STOP=1 -c 'CREATE DATABASE h3s;' >/dev/null
sudo -u postgres psql "host=PG_IP_PLACEHOLDER port=5432 user=postgres dbname=postgres sslmode=verify-full sslrootcert=/etc/postgresql/h3s/pg-ca.crt" \
  -Atc "SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid();"
EOF
sed -i.bak "s/PG_IP_PLACEHOLDER/$PG_IP/g" "$WORK/setup_pg.sh"
gscp "$WORK/setup_pg.sh" "$PG" /tmp/setup_pg.sh
gssh "$PG" 'bash /tmp/setup_pg.sh'

log "=== SHARED TOKEN + CA SEED ==="
TOKEN="$(openssl rand -hex 32)"
printf '%s' "$TOKEN" > "$WORK/node-token"
chmod 600 "$WORK/node-token"
for vm in "$S1" "$A1" "$A2"; do
  gscp "$WORK/node-token" "$vm" /tmp/node-token
done
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$WORK/node-token" /tmp/node-token
done
unset TOKEN

log "=== STATIC H3S BINARY + TOOLS ==="
for vm in "$S1" "$A1" "$A2"; do
  gscp "$H3S_BINARY" "$vm" /tmp/h3s
done
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$H3S_BINARY" /tmp/h3s
done
gscp "$INSTALL_RUNTIME" "$A1" /tmp/install-runtime.sh
gscp "$INSTALL_RUNTIME" "$A2" /tmp/install-runtime.sh
cat > "$WORK/install_h3s.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sudo install -m 0755 /tmp/h3s /usr/local/bin/h3s
h3s --version
EOF
gscp "$WORK/install_h3s.sh" "$S1" /tmp/install_h3s.sh
gssh "$S1" 'bash /tmp/install_h3s.sh'
log "artifact sha256: $(shasum -a 256 "$H3S_BINARY" | awk '{print $1}')"
gssh "$S1" 'file /usr/local/bin/h3s; ldd /usr/local/bin/h3s 2>&1 || true'
for vm in "$A1" "$A2"; do
  gscp "$WORK/install_h3s.sh" "$vm" /tmp/install_h3s.sh
  gssh "$vm" 'bash /tmp/install_h3s.sh' >/dev/null
done
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$WORK/install_h3s.sh" /tmp/install_h3s.sh
  relay_run "$vm" "bash /tmp/install_h3s.sh" >/dev/null
done

log "=== SERVER UNITS + SHARED PKI BOOTSTRAP ==="
cat > "$WORK/setup_server.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
bind_ip="$1"; tls_sans="$2"; pg_ip="$3"
sudo install -d -m 0700 /etc/hedronetes /var/lib/hedronetes
sudo install -m 0600 /tmp/pg-ca.crt /etc/hedronetes/pg-ca.crt
sudo install -m 0600 /tmp/node-token /etc/hedronetes/node-token
sudo tee /etc/systemd/system/h3s-server.service >/dev/null <<UNIT
[Unit]
Description=h3s server on Postgres 18 TLS
After=network.target
[Service]
Type=simple
ExecStart=/usr/local/bin/h3s server --store=postgres --datastore-endpoint "postgres://postgres@${pg_ip}:5432/h3s?sslmode=verify-full" --datastore-ca-file /etc/hedronetes/pg-ca.crt --data-dir /var/lib/hedronetes --pki-dir /var/lib/hedronetes/pki --token-file /etc/hedronetes/node-token --tls-san "$tls_sans" --max-nodes 64 --disable-agent --bind-address "$bind_ip" --https-listen-port 6443 --observability-port 6444 --write-kubeconfig /var/lib/hedronetes/kubeconfig --log-format text
Restart=on-failure
RestartSec=1
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
EOF
cat > "$WORK/extract_pki.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sudo tar -C /var/lib/hedronetes -xzf /tmp/pki.tgz
sudo chown -R root:root /var/lib/hedronetes/pki
EOF
gscp "$WORK/setup_server.sh" "$S1" /tmp/setup_server.sh
gssh "$S1" "bash /tmp/setup_server.sh '$S1_IP' '$TLS_SANS' '$PG_IP'"
for vm_ip in "$S2:$S2_IP" "$S3:$S3_IP"; do
  vm="${vm_ip%%:*}"; ip="${vm_ip##*:}"
  relay_scp "$vm" "$WORK/setup_server.sh" /tmp/setup_server.sh
  relay_run "$vm" "bash /tmp/setup_server.sh $ip $TLS_SANS $PG_IP"
done
gssh "$S1" 'sudo systemctl enable --now h3s-server.service'
wait_readyz "$S1_IP"
gssh "$S1" 'sudo systemctl stop h3s-server.service'
gssh "$S1" 'sudo tar -C /var/lib/hedronetes -czf - pki' > "$WORK/pki.tgz"
gssh "$S1" 'sudo cat /var/lib/hedronetes/pki/ca.crt' > "$WORK/ca.crt"
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$WORK/pki.tgz" /tmp/pki.tgz
  relay_scp "$vm" "$WORK/extract_pki.sh" /tmp/extract_pki.sh
  relay_run "$vm" "bash /tmp/extract_pki.sh"
done
for vm in "$A1" "$A2"; do
  gscp "$WORK/ca.crt" "$vm" /tmp/ca.crt
  gssh "$vm" 'sudo install -d -m 0700 /etc/hedronetes; sudo install -m 0600 /tmp/ca.crt /etc/hedronetes/ca.crt; sudo install -m 0600 /tmp/node-token /etc/hedronetes/node-token'
done
gssh "$S1" 'sudo systemctl enable --now h3s-server.service'
for vm in "$S2" "$S3"; do
  relay_run "$vm" "sudo systemctl enable --now h3s-server.service"
done
for ip in "$S1_IP" "$S2_IP" "$S3_IP"; do
  wait_readyz "$ip"
done
for vm in "$S1" "$S2" "$S3"; do
  run_on_vm "$vm" "sudo install -m 0600 -o $REMOTE_USER /var/lib/hedronetes/kubeconfig /tmp/admin.kubeconfig"
done
gscp_down "$S1" /tmp/admin.kubeconfig "$ADMIN_KUBECONFIG"
gssh "$S1" 'curl -fsSL -o /tmp/kubectl https://dl.k8s.io/release/v1.34.0/bin/linux/amd64/kubectl && sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl'
gscp_down "$S1" /tmp/kubectl "$WORK/kubectl"
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$WORK/kubectl" /tmp/kubectl
  relay_run "$vm" "sudo install -m 0755 /tmp/kubectl /usr/local/bin/kubectl"
done
log "--- pg_stat_ssl for h3s connections ---"
cat > "$WORK/pg_stat_ssl.sh" <<'PSQL'
#!/usr/bin/env bash
set -euo pipefail
sudo -u postgres psql -P pager=off -c "SELECT a.client_addr, a.application_name, s.ssl, s.version FROM pg_stat_activity a JOIN pg_stat_ssl s USING (pid) WHERE a.datname = 'h3s' ORDER BY a.client_addr;"
PSQL
gscp "$WORK/pg_stat_ssl.sh" "$PG" /tmp/pg_stat_ssl.sh
gssh "$PG" 'bash /tmp/pg_stat_ssl.sh'
log "--- three-server readiness ---"
for ip in "$S1_IP" "$S2_IP" "$S3_IP"; do
  log "server $ip readyz=$(gssh "$S1" "curl -fsS --max-time 2 http://$ip:6444/readyz" 2>/dev/null || true)"
done

log "=== AGENT RUNTIME + JOIN ==="
if [[ -z "$YOUI_BINARY" ]]; then
  cat > "$WORK/build_youki.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y build-essential git cargo rustc libseccomp-dev libelf-dev zlib1g-dev pkg-config cmake >/dev/null 2>&1
if ! cargo --version | awk '{split($2,a,"."); exit !(a[1] > 1 || (a[1] == 1 && a[2] >= 85))}'; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null 2>&1
  . "$HOME/.cargo/env"
fi
rm -rf /tmp/youki-src
git clone --depth 1 --branch v0.7.0 https://github.com/youki-dev/youki.git /tmp/youki-src >/dev/null 2>&1
cd /tmp/youki-src
cargo build --release --locked -p youki --features v2,systemd,seccomp,cgroupsv2_devices >/dev/null 2>&1
./target/release/youki --version
./target/release/youki features
EOF
  gscp "$WORK/build_youki.sh" "$A1" /tmp/build_youki.sh
  gssh "$A1" 'bash /tmp/build_youki.sh'
  gscp_down "$A1" /tmp/youki-src/target/release/youki "$WORK/youki"
  YOUI_BINARY="$WORK/youki"
fi
for vm in "$A1" "$A2"; do
  gscp "$YOUI_BINARY" "$vm" /tmp/youki-bin
  cat > "$WORK/setup_agent.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
node_name="$1"; node_ip="$2"; servers="$3"
sudo apt-get update -y >/dev/null 2>&1
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y libseccomp2 >/dev/null 2>&1
sudo install -d -m 0700 /etc/hedronetes /var/lib/hedronetes /var/lib/hedronetes/containerd /var/lib/hedronetes/cni/net.d /var/lib/hedronetes/cni/ipam /run/hedronetes/containerd
chmod 0755 /tmp/youki-bin /tmp/install-runtime.sh
if ! sudo /tmp/install-runtime.sh --youki-path /tmp/youki-bin >/tmp/install-runtime.log 2>&1; then
  cat /tmp/install-runtime.log >&2
  exit 1
fi
BIN=/opt/hedronetes/runtime/containerd-2.3.5-cni-1.9.1-flannel-1.9.1-flannel3/bin
sudo tee /var/lib/hedronetes/containerd/config.toml >/dev/null <<CONF
version = 4
root = "/var/lib/hedronetes/containerd/root"
state = "/run/hedronetes/containerd/state"
imports = []
[plugins."io.containerd.server.v1.grpc"]
  address = "/run/hedronetes/containerd/containerd.sock"
  uid = 0
  gid = 0
[plugins."io.containerd.server.v1.ttrpc"]
  address = "/run/hedronetes/containerd/containerd.sock.ttrpc"
  uid = 0
  gid = 0
[plugins."io.containerd.server.v1.grpc-tcp"]
  address = ""
[plugins."io.containerd.internal.v1.opt"]
  path = "/var/lib/hedronetes/containerd/opt"
[plugins."io.containerd.nri.v1.nri"]
  disable = true
[plugins."io.containerd.grpc.v1.cri"]
  disable_tcp_service = true
  stream_server_address = "127.0.0.1"
  stream_server_port = "0"
[plugins."io.containerd.cri.v1.images"]
  snapshotter = "overlayfs"
  [plugins."io.containerd.cri.v1.images".pinned_images]
    sandbox = "registry.k8s.io/pause@sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4"
[plugins."io.containerd.cri.v1.runtime"]
  cdi_spec_dirs = []
  netns_mounts_under_state_dir = true
  unset_seccomp_profile = "runtime/default"
  [plugins."io.containerd.cri.v1.runtime".containerd]
    default_runtime_name = "youki"
    [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.youki]
      runtime_type = "io.containerd.runc.v2"
      [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.youki.options]
        BinaryName = "$BIN/youki"
        SystemdCgroup = true
        Root = "/run/hedronetes/youki"
  [plugins."io.containerd.cri.v1.runtime".cni]
    bin_dirs = ["$BIN"]
    conf_dir = "/var/lib/hedronetes/cni/net.d"
    max_conf_num = 1
CONF
sudo tee /var/lib/hedronetes/cni/net.d/10-h3s-runtime.conflist >/dev/null <<CNI
{
  "cniVersion": "1.1.0",
  "name": "h3s-runtime",
  "plugins": [{
    "type": "bridge",
    "bridge": "h3s-test0",
    "isGateway": true,
    "ipMasq": false,
    "ipam": {
      "type": "host-local",
      "dataDir": "/var/lib/hedronetes/cni/ipam",
      "ranges": [[{"subnet": "10.42.2.0/24"}]],
      "routes": [{"dst": "0.0.0.0/0"}]
    }
  }]
}
CNI
sudo tee /etc/systemd/system/h3s-containerd.service >/dev/null <<UNIT
[Unit]
Description=Hedronetes containerd with youki
After=network.target
[Service]
Type=simple
ExecStart=$BIN/containerd --config /var/lib/hedronetes/containerd/config.toml
Environment=PATH=$BIN:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Restart=on-failure
RestartSec=2
Delegate=yes
KillMode=process
LimitNOFILE=1048576
TasksMax=infinity
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now h3s-containerd.service
for _ in $(seq 1 30); do
  if sudo test -S /run/hedronetes/containerd/containerd.sock; then break; fi
  sleep 1
done
sudo $BIN/ctr --address /run/hedronetes/containerd/containerd.sock version
sudo $BIN/ctr --address /run/hedronetes/containerd/containerd.sock images pull docker.io/library/python:3.12-alpine >/tmp/prepull.log 2>&1 || true
sudo tee /etc/systemd/system/h3s-agent.service >/dev/null <<UNIT
[Unit]
Description=h3s agent
After=network.target h3s-containerd.service
[Service]
Type=simple
ExecStart=/usr/local/bin/h3s agent --server "$servers" --server-ca-file /etc/hedronetes/ca.crt --token-file /etc/hedronetes/node-token --node-name "$node_name" --node-ip "$node_ip" --container-runtime-endpoint unix:///run/hedronetes/containerd/containerd.sock --data-dir /var/lib/hedronetes --log-format text
Restart=on-failure
RestartSec=2
StandardOutput=journal
StandardError=journal
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now h3s-agent.service
EOF
  gscp "$WORK/setup_agent.sh" "$vm" /tmp/setup_agent.sh
done
SERVERS="https://$S1_IP:6443,https://$S2_IP:6443,https://$S3_IP:6443"
gssh "$A1" "bash /tmp/setup_agent.sh '$A1' '$A1_IP' '$SERVERS'"
gssh "$A2" "bash /tmp/setup_agent.sh '$A2' '$A2_IP' '$SERVERS'"
log "--- nodes after join ---"
cat > "$WORK/wait_nodes.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
for _ in \$(seq 1 90); do
  ok=0
  for node in $A1 $A2; do
    st=\$(kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=10s get node "\$node" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
    if [[ "\$st" == "True" ]]; then ok=\$((ok + 1)); fi
  done
  if [[ \$ok -eq 2 ]]; then exit 0; fi
  sleep 2
done
exit 1
EOF
gscp "$WORK/wait_nodes.sh" "$S1" /tmp/wait_nodes.sh
gssh "$S1" 'bash /tmp/wait_nodes.sh'
kctl "get nodes -o wide" || true
log "--- proxy healthz on all three servers ---"
for ip in "$S1_IP" "$S2_IP" "$S3_IP"; do
  out="$(KCTL_SERVER="$ip" kctl "get --raw /api/v1/nodes/$A1/proxy/healthz" 2>/dev/null || true)"
  log "server $ip proxy/healthz=$out"
done
wait_leader >/dev/null

# RSS sampler scripts copied to every h3s VM.
cat > "$WORK/rss.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
unit="$1"; out="$2"; seconds="$3"
: > "$out"
end=$(( $(date +%s) + seconds ))
while [[ "$(date +%s)" -le "$end" ]]; do
  pid="$(systemctl show -p MainPID --value "$unit")"
  if [[ -n "$pid" && "$pid" -gt 0 && -r "/proc/$pid/status" ]]; then
    rss="$(sudo awk '/^VmRSS:/{print $2}' "/proc/$pid/status")"
    hwm="$(sudo awk '/^VmHWM:/{print $2}' "/proc/$pid/status")"
    pss="$(sudo awk '/^Pss:/{print $2}' "/proc/$pid/smaps_rollup")"
    echo "$(date +%s),$pid,${rss:-0},${hwm:-0},${pss:-0}" >> "$out"
  fi
  sleep 10
done
EOF
cat > "$WORK/start_rss.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
nohup bash /tmp/rss.sh "$1" "$2" "$3" >/tmp/rss-start.log 2>&1 < /dev/null &
EOF
launch_rss() {
  local vm="$1" unit="$2" out="$3" seconds="$4"
  run_on_vm "$vm" "bash /tmp/start_rss.sh $unit $out $seconds"
}
for vm in "$S1" "$A1" "$A2"; do
  gscp "$WORK/rss.sh" "$vm" /tmp/rss.sh
  gscp "$WORK/start_rss.sh" "$vm" /tmp/start_rss.sh
done
for vm in "$S2" "$S3"; do
  relay_scp "$vm" "$WORK/rss.sh" /tmp/rss.sh
  relay_scp "$vm" "$WORK/start_rss.sh" /tmp/start_rss.sh
done

log "=== KP-42 IDLE RSS (${IDLE_SECONDS}s, 10s interval) ==="
for vm in "$S1" "$S2" "$S3"; do
  launch_rss "$vm" h3s-server /tmp/rss-idle.csv "$IDLE_SECONDS"
done
for vm in "$A1" "$A2"; do
  launch_rss "$vm" h3s-agent /tmp/rss-idle.csv "$IDLE_SECONDS"
done
sleep $((IDLE_SECONDS + 2))
for vm in "$S1" "$S2" "$S3" "$A1" "$A2"; do
  fetch_file "$vm" /tmp/rss-idle.csv "$WORK/rss-idle-$vm.csv"
done
python3 - "$WORK" "$S1" "$S2" "$S3" "$A1" "$A2" <<'PY'
import csv, statistics, sys
work = sys.argv[1]
for vm in sys.argv[2:]:
    rows = list(csv.reader(open(f"{work}/rss-idle-{vm}.csv")))
    rss = [int(r[2]) for r in rows if len(r) >= 5]
    hwm = [int(r[3]) for r in rows if len(r) >= 5]
    pss = [int(r[4]) for r in rows if len(r) >= 5]
    print(f"{vm}: samples={len(rows)} VmRSS_median_kb={int(statistics.median(rss))} VmRSS_peak_kb={max(rss)} VmHWM_peak_kb={max(hwm)} Pss_median_kb={int(statistics.median(pss))} Pss_peak_kb={max(pss)}")
servers = []
agents = []
for vm in sys.argv[2:]:
    rows = list(csv.reader(open(f"{work}/rss-idle-{vm}.csv")))
    rss = [int(r[2]) for r in rows if len(r) >= 5]
    if vm.endswith(("-s1", "-s2", "-s3")):
        servers.append(statistics.median(rss))
    else:
        agents.append(statistics.median(rss))
sum_kb = statistics.median(servers) + statistics.median(agents)
print(f"single-node server+agent median sum: {int(sum_kb)} KiB = {sum_kb/1024:.1f} MiB (target <= 250 MiB)")
PY

log "=== LEADER FAILOVER (3 x kill -9) ==="
cat > "$WORK/watch_leader.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
old="$1"; out="$2"
while true; do
  cur="$(kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=5s -n kube-system get lease h3s-controller-leader -o jsonpath='{.spec.holderIdentity}' 2>/dev/null || true)"
  if [[ -n "$cur" && "$cur" != "$old" ]]; then
    echo "$(date +%s%3N) $cur" > "$out"
    break
  fi
  sleep 0.1
done
EOF
cat > "$WORK/start_watch.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
nohup bash /tmp/watch_leader.sh "$1" "$2" >/tmp/watch-start.log 2>&1 < /dev/null &
EOF
cat > "$WORK/kill_leader.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "kill_epoch_ms=$(date +%s%3N)"
pid="$(systemctl show -p MainPID --value h3s-server)"
echo "killing_pid=$pid"
sudo kill -9 "$pid"
EOF
for vm in "$S1" "$S2" "$S3"; do
  if [[ "$vm" == "$S2" || "$vm" == "$S3" ]]; then
    relay_scp "$vm" "$WORK/watch_leader.sh" /tmp/watch_leader.sh
    relay_scp "$vm" "$WORK/start_watch.sh" /tmp/start_watch.sh
    relay_scp "$vm" "$WORK/kill_leader.sh" /tmp/kill_leader.sh
  else
    gscp "$WORK/watch_leader.sh" "$vm" /tmp/watch_leader.sh
    gscp "$WORK/start_watch.sh" "$vm" /tmp/start_watch.sh
    gscp "$WORK/kill_leader.sh" "$vm" /tmp/kill_leader.sh
  fi
done
H1="$(run_on_vm "$S1" hostname)"
H2="$(run_on_vm "$S2" hostname)"
H3="$(run_on_vm "$S3" hostname)"
vm_for_holder() {
  local holder="$1"
  if [[ "$holder" == "$H1"-* ]]; then printf '%s\n' "$S1"; return; fi
  if [[ "$holder" == "$H2"-* ]]; then printf '%s\n' "$S2"; return; fi
  if [[ "$holder" == "$H3"-* ]]; then printf '%s\n' "$S3"; return; fi
  echo "unknown holder $holder" >&2; return 1
}
for cycle in 1 2 3; do
  holder="$(wait_leader)"
  leader_vm="$(vm_for_holder "$holder")"
  before_trans="$(kctl_any 'get lease h3s-controller-leader -n kube-system -o jsonpath="{.spec.leaseTransitions}"')"
  if [[ "$leader_vm" == "$S1" ]]; then watcher_vm="$S2"; else watcher_vm="$S1"; fi
  run_on_vm "$watcher_vm" "bash /tmp/start_watch.sh $holder /tmp/failover-$cycle.out"
  sleep 0.3
  kill_out="$(run_on_vm "$leader_vm" "bash /tmp/kill_leader.sh")"
  echo "$kill_out"
  for _ in $(seq 1 120); do
    if run_on_vm "$watcher_vm" "test -s /tmp/failover-$cycle.out" >/dev/null 2>&1; then break; fi
    sleep 0.5
  done
  fetch_file "$watcher_vm" "/tmp/failover-$cycle.out" "$WORK/failover-$cycle.out"
  read -r takeover_epoch new_holder < "$WORK/failover-$cycle.out"
  kill_epoch="$(printf '%s\n' "$kill_out" | sed -n 's/^kill_epoch_ms=//p')"
  takeover_ms=$((takeover_epoch - kill_epoch))
  after_trans="$(kctl_any 'get lease h3s-controller-leader -n kube-system -o jsonpath="{.spec.leaseTransitions}"')"
  new_vm="$(vm_for_holder "$new_holder")"
  old_ip="$(ip_for_vm "$leader_vm")"
  for _ in $(seq 1 90); do
    if gssh "$S1" "curl -fsS --max-time 2 http://$old_ip:6444/readyz" >/dev/null 2>&1; then break; fi
    sleep 1
  done
  log "cycle=$cycle killed_vm=$leader_vm old_holder=$holder new_holder=$new_holder takeover_ms=$takeover_ms leaseTransitions=$before_trans->$after_trans"
  for ip in "$S1_IP" "$S2_IP" "$S3_IP"; do
    log "  readyz $ip=$(gssh "$S1" "curl -fsS --max-time 2 http://$ip:6444/readyz" 2>/dev/null || true)"
  done
  proxy="$(run_on_vm "$new_vm" "kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=15s get --raw /api/v1/nodes/$A1/proxy/healthz" 2>/dev/null || true)"
  log "  surviving proxy/healthz via $new_vm=$proxy"
  log "  old leader follower rejoin: $(run_on_vm "$leader_vm" "systemctl is-active h3s-server.service") readyz=$(gssh "$S1" "curl -fsS --max-time 2 http://$old_ip:6444/readyz" 2>/dev/null || true)"
done

log "=== CHURN + STEADY SOAK (${SOAK_SECONDS}s churn, ${QUIET_SECONDS}s quiet) ==="
cat > "$WORK/churn_worker.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
seconds="$1"; node_name="$2"; logfile="$3"; image="$4"
: > "$logfile"
end=$(( $(date +%s) + seconds ))
i=0
while [[ "$(date +%s)" -lt "$end" ]]; do
  i=$((i + 1))
  name="soak-${node_name}-${i}-$(date +%s%3N)"
  t0="$(date +%s%3N)"
  if cat <<POD | kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=20s create -f - >/dev/null 2>&1
apiVersion: v1
kind: ConfigMap
metadata:
  name: $name
  namespace: default
data:
  message: "cm-$i"
---
apiVersion: v1
kind: Secret
metadata:
  name: $name
  namespace: default
type: Opaque
stringData:
  password: "secret-$i"
---
apiVersion: v1
kind: Pod
metadata:
  name: $name
  namespace: default
spec:
  nodeSelector:
    kubernetes.io/hostname: $node_name
  enableServiceLinks: false
  dnsPolicy: Default
  automountServiceAccountToken: true
  restartPolicy: Never
  securityContext:
    runAsNonRoot: true
    runAsUser: 65534
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $image
      command: ["sh", "-c"]
      args: ["cat /etc/config/message; cat /etc/secret/password; sleep 300"]
      securityContext:
        allowPrivilegeEscalation: false
        capabilities:
          drop: ["ALL"]
        seccompProfile:
          type: RuntimeDefault
      volumeMounts:
        - name: config
          mountPath: /etc/config
          readOnly: true
        - name: secret
          mountPath: /etc/secret
          readOnly: true
  volumes:
    - name: config
      configMap:
        name: $name
    - name: secret
      secret:
        secretName: $name
POD
  then
    ready=false
    while [[ "$(date +%s%3N)" -lt $((t0 + 30000)) ]]; do
      state="$(kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=10s -n default get pod "$name" -o jsonpath='{.status.containerStatuses[0].ready}' 2>/dev/null || true)"
      if [[ "$state" == "true" ]]; then ready=true; break; fi
      sleep 0.1
    done
    t1="$(date +%s%3N)"
    if [[ "$ready" == "true" ]]; then
      echo "ok,$((t1 - t0))" >> "$logfile"
    else
      echo "error,$((t1 - t0)),not_ready" >> "$logfile"
    fi
  else
    t1="$(date +%s%3N)"
    echo "error,$((t1 - t0)),apply_failed" >> "$logfile"
  fi
  kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=10s -n default delete pod "$name" --force --grace-period=0 --wait=false >/dev/null 2>&1 || true
  kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=10s -n default delete configmap "$name" --ignore-not-found >/dev/null 2>&1 || true
  kubectl --kubeconfig /tmp/admin.kubeconfig --request-timeout=10s -n default delete secret "$name" --ignore-not-found >/dev/null 2>&1 || true
done
EOF
gscp "$WORK/churn_worker.sh" "$S1" /tmp/churn_worker.sh
RSS_DURATION=$((SOAK_SECONDS + QUIET_SECONDS + 15))
for vm in "$S1" "$S2" "$S3"; do
  launch_rss "$vm" h3s-server /tmp/rss-soak.csv "$RSS_DURATION"
done
for vm in "$A1" "$A2"; do
  launch_rss "$vm" h3s-agent /tmp/rss-soak.csv "$RSS_DURATION"
done
gssh "$S1" "nohup bash -c 'bash /tmp/churn_worker.sh $SOAK_SECONDS $A1 /tmp/churn-$A1.log $IMAGE & p1=\$!; bash /tmp/churn_worker.sh $SOAK_SECONDS $A2 /tmp/churn-$A2.log $IMAGE & p2=\$!; wait \$p1 \$p2; touch /tmp/churn-all.done' >/tmp/churn-all.log 2>&1 < /dev/null &"
sleep $((SOAK_SECONDS + 5))
for _ in $(seq 1 120); do
  if gssh "$S1" 'test -f /tmp/churn-all.done' >/dev/null 2>&1; then break; fi
  sleep 2
done
sleep $((QUIET_SECONDS + 2))
for vm in "$S1" "$S2" "$S3" "$A1" "$A2"; do
  fetch_file "$vm" /tmp/rss-soak.csv "$WORK/rss-soak-$vm.csv"
done
for node in "$A1" "$A2"; do
  gscp_down "$S1" "/tmp/churn-$node.log" "$WORK/churn-$node.log"
done
python3 - "$WORK" "$S1" "$S2" "$S3" "$A1" "$A2" "$SOAK_SECONDS" "$QUIET_SECONDS" <<'PY'
import csv, statistics, sys
work, vms, soak, quiet = sys.argv[1], sys.argv[2:7], int(sys.argv[7]), int(sys.argv[8])
lat = []
ops = errs = 0
for vm in vms:
    path = f"{work}/churn-{vm}.log"
    try:
        lines = open(path).read().splitlines()
    except FileNotFoundError:
        continue
    for line in lines:
        parts = line.split(",")
        ops += 1
        if parts[0] == "ok":
            lat.append(int(parts[1]))
        else:
            errs += 1
lat.sort()
def pct(p):
    if not lat:
        return 0
    idx = min(len(lat) - 1, int(round((p / 100) * (len(lat) - 1))))
    return lat[idx]
print(f"churn_ops={ops} successes={len(lat)} errors={errs} ready_latency_ms_p50={pct(50)} p95={pct(95)} max={lat[-1] if lat else 0}")
for vm in vms:
    rows = list(csv.reader(open(f"{work}/rss-soak-{vm}.csv")))
    vals = [(int(r[0]), int(r[2]), int(r[3]), int(r[4])) for r in rows if len(r) >= 5]
    if not vals:
        print(f"{vm}: no RSS samples")
        continue
    t0 = vals[0][0]
    soak_vals = [v for v in vals if v[0] <= t0 + soak]
    settle_vals = [v for v in vals if v[0] > t0 + soak]
    rss = [v[1] for v in vals]
    pss = [v[3] for v in vals]
    def med(seq):
        return int(statistics.median(seq)) if seq else 0
    def peak(seq):
        return max(seq) if seq else 0
    slope = 0.0
    if len(soak_vals) >= 2 and soak_vals[-1][0] > soak_vals[0][0]:
        slope = (soak_vals[-1][1] - soak_vals[0][1]) / ((soak_vals[-1][0] - soak_vals[0][0]) / 60.0)
    print(f"{vm}: samples={len(vals)} VmRSS_soak_median_kb={med([v[1] for v in soak_vals])} VmRSS_peak_kb={peak(rss)} VmHWM_peak_kb={peak([v[2] for v in vals])} Pss_peak_kb={peak(pss)} VmRSS_post_settle_median_kb={med([v[1] for v in settle_vals])} VmRSS_slope_kb_per_min={slope:.1f}")
PY

log "=== TEARDOWN ==="
gcloud compute instances delete "$A1" "$A2" "$S1" "$S2" "$S3" "$PG" \
  --zone "$ZONE" --project "$PROJECT" --quiet >/dev/null
gcloud compute firewall-rules delete "$FW" --project "$PROJECT" --quiet >/dev/null
log "remaining_instances=$(gcloud compute instances list --project "$PROJECT" --filter="name~$PREFIX" --format='value(name)' | wc -l | tr -d ' ')"
log "remaining_disks=$(gcloud compute disks list --project "$PROJECT" --filter="name~$PREFIX" --format='value(name)' | wc -l | tr -d ' ')"
log "remaining_firewalls=$(gcloud compute firewall-rules list --project "$PROJECT" --filter="name~$PREFIX" --format='value(name)' | wc -l | tr -d ' ')"
log "remaining_clusters=$(gcloud container clusters list --project "$PROJECT" --format='value(name)' | wc -l | tr -d ' ')"
log "=== DONE ==="
