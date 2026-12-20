#!/usr/bin/env bash
# Opt-in, checksum-verified external runtime installer for Hedronetes (h3s).
#
# Installs pinned containerd, CNI plugins and Flannel CNI binaries into a
# versioned directory. It never edits /etc/containerd, never writes systemd
# units, and never deletes prior installed bundle versions.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINERD_VERSION="2.3.5"
CNI_VERSION="1.9.1"
FLANNEL_VERSION="1.9.1-flannel3"
FLANNEL_TAR_VERSION="1.9.1"
BUNDLE_VERSION="containerd-${CONTAINERD_VERSION}-cni-${CNI_VERSION}-flannel-${FLANNEL_VERSION}"
PREFIX="/opt/hedronetes/runtime"
DRY_RUN=0
WITH_MICROVM=0
YOUKI_PATH=""
SKIP_YOUKI_CHECK=0
ARCH=""
TMP_WORK=""

usage() {
  cat <<'USAGE'
Usage: install-runtime.sh [options]

Install checksum-verified external runtime binaries for h3s on Linux
(containerd, CNI plugins and Flannel CNI). A seccomp/cgroup-v2 capable youki is
required and verified before installation; the unpatched upstream youki 0.7.0
static musl release is not accepted.

Options:
  --dry-run             Show the plan and pinned digests without downloading
                        or writing anything (root not required)
  --prefix DIR          Runtime install prefix (default: /opt/hedronetes/runtime)
  --youki-path PATH     Verified seccomp/cgroup-v2 capable youki binary to install
  --skip-youki-check    Install the remaining runtime bits without a youki
                        binary; prints a warning and leaves the node unready
                        until a verified youki is supplied
  --with-microvm        Point to the optional Cloud Hypervisor/Kata installer
                        (integration/microvm/configure-cloud-hypervisor.sh);
                        the Kata installer is not run automatically
  --help, -h            Show this help

Pinned upstream archives (verified against each release's published .sha256/.sha256sum):
  containerd 2.3.5 static archives (amd64, arm64)
  containernetworking/plugins v1.9.1 (amd64, arm64)
  flannel-io/cni-plugin v1.9.1-flannel3 (amd64, arm64)

The bundle installs under <prefix>/<bundle-version>/bin. Existing bundle
versions are left untouched. No systemd unit is enabled and /etc/containerd is
not modified; the script prints a sample containerd v4 configuration snippet.
USAGE
}

die() {
  echo "install-runtime: error: $*" >&2
  exit 1
}

warn() {
  echo "install-runtime: WARNING: $*" >&2
}

need_value() {
  local option="$1"
  local value="${2:-}"
  if [[ -z "$value" ]]; then
    die "${option} requires a non-empty value"
  fi
}

cleanup() {
  if [[ -n "${TMP_WORK:-}" && -d "$TMP_WORK" ]]; then
    rm -rf -- "$TMP_WORK"
  fi
}
trap cleanup EXIT INT TERM HUP

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --prefix)
      need_value "$1" "${2:-}"
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      [[ -n "$PREFIX" ]] || die "--prefix requires a non-empty value"
      shift
      ;;
    --with-microvm)
      WITH_MICROVM=1
      shift
      ;;
    --youki-path)
      need_value "$1" "${2:-}"
      YOUKI_PATH="$2"
      shift 2
      ;;
    --youki-path=*)
      YOUKI_PATH="${1#--youki-path=}"
      [[ -n "$YOUKI_PATH" ]] || die "--youki-path requires a non-empty value"
      shift
      ;;
    --skip-youki-check)
      SKIP_YOUKI_CHECK=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "install-runtime: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

PREFIX="${PREFIX%/}"
if [[ -z "$PREFIX" || "$PREFIX" != /* ]]; then
  die "--prefix must be an absolute path below /"
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  die "this installer supports Linux only (found $(uname -s))"
fi

case "$(uname -m)" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    die "unsupported architecture: $(uname -m) (supported: x86_64/amd64, aarch64/arm64)"
    ;;
esac

for tool in curl tar sha256sum install awk; do
  command -v "$tool" >/dev/null 2>&1 || die "required host tool not found: $tool"
done

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  die "must run as root for installation (or use --dry-run to inspect the plan)"
fi

CONTAINERD_URL="https://github.com/containerd/containerd/releases/download/v${CONTAINERD_VERSION}/containerd-static-${CONTAINERD_VERSION}-linux-${ARCH}.tar.gz"
CNI_URL="https://github.com/containernetworking/plugins/releases/download/v${CNI_VERSION}/cni-plugins-linux-${ARCH}-v${CNI_VERSION}.tgz"
FLANNEL_URL="https://github.com/flannel-io/cni-plugin/releases/download/v${FLANNEL_VERSION}/cni-plugin-flannel-linux-${ARCH}-v${FLANNEL_TAR_VERSION}.tgz"
FLANNEL_BINARY="flannel-${ARCH}"

case "$ARCH" in
  amd64)
    # Published: https://github.com/containerd/containerd/releases/download/v2.3.5/containerd-static-2.3.5-linux-amd64.tar.gz.sha256sum
    CONTAINERD_SHA256="9226314c72cf8e6145dc6ec6b9368324edee191252ec3a6f218751c0d183d78d"
    # Published: https://github.com/containernetworking/plugins/releases/download/v1.9.1/cni-plugins-linux-amd64-v1.9.1.tgz.sha256
    CNI_SHA256="b98f74a0f8522f0a83867178729c1aa70f2158f90c45a2ca8fa791db1c76b303"
    # Published: https://github.com/flannel-io/cni-plugin/releases/download/v1.9.1-flannel3/cni-plugin-flannel-linux-amd64-v1.9.1.tgz.sha256
    FLANNEL_SHA256="5d2354d0662885d1290573dbf78c79f11e7fcf0706fb325c3125a77edd6cdaf6"
    ;;
  arm64)
    # Published: https://github.com/containerd/containerd/releases/download/v2.3.5/containerd-static-2.3.5-linux-arm64.tar.gz.sha256sum
    CONTAINERD_SHA256="026cd6e28f60da9cebbe8cf0c602a935c6aa48aa257495fec478d021f71b4ff5"
    # Published: https://github.com/containernetworking/plugins/releases/download/v1.9.1/cni-plugins-linux-arm64-v1.9.1.tgz.sha256
    CNI_SHA256="56171987d3947707c3563db2f4001bccaf50fd63468611b9f3cbecb1375ee7ec"
    # Published: https://github.com/flannel-io/cni-plugin/releases/download/v1.9.1-flannel3/cni-plugin-flannel-linux-arm64-v1.9.1.tgz.sha256
    FLANNEL_SHA256="691c01b5a3375e2b13910ef7b713bc2b8137047fb09fba363f2f3e3796ad84d9"
    ;;
  *)
    die "unsupported architecture: $ARCH"
    ;;
esac

MICROVM_SCRIPT="${SCRIPT_DIR}/microvm/configure-cloud-hypervisor.sh"
if [[ "$WITH_MICROVM" -eq 1 && ! -f "$MICROVM_SCRIPT" ]]; then
  die "microVM installer not found: $MICROVM_SCRIPT"
fi

BUNDLE_DIR="${PREFIX}/${BUNDLE_VERSION}"
BIN_DIR="${BUNDLE_DIR}/bin"

youki_guidance() {
  cat <<'GUIDANCE'
A seccomp/cgroup-v2 capable youki is required for Pods. The unpatched upstream
youki 0.7.0 static musl release is rejected because it lacks cgroup v2,
systemd and seccomp support. Either provide a verified binary with
--youki-path <path>, or build from pinned upstream source with the required
features:

  # Debian/Ubuntu build dependencies:
  sudo apt-get install -y build-essential git cargo rustc libseccomp-dev \
    libelf-dev zlib1g-dev pkg-config
  # Fedora build dependencies:
  # sudo dnf install -y gcc git cargo rust libseccomp-devel \
  #   elfutils-libelf-devel zlib-devel pkgconf-pkg-config

  git clone https://github.com/youki-dev/youki.git
  cd youki
  git checkout v0.7.0
  # Optional project patch: integration/tower/patches/youki-0.7.0-exec-seccomp.patch
  cargo build --release --locked -p youki \
    --features v2,systemd,seccomp,cgroupsv2_devices
  sudo install -m 0755 target/release/youki /usr/local/bin/youki

Then verify the binary reports libseccomp in `youki --version` and cgroup v2
plus systemd in `youki features`; pass it as --youki-path /usr/local/bin/youki.
A distro package may be used only if it passes the same checks.
GUIDANCE
}

resolve_youki_path() {
  if [[ -n "$YOUKI_PATH" ]]; then
    if [[ "$YOUKI_PATH" == */* ]]; then
      printf '%s\n' "$YOUKI_PATH"
    else
      command -v "$YOUKI_PATH" || true
    fi
  else
    command -v youki || true
  fi
}

verify_youki() {
  local binary="$1"
  local version features compact
  if [[ ! -f "$binary" || ! -x "$binary" ]]; then
    echo "youki path is not an executable regular file: $binary" >&2
    return 1
  fi
  if ! version="$("$binary" --version 2>/dev/null)"; then
    echo "youki --version failed: $binary" >&2
    return 1
  fi
  if ! grep -Eq 'libseccomp[^0-9]*[0-9]+\.[0-9]+\.[0-9]+' <<< "$version"; then
    echo "youki --version does not report a libseccomp version: $binary" >&2
    return 1
  fi
  if ! features="$("$binary" features 2>/dev/null)"; then
    echo "youki features failed: $binary" >&2
    return 1
  fi
  compact="$(printf '%s' "$features" | tr -d '[:space:]')"
  if [[ "$compact" != *'"v2":true'* || "$compact" != *'"systemd":true'* ]]; then
    echo "youki features do not report cgroup v2 and systemd enabled: $binary" >&2
    return 1
  fi
  return 0
}

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
dry-run: no downloads or filesystem changes will be made
  host:            Linux $(uname -m) -> ${ARCH}
  prefix:          ${PREFIX}
  bundle version:  ${BUNDLE_VERSION}
  install dir:     ${BIN_DIR}
  containerd:      ${CONTAINERD_URL}
                   sha256 ${CONTAINERD_SHA256}
  cni plugins:     ${CNI_URL}
                   sha256 ${CNI_SHA256}
  flannel cni:     ${FLANNEL_URL}
                   sha256 ${FLANNEL_SHA256}
  youki:           $(
    if [[ "$SKIP_YOUKI_CHECK" -eq 1 ]]; then
      echo "would skip with warning (--skip-youki-check)"
    elif [[ -n "$YOUKI_PATH" ]]; then
      echo "would verify provided path ${YOUKI_PATH}"
    elif command -v youki >/dev/null 2>&1; then
      echo "found on PATH: $(command -v youki) (would verify)"
    else
      echo "not found; actual run fails closed and prints build instructions"
    fi
  )
EOF
  if [[ "$WITH_MICROVM" -eq 1 ]]; then
    cat <<EOF
  microvm:         optional Cloud Hypervisor/Kata installer (not run automatically):
                   sudo ${MICROVM_SCRIPT} --arch ${ARCH}
EOF
  fi
  exit 0
fi

if [[ "$SKIP_YOUKI_CHECK" -eq 1 ]]; then
  warn "--skip-youki-check set; no youki will be installed and Pods will stay NotReady until a seccomp-capable youki is supplied"
  YOUKI_SOURCE=""
else
  YOUKI_SOURCE="$(resolve_youki_path)"
  if [[ -z "$YOUKI_SOURCE" ]]; then
    youki_guidance >&2
    die "no seccomp/cgroup-v2 capable youki found; use --youki-path or --skip-youki-check"
  fi
  if ! verify_youki "$YOUKI_SOURCE"; then
    youki_guidance >&2
    die "youki does not satisfy cgroup v2, systemd and libseccomp requirements: ${YOUKI_SOURCE}"
  fi
fi

TMP_WORK="$(mktemp -d "${TMPDIR:-/tmp}/h3s-runtime.XXXXXX")"

download_and_verify() {
  local name="$1"
  local url="$2"
  local expected="$3"
  local destination="$4"
  local actual
  echo "downloading ${name}: ${url}"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 \
    -o "$destination" "$url"
  actual="$(sha256sum "$destination" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    die "SHA-256 mismatch for ${name}: expected ${expected}, got ${actual}"
  fi
  echo "verified ${name} sha256: ${actual}"
}

mkdir -p "${TMP_WORK}/containerd" "${TMP_WORK}/cni" "${TMP_WORK}/flannel"
CONTAINERD_TAR="${TMP_WORK}/containerd-static-${CONTAINERD_VERSION}-linux-${ARCH}.tar.gz"
CNI_TAR="${TMP_WORK}/cni-plugins-linux-${ARCH}-v${CNI_VERSION}.tgz"
FLANNEL_TAR="${TMP_WORK}/cni-plugin-flannel-linux-${ARCH}-v${FLANNEL_TAR_VERSION}.tgz"

download_and_verify "containerd ${CONTAINERD_VERSION} ${ARCH}" "$CONTAINERD_URL" "$CONTAINERD_SHA256" "$CONTAINERD_TAR"
download_and_verify "CNI plugins ${CNI_VERSION} ${ARCH}" "$CNI_URL" "$CNI_SHA256" "$CNI_TAR"
download_and_verify "Flannel CNI ${FLANNEL_VERSION} ${ARCH}" "$FLANNEL_URL" "$FLANNEL_SHA256" "$FLANNEL_TAR"

echo "extracting allowlisted runtime binaries"
tar -xzf "$CONTAINERD_TAR" -C "${TMP_WORK}/containerd" \
  --no-same-owner --no-same-permissions \
  bin/containerd bin/containerd-shim-runc-v2 bin/ctr
tar -xzf "$CNI_TAR" -C "${TMP_WORK}/cni" \
  --no-same-owner --no-same-permissions \
  ./bridge ./host-local ./loopback ./portmap
tar -xzf "$FLANNEL_TAR" -C "${TMP_WORK}/flannel" \
  --no-same-owner --no-same-permissions \
  "$FLANNEL_BINARY"

install -d -m 0755 "$PREFIX" "$BUNDLE_DIR" "$BIN_DIR"
install -m 0755 "${TMP_WORK}/containerd/bin/containerd" "${BIN_DIR}/containerd"
install -m 0755 "${TMP_WORK}/containerd/bin/containerd-shim-runc-v2" "${BIN_DIR}/containerd-shim-runc-v2"
install -m 0755 "${TMP_WORK}/containerd/bin/ctr" "${BIN_DIR}/ctr"
install -m 0755 "${TMP_WORK}/cni/bridge" "${BIN_DIR}/bridge"
install -m 0755 "${TMP_WORK}/cni/host-local" "${BIN_DIR}/host-local"
install -m 0755 "${TMP_WORK}/cni/loopback" "${BIN_DIR}/loopback"
install -m 0755 "${TMP_WORK}/cni/portmap" "${BIN_DIR}/portmap"
install -m 0755 "${TMP_WORK}/flannel/${FLANNEL_BINARY}" "${BIN_DIR}/flannel"
if [[ -n "$YOUKI_SOURCE" ]]; then
  install -m 0755 "$YOUKI_SOURCE" "${BIN_DIR}/youki"
fi

echo "running runtime smoke checks"
"${BIN_DIR}/containerd" --version
"${BIN_DIR}/ctr" --version
BRIDGE_VERSION="$(CNI_COMMAND=VERSION "${BIN_DIR}/bridge")"
echo "bridge CNI VERSION: ${BRIDGE_VERSION}"
FLANNEL_VERSION_OUTPUT="$(CNI_COMMAND=VERSION "${BIN_DIR}/flannel")"
echo "flannel CNI VERSION: ${FLANNEL_VERSION_OUTPUT}"
if [[ "$FLANNEL_VERSION_OUTPUT" != *'"1.1.0"'* ]]; then
  die "flannel CNI binary does not advertise CNI 1.1.0 support"
fi

echo
echo "installed runtime bundle ${BUNDLE_VERSION} at ${BUNDLE_DIR}"
echo "  containerd: ${BIN_DIR}/containerd"
echo "  shim:       ${BIN_DIR}/containerd-shim-runc-v2"
echo "  ctr:        ${BIN_DIR}/ctr"
echo "  CNI:        ${BIN_DIR}/bridge, ${BIN_DIR}/host-local, ${BIN_DIR}/loopback, ${BIN_DIR}/portmap"
echo "  flannel:    ${BIN_DIR}/flannel"
if [[ -n "$YOUKI_SOURCE" ]]; then
  echo "  youki:      ${BIN_DIR}/youki (verified cgroup v2 + systemd + libseccomp)"
else
  echo "  youki:      NOT INSTALLED (--skip-youki-check; supply a verified binary before starting Pods)"
fi

cat <<EOF

Sample containerd v4 configuration snippet (not written to /etc/containerd):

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
        BinaryName = "${BIN_DIR}/youki"
        SystemdCgroup = true
        Root = "/run/hedronetes/youki"
  [plugins."io.containerd.cri.v1.runtime".cni]
    bin_dirs = ["${BIN_DIR}"]
    conf_dir = "/var/lib/hedronetes/cni/net.d"
    max_conf_num = 1

Start containerd with your installed configuration and pass:
  --container-runtime-endpoint unix:///run/hedronetes/containerd/containerd.sock
EOF

if [[ "$WITH_MICROVM" -eq 1 ]]; then
  echo
  echo "Optional Cloud Hypervisor/Kata 4.4.0 subset installer (not run automatically):"
  echo "  sudo ${MICROVM_SCRIPT} --arch ${ARCH}"
  echo "See docs/microvm-runtime.md for prerequisites and cleanup."
fi
