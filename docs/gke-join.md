# Stock GKE Standard join (`h3s agent --kubeconfig`)

This guide covers attaching an external Ubuntu 24.04 VM to a **GKE Standard**
zonal cluster as a Kubernetes Node using `JoinMode::Kubeconfig`. It does not
use `/v1-h3s/join`, `/v1-h3s/serving` or `/v1-h3s/connect`, and it does not
require the cluster CA private key.

## Prerequisites

- A GKE **Standard** zonal cluster at Kubernetes `1.34` (not Autopilot) with
  the cluster endpoint reachable from the VM. Standard GKE creates a public
  control-plane endpoint unless private networking is configured.
- One Ubuntu 24.04 `amd64` VM in the same VPC/subnet as the cluster, with
  outbound HTTPS for package installation and container image pulls. A
  minimal internal-only firewall rule between the worker VM and cluster/other
  proof resources is enough; GKE does not need to initiate connections to the
  external worker for Node registration, Lease renewal, Pod status or
  kubeconfig-mode volume projection.
- `kubectl` and `gcloud` on an operator workstation with permission to create
  and approve a `CertificateSigningRequest` and to read the cluster CA.

## 1. Create the node certificate with a standard CSR

Generate the node key and CSR on the worker VM (or in a private temporary
directory), then submit the CSR to the cluster:

```sh
openssl genrsa -out h3s-node.key 2048
openssl req -new -key h3s-node.key \
  -subj "/CN=system:node:h3s-gke-1/O=system:nodes" \
  -out h3s-node.csr
```

Create a `certificates.k8s.io/v1` `CertificateSigningRequest` with
`signerName: kubernetes.io/kube-apiserver-client-kubelet` and usages
`digital signature`, `key encipherment`, and `client auth`, setting
`spec.request` to the base64-encoded CSR. Approve it with the standard
command and wait for `status.certificate`:

```sh
kubectl apply -f h3s-node-csr.yaml
kubectl certificate approve h3s-gke-1
kubectl get csr h3s-gke-1 -o jsonpath='{.status.certificate}' | base64 -d > h3s-node.crt
openssl x509 -in h3s-node.crt -noout -subject -issuer -dates -ext extendedKeyUsage
```

The issued certificate must identify `O=system:nodes,
CN=system:node:h3s-gke-1` and carry client authentication EKU. No cluster CA
private key is requested or used.

## 2. Assemble a private kubeconfig on the worker VM

Read the cluster CA from an operator kubeconfig (or `gcloud container clusters
describe`), and write a `0600` kubeconfig on the VM with the HTTPS API origin,
`certificate-authority-data`, `client-certificate-data`, and `client-key-data`
for the `system:node:h3s-gke-1` user. Keep the kubeconfig and node key private;
never place them in source control, Nix stores, logs, or evidence archives.
Remove temporary key/CSR files after the kubeconfig is installed.

## 3. Install the host runtime and start `h3s agent`

Copy the static `musl` `h3s` binary and `integration/install-runtime.sh` to the
VM. Build a seccomp/cgroup-v2 capable youki `v0.7.0` (for example with
`cargo build --release --locked -p youki --features v2,systemd,seccomp,cgroupsv2_devices`)
and install the pinned runtime bundle:

```sh
sudo install -m 0755 h3s /usr/local/bin/h3s
sudo integration/install-runtime.sh --youki-path /usr/local/bin/youki
```

Start containerd with the installer's sample v4 configuration, with the youki
runtime binary and a CNI config under the configured `conf_dir`, and verify
`ctr`/`crictl` can reach the CRI socket. Then start the agent without any h3s
server, token, or Service proxy flags:

```sh
h3s agent --kubeconfig /etc/hedronetes/gke.kubeconfig \
  --node-name h3s-gke-1 --node-ip <VM_INTERNAL_IP> \
  --node-labels h3s.hedronite.io/role=agentic \
  --container-runtime-endpoint unix:///run/hedronetes/containerd/containerd.sock \
  --data-dir /var/lib/hedronetes
```

`--kubeconfig` conflicts with `--server`, `--token`, `--token-file` and
`--server-ca-file`. In kubeconfig mode the agent skips the h3s serving
certificate flow, supervisor tunnel and loopback kubelet listener.

## 4. Verify the node and a restricted-v1 Pod

```sh
kubectl get node h3s-gke-1 -o wide
kubectl get node h3s-gke-1 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}{"\n"}'
kubectl get node h3s-gke-1 -o jsonpath='{.status.nodeInfo}{"\n"}'
kubectl -n kube-node-lease get lease h3s-gke-1 -o jsonpath='{.spec.renewTime}{"\n"}'
```

The Node should be `Ready=True` with populated `status.nodeInfo` and the
requested `h3s.hedronite.io/role` label. Restart `h3s agent` and confirm the
Lease `renewTime` advances again. The agent log should contain no `/v1-h3s`
requests or errors.

Create a ConfigMap, a Secret, and a Pod using the `restricted-v1` profile with
`nodeSelector: {kubernetes.io/hostname: h3s-gke-1}`, `enableServiceLinks:
false`, `dnsPolicy: Default`, `automountServiceAccountToken: true`, and the
ConfigMap and Secret volumes. The Pod should be scheduled to `h3s-gke-1`, reach
`Phase: Running` with `Ready: True`, read both mounted files, and receive a
bound ServiceAccount token from a `TokenRequest` that omits `audiences` so GKE
issues its cluster default issuer audience. Verify the JWT header/claims
structure without printing the raw token. Delete the Pod and confirm the
container is removed.

## Boundaries

- **No GKE Autopilot:** Autopilot does not support arbitrary external Nodes;
  use GKE Standard.
- **No GKE CNI, Service proxy or DNS integration:** the h3s agent does not add
  GKE CNI, kube-proxy/Service routing, or cluster DNS to this external Node.
  Keep `--service-proxy-nft` disabled on GKE.
- **Restricted Pod subset only:** the native kubelet executes the
  `restricted-v1` profile (explicit non-root UID, `allowPrivilegeEscalation:
  false`, all capabilities dropped, `RuntimeDefault` seccomp,
  `enableServiceLinks: false`, ConfigMap/Secret/projected SA volumes, limited
  probes). GKE system DaemonSet Pods outside this subset will remain
  unsynced on the external Node; use a dedicated nodeSelector/label for the
  test workload.
- **No public-GKE Konnectivity `logs`/`exec`:** the kubeconfig join mode has no
  h3s supervisor tunnel or GKE Konnectivity path for `kubectl logs`/`exec`;
  inspect the workload through local `crictl` on the worker VM.
- **GKE API validation:** `TokenRequest` bindings must carry
  `boundObjectRef.apiVersion: v1`, and Lease `renewTime` must use RFC 3339
  microsecond precision (six fractional digits). The agent emits both in
  kubeconfig mode; omitted audiences are accepted and yield the GKE issuer
  audience.
- Delete the throwaway GKE cluster and worker VM after the proof.
