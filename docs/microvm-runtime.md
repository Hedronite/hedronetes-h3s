# MicroVM Pods with Cloud Hypervisor

h3s `0.12.0` can run a `restricted-v1` Pod inside a Cloud Hypervisor microVM
through the `node.k8s.io/v1` `RuntimeClass` API and Kata Containers `4.4.0`
`runtime-rs` (`kata-clh`). The control plane, scheduler, admission and kubelet
remain the same native Rust components used for ordinary containers.

This page describes the operator setup and its limits. It does not claim
upstream arm64 support for `clh-runtime-rs`, and it does not ship Firecracker,
`libkrun`, or a macOS `h3s agent`.

## RuntimeClass and handler selection

Create a RuntimeClass whose handler is the CRI handler registered in containerd:

```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: cloud-hypervisor
handler: kata-clh
```

[`examples/runtimeclass-cloud-hypervisor.yaml`](../examples/runtimeclass-cloud-hypervisor.yaml)
is the published object. The handler must be a non-empty lowercase DNS label and
is immutable. On Pod create, the API looks up the class after Pod Security and
before the runtime-profile check; a missing class is `403 Forbidden`, an invalid
stored handler or non-null `overhead` fails closed (`422 Invalid`), and
`scheduling.nodeSelector` / `scheduling.tolerations` are merged into the Pod
(conflicting selectors are refused). Pod updates and Server-Side Apply
re-applies do not re-read or re-mutate the class. Node identities can read
RuntimeClasses through the NodeAuthorizer but cannot write them.

On the node, the kubelet resolves `spec.runtimeClassName` through its
node-authorized API client:

- a Pod without a class uses `--default-runtime-handler` (default `youki`;
  also `default-runtime-handler` in `config.yaml`);
- a named class must fetch HTTP 200, have a valid lowercase DNS label handler,
  and have no non-null `overhead`;
- the resolved handler must be reported by CRI
  `StatusResponse.runtime_handlers`. When status advertises no handlers (a
  minimal test fixture), only the configured default handler is accepted.

Failures are PodSyncError and never fall back to the default OCI handler. The
resolved handler is sent in `RunPodSandboxRequest.runtime_handler`, must match
a ready sandbox for reuse, and is part of the container fingerprint hash so a
handler change recreates containers. `ImageSpec.runtime_handler` remains empty
so containerd selects its default image pull snapshotter.

Check the CRI side locally:

```sh
h3s runtime-info --container-runtime-endpoint \
  unix:///run/hedronetes/containerd/containerd.sock
```

The JSON prints `runtime_name`, `runtime_version`, `runtime_api_version`,
`conditions`, and `runtime_handlers` (handler names with feature flags when
reported). Both the OCI default handler and `kata-clh` must be present.

## Install the Cloud Hypervisor runtime subset

`integration/microvm/configure-cloud-hypervisor.sh` downloads or accepts a
local cached Kata Containers `4.4.0` static tarball for `amd64` or `arm64`,
verifies its pinned SHA-256, and stream-extracts only the approximately 164 MiB
Cloud Hypervisor subset: `containerd-shim-kata-v2`, `cloud-hypervisor`,
`virtiofsd`, the `vmlinux-*` guest kernel with `vmlinux.container` symlink,
`kata-ubuntu-resolute.image` with `kata-containers.img` symlink, and the
`edk2-licenses.txt` notice. It never expands the full 1.61 GiB archive tree.

```sh
sudo integration/microvm/configure-cloud-hypervisor.sh \
  --reconnect-timeout-ms 120000
```

Use `--reconnect-timeout-ms 3000` on a bare-metal KVM host. Nested arm64 KVM
needs the longer default (120000 ms) because the guest agent can take several
seconds to boot; the template also keeps `dial_timeout_ms = 100` and
`create_container_timeout = 120`. To use an already downloaded archive:

```sh
sudo integration/microvm/configure-cloud-hypervisor.sh \
  --arch arm64 --archive /path/to/kata-static-4.4.0-arm64.tar.zst
```

The rendered configuration is written to
`/etc/kata-containers/runtime-rs/configuration.toml` from
[`integration/microvm/configuration-clh-runtime-rs.toml.tmpl`](../integration/microvm/configuration-clh-runtime-rs.toml.tmpl).
The Hedronetes profile sets `shared_fs = "virtio-fs"`,
`internetworking_model = "tcfilter"`, `default_vcpus = 1`,
`default_memory = 512`, `static_sandbox_resource_mgmt = true`,
`sandbox_cgroup_only = true`, `disable_seccomp = false`, and
`disable_guest_seccomp = false`. Guest seccomp is deliberately enabled so a
`RuntimeDefault` container keeps filter mode (`Seccomp: 2`) inside the guest.

The script also writes the project-scoped containerd v4 snippet at
`/var/lib/hedronetes/containerd/kata-clh.toml`:

```toml
version = 4

[plugins."io.containerd.cri.v1.runtime".containerd]
  default_runtime_name = "youki"

  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.kata-clh]
    runtime_type = "io.containerd.kata.v2"
    runtime_path = "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2"
    privileged_without_host_devices = false
    sandboxer = "podsandbox"
```

Pass `--default-runtime runc` (or another lowercase handler label) when the
host's ordinary OCI handler is not `youki`, and pass the matching
`--default-runtime-handler` to `h3s server`/`h3s agent`. Merge the snippet's
`kata-clh` runtime block into the project containerd configuration (keeping
the project's selected default runtime; `youki` is the h3s default) and restart
the project containerd service. The probe fixture uses `runc` as its default
OCI handler because only containerd and runc are installed in that guest.

The static subset ships only `edk2-licenses.txt`; component provenance and
Apache-2.0 / BSD-3-Clause notices for Kata Containers `4.4.0`, Cloud Hypervisor
`v54.1`, and virtiofsd `1.14.0` are recorded in
[`integration/microvm/LICENSES.md`](../integration/microvm/LICENSES.md).

## Run a microVM Pod

The host needs `/dev/kvm`, `/dev/net/tun`, a working CNI bridge/tcfilter path,
and a project containerd socket with both the default OCI handler and
`kata-clh`. Start `h3s server` (or `h3s agent`) with the project socket, for
example:

```sh
sudo h3s server --data-dir /var/lib/hedronetes/runtime \
  --write-kubeconfig /var/lib/hedronetes/runtime/server/admin.kubeconfig \
  --container-runtime-endpoint unix:///run/hedronetes/containerd/containerd.sock \
  --default-runtime-handler youki \
  --node-name node-1 --node-ip 192.0.2.10
```

Create the namespace, ConfigMap and Secret, then apply the published class and
Pod:

```sh
kubectl create namespace g4-microvm
kubectl -n g4-microvm create configmap g4-cfg --from-literal=hello=from-configmap
kubectl -n g4-microvm create secret generic g4-sec --from-literal=token=from-secret
kubectl apply -f examples/runtimeclass-cloud-hypervisor.yaml
kubectl -n g4-microvm apply -f examples/microvm-pod.yaml
kubectl -n g4-microvm wait --for=condition=Ready pod/microvm-pod
```

[`examples/microvm-pod.yaml`](../examples/microvm-pod.yaml) is a `restricted-v1`
Pod selecting `runtimeClassName: cloud-hypervisor`, with explicit UID `65534`,
dropped ALL capabilities, `allowPrivilegeEscalation: false`,
`RuntimeDefault` seccomp, `readOnlyRootFilesystem: true`,
`automountServiceAccountToken: true`, and read-only ConfigMap/Secret mounts.
Admission injects the bound ServiceAccount token projection; the kubelet mints
the token through TokenRequest and mounts the projected volume through
`virtio-fs` into the guest.

A useful live verification sequence:

```sh
kubectl -n g4-microvm exec microvm-pod -- uname -r
kubectl -n g4-microvm exec microvm-pod -- grep -E '^(Seccomp|Seccomp_filters):' /proc/self/status
kubectl -n g4-microvm exec microvm-pod -- id
kubectl -n g4-microvm exec microvm-pod -- cat /etc/g4/cfg/hello
kubectl -n g4-microvm exec microvm-pod -- cat /etc/g4/sec/token
kubectl -n g4-microvm exec microvm-pod -- cat /var/run/secrets/kubernetes.io/serviceaccount/token
kubectl -n g4-microvm logs microvm-pod
```

The microVM kernel is the Kata guest `6.18.62`, distinct from the host kernel;
`Seccomp: 2` proves guest filter mode. Writes to read-only ConfigMap, Secret,
and `/` mounts fail with `Read-only file system`. On the host,
`pgrep -a cloud-hypervisor` shows the live VMM while the Pod is running. After
deleting the Pod and waiting for kubelet sweep, orphan cleanup removes the
sandbox and cloud-hypervisor process.

## Scope and limits

- **Supported packaging:** Cloud Hypervisor with Kata Containers `4.4.0`
  `runtime-rs` and `virtiofsd` static subset on Linux `amd64`/`arm64`.
- **Upstream support vs proven configuration:** Kata `4.4.0` upstream declares
  `clh-runtime-rs` `supportedArches: [amd64]`. The published template and
  installer cover both `amd64` and `arm64`; the `arm64` nested-KVM
  configuration (guest kernel `6.18.62`, Cloud Hypervisor `v54.1`) was proven
  live as a project-validated configuration, not as an upstream arm64 support
  claim. Use `--reconnect-timeout-ms 3000` on bare-metal KVM (for example the
  official `x86_64` acceptance lane).
- **Scheduling:** RuntimeClass scheduling constraints are merged by the API as
  ordinary Pod `nodeSelector`/`tolerations`; the scheduler does not read
  RuntimeClass objects itself.
- **Not shipped:** Firecracker, `libkrun`, and a macOS `h3s agent` are
  backlogged. This release is not HA, not Kubernetes conformance, and not
  `v1.0.0`; crates.io upload is not included.
