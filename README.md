# Hedronetes (h3s)

> **Status:** Release `v0.19.0` (2027-01-01). h3s ships workloads (`DaemonSet`, `StatefulSet` + `volumeClaimTemplates`/headless DNS/`/scale`, `Job`, `CronJob`), IPv4 `NetworkPolicy`, leader-gated cap-free CoreDNS add-on (`ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap`, `--coredns-image` override), out-of-box `default/kubernetes` (`10.43.0.1:443`) + default `local-path` StorageClass, `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT` injection, `systemd-resolved`/`resolv.conf` fallback, multi-PEM CA trust bundles and manual operator-driven 3-phase `h3s certs rotate-ca`, live leaf/node/admin certificate hot-reload (`#40`), stock `kubectl` `shortNames` / `Table` (`-o wide`), `WatchHub` / Postgres `LISTEN/NOTIFY`, typed Pod/Container FSM (`#46`), core/v1 + `events.k8s.io/v1` Events (including live `h3s-scheduler` Events), `IngressClass`, `PodTemplate`, `ServiceCIDR`/`IPAddress`, `CertificateSigningRequest` CRUD/approval (no auto-approve/signer), virtual POST-only `TokenReview`/`SAR`/`SSAR`/`LSAR`, `DeleteCollection`, `dryRun=All`, Service transitions/Endpoints convergence, Pod log/exec WebSocket streaming, and `0` handwritten production functions `> 9.0` CRAP across all 13 crates. Measured: 50-node HA Postgres `TLSv1.3` soak passed (`50/50` Ready, `13,650` ops, `0` errors, `14.563 s` `kill -9` failover). Official Kubernetes `v1.34.0` `[Conformance]` direct unproxied score: **70 / 424 passed** (`62` non-serial + `8` serial; `354` failed = `237` `restricted-v1` boundary + `50` out-of-scope APIs/PDB + `67` safe gaps; `0` pending, `0` `observeEventAfterAction` hangs, `0` API chunking panics; baseline `24 / 424`); out-of-box cap-free CoreDNS `Ready=True` under untouched `restricted-v1` with zero xattr stripping. **Not CNCF Certified Kubernetes**, `KP-41` remains pending, and `v1.0.0` is not claimed. PodDisruptionBudget, CRDs, admission webhooks, `tetra-cli` `pod_profile_gen.rs` sync, automatic CA rotation, IPv6 `NetworkPolicy`, Firecracker, `libkrun`, and macOS `h3s agent` remain unshipped (`PodDisruptionBudget` and `tetra-cli` `pod_profile_gen.rs` sync are slated for `v1.0.0`). Not a toy reference.


<p align="center">
  <img src="assets/hedronetes-seal-dark.jpeg" alt="Hedronetes (h3s) product mark" width="220" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-C9A227?style=flat&colorA=111111" alt="Apache-2.0" /></a>
  <a href="https://github.com/Hedronite/hedronetes-h3s/releases/tag/v0.19.0"><img src="https://img.shields.io/badge/Release-v0.19.0-C9A227?style=flat&colorA=111111" alt="Release v0.19.0" /></a>
  <a href="https://github.com/VirtualMachinist/hedronetes-h3s/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/VirtualMachinist/hedronetes-h3s/ci.yml?style=flat&label=CI&colorA=111111&color=C9A227" alt="CI" /></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Rust-0042DB?style=flat&colorA=111111&logo=rust&logoColor=C9A227" alt="Rust" /></a>
</p>

## Add an agentic node to the cluster you already run.

**Hedronetes (h3s)** is an agentic runtime plane you **add** to Kubernetes.

h3s complements **Kubernetes and k3s**. It is not a migration off your cluster.

Teams on EKS, GKE, AKS, or any stock kube API keep their control plane. They join an **h3s node** (or a small operator-managed pool) so agents get a tight, Rust-native runtime with stock `kubectl` — without rewriting the cluster.

> Kubernetes-compatible. Rust-native. Built to sit **beside** your existing control plane — including k3s — not to replace it.

Status: **0.19.0** · Apache-2.0 · API target Kubernetes **v1.34** · Linux amd64 / arm64

## What this is

- A **Kubernetes-compatible** distribution: `h3s server` / `h3s agent`, stock `kubectl` and Helm against a focused API surface. One `h3s server` runs on SQLite (shipped default). Three active-active `h3s server` instances share one Postgres primary via `--store=postgres` with shared `--pki-dir` / `--token-file` and Lease leader election; read-only replicas are refused. Postgres connections support native `rustls` TLS (`--datastore-ca-file`, `sslmode=disable|require|verify-ca|verify-full`); `sslmode=disable` remains plaintext for trusted private networks. etcd, MySQL, and Xline are not implemented. `h3s agent` has no datastore.
- **Stock-Kubernetes join mode:** `h3s agent --kubeconfig` attaches an external node to an existing Kubernetes/GKE Standard cluster using a standard approved node CSR — no cluster CA private key, no h3s server. See [`docs/gke-join.md`](./docs/gke-join.md) and the boundaries below.
- Control plane and kubelet path are **native Rust** (no embedded Go Kubernetes).
- **Complement posture:** run h3s as an **agentic node / pool inside a larger Kubernetes cluster** (EKS/GKE/…) **or** as its own small cluster for lab and CI. Same product; different seat.

## What this is not

- **Not** “rip out EKS/GKE and move to h3s.”
- **Not** a claim of full Kubernetes conformance (see [Implemented API](#implemented-api) and [`docs/conformance.md`](./docs/conformance.md); official `KP-41` conformance remains pending, the measured `v1.34.0` direct unproxied score at `v0.19.0` is **70 / 424 passed** with `restricted-v1` untouched, and IPv6 `NetworkPolicy` is still out).
- **Not** federation-as-default (optional enterprise packaging later — not the default install story).

## How EKS/GKE teams use it

1. Keep the managed control plane and existing workloads.
2. Add an **h3s agentic node** (Virtual Kubelet–style custom node) **or** a light **RuntimeClass / dedicated pool** — operators and AgentFleet CRDs as the richer path when ready.
3. Schedule agent workloads onto that plane with ordinary `kubectl`. Shared platform services (API recipe store, durable run history) live as normal cluster services — not one PVC glued to every agent pod.

### Deployment patterns

| Pattern | Role | When |
| --- | --- | --- |
| **A — agentic node** | h3s registers as a Node; stock scheduler places Pods with selectors/affinity | **Primary** — join the cluster you already run |
| **C — labeled pool** | Label/taint dedicated Nodes; the scheduler places agent workloads by nodeSelector, nodeAffinity, and tolerations | **Day-0 on-ramp** before a custom node joins |
| **B — operator + CRDs** | AgentFleet-style lifecycle above raw Pods | **Grow-up** when workloads need richer control |
| **Nested h3s** | Team sandbox API inside the stock cluster | **Middle** option — explicit advanced chapter |
| **Federation** | Multi-cluster views | **Enterprise only** — not the default README path |

## Relationship to k3s

- **Lineage:** same “small cluster, one binary” idea as k3s.
- **Posture:** h3s can stand alone like a compact distribution **and** can join a wider kube estate as the agentic plane. Choosing h3s does **not** mean abandoning k3s or upstream Kubernetes.

Inspired by the k3s single-binary shape; reimplemented in Rust without embedding the Go control plane. See [`SPEC.md`](./SPEC.md) for design detail.

## Lab / standalone cluster (secondary)

For CI, labs, and small clusters: run `h3s server` and `h3s agent` as a self-contained binary pair (see [Binary](#binary)). This path exercises the full control plane. Production teams on EKS/GKE typically start by joining an existing cluster instead.

## CI boundaries

GitHub CI on `ubuntu-latest` runs three jobs (no Sonobuoy, no conformance suites):

- **`cargo build and test`** (`build` job) on the current Rust toolchain: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `cargo build --workspace --locked`, and `cargo test --workspace --locked`.
- **Rust 1.88 minimum support** (`minimum-rust` job): `cargo +1.88.0 test --workspace --locked`.
- **Dependency advisories** (`dependency-advisories` job): `cargo deny check advisories`.

CI proves the Rust workspace compiles, lints, and unit/integration-tests that run in-process. It does **not** run the working cluster topology: two-node server+agent with containerd, Flannel, and the nftables proxy is the **documented lab** — see [`server-agent`](./docs/server-agent.md), [`supervisor-tunnel`](./docs/supervisor-tunnel.md), and [`service-networking`](./docs/service-networking.md); the lab harness lives under `integration/`. A change can pass CI and still need a lab check at release time.

## Docs

- Full product specification: [`SPEC.md`](./SPEC.md).
- Security: how to report vulnerabilities — [`SECURITY.md`](./SECURITY.md).
- Design and checkpoint notes under [`docs/`](./docs): [`addons`](./docs/addons.md) · [`server-agent`](./docs/server-agent.md) · [`ha-control-plane`](./docs/ha-control-plane.md) · [`gke-join`](./docs/gke-join.md) · [`leader-election`](./docs/leader-election.md) · [`workload-api`](./docs/workload-api.md) · [`workload-controllers`](./docs/workload-controllers.md) · [`scheduler`](./docs/scheduler.md) · [`pod-runtime`](./docs/pod-runtime.md) · [`microvm-runtime`](./docs/microvm-runtime.md) · [`admission`](./docs/admission.md) · [`serviceaccounts`](./docs/serviceaccounts.md) · [`service-networking`](./docs/service-networking.md) · [`service-endpoints`](./docs/service-endpoints.md) · [`node-access`](./docs/node-access.md) · [`node-cidr-allocation`](./docs/node-cidr-allocation.md) · [`strategic-patches`](./docs/strategic-patches.md) · [`configuration-volumes`](./docs/configuration-volumes.md) · [`security-foundation`](./docs/security-foundation.md) · [`supervisor-tunnel`](./docs/supervisor-tunnel.md) · [`worker-bootstrap`](./docs/worker-bootstrap.md) · [`cri-runtime`](./docs/cri-runtime.md) · [`runtime-install`](./docs/runtime-install.md) · [`flannel-cni`](./docs/flannel-cni.md) · [`flannel-packaging`](./docs/flannel-packaging.md) · [`api-foundation`](./docs/api-foundation.md) · [`conformance`](./docs/conformance.md). Documents titled “checkpoint” are historical build-phase records; see [`SPEC.md`](./SPEC.md) §16 for the current roadmap.

## Implemented API

Stock `kubectl` and Helm work against these kinds only (Kubernetes **v1.34** wire format):

| Group | Version | Kind | Scope |
| --- | --- | --- | --- |
| core | v1 | Namespace | cluster |
| core | v1 | ConfigMap | namespaced |
| core | v1 | Secret | namespaced |
| core | v1 | Pod | namespaced |
| core | v1 | Node | cluster |
| core | v1 | Service | namespaced |
| core | v1 | ServiceAccount | namespaced |
| apps | v1 | Deployment | namespaced |
| apps | v1 | ReplicaSet | namespaced |
| discovery.k8s.io | v1 | EndpointSlice | namespaced |
| coordination.k8s.io | v1 | Lease | namespaced |
| node.k8s.io | v1 | RuntimeClass | cluster |
| rbac.authorization.k8s.io | v1 | Role | namespaced |
| rbac.authorization.k8s.io | v1 | RoleBinding | namespaced |
| rbac.authorization.k8s.io | v1 | ClusterRole | cluster |
| rbac.authorization.k8s.io | v1 | ClusterRoleBinding | cluster |

`DaemonSet`, `StatefulSet` (with `volumeClaimTemplates`, headless DNS, and `/scale`), `Job`, `CronJob`, `PVC`, and IPv4 `NetworkPolicy` ship in `0.17.0`; release `0.18.0` adds the conformance/HA/runtime polish in the section below; release `0.19.0` adds core/v1 Events plus `events.k8s.io/v1` Event support and projection, `IngressClass`, `PodTemplate`, `ServiceCIDR`/`IPAddress`, `CertificateSigningRequest` CRUD/approval, virtual POST-only `TokenReview`/`SAR`/`SSAR`/`LSAR`, collection delete, `dryRun=All`, Service transitions/Endpoints convergence, and Pod logs/exec WebSocket streaming. IPv6 `NetworkPolicy` remains reserved; `PodDisruptionBudget`, CRDs, and admission webhooks are not shipped (`PodDisruptionBudget` is slated for `v1.0.0`). The official `v1.34.0` `[Conformance]` direct unproxied scorecard (`70 / 424` at `v0.19.0`) is published in [`docs/conformance.md`](./docs/conformance.md) (**not CNCF Certified Kubernetes**; `KP-41` pending).

## Supported workloads

### Pod (`restricted-v1`)

The API server and kubelet enforce one runtime profile on every Pod (Pod Security):

- `automountServiceAccountToken: false`
- `enableServiceLinks: false`
- Explicit non-root UID with dropped ALL capabilities, `allowPrivilegeEscalation: false`, and RuntimeDefault seccomp

Published example:

```bash
kubectl apply -f examples/supported-pod.yaml
```

### Service

| Type | Admitted | Dataplane |
| --- | --- | --- |
| ClusterIP | yes | IPv4 TCP/UDP nftables proxy |
| Headless (`clusterIP: None`) | yes | no virtual IP (in development) |
| ExternalName | yes | no dataplane rules |
| NodePort / LoadBalancer | yes | NodePort via nftables DNAT (shipped in v0.10.0 via `KP-21`); LoadBalancer via ServiceLB |

### MicroVM Pods (Cloud Hypervisor)

Shipped in `0.12.0`: a `restricted-v1` Pod can select
`runtimeClassName: cloud-hypervisor` and run inside a Cloud Hypervisor microVM
through Kata Containers `4.4.0` `runtime-rs` (`kata-clh`) and `virtiofsd`.

- Published objects: [`examples/runtimeclass-cloud-hypervisor.yaml`](./examples/runtimeclass-cloud-hypervisor.yaml) and [`examples/microvm-pod.yaml`](./examples/microvm-pod.yaml).
- Operator guide and static-subset installer: [`docs/microvm-runtime.md`](./docs/microvm-runtime.md) and [`integration/microvm/configure-cloud-hypervisor.sh`](./integration/microvm/configure-cloud-hypervisor.sh).
- `0.12.0` status: Linux `amd64`/`arm64` packaging with live `arm64` nested-KVM proof; not HA, not Kubernetes conformance, not `v1.0.0`. Firecracker, `libkrun`, and macOS `h3s agent` are not shipped.

## High availability and NodeRestriction (0.13.0)

- **Three-server Postgres HA (`KP-38`):** Three active-active `h3s server`
  instances share one Postgres primary with shared `--pki-dir`, `--token-file`
  and `--tls-san` union. Postgres CAS serialization (`FOR UPDATE`), cross-server
  Service/Node-CIDR allocation retries and read-only replica refusal keep
  multi-server writes consistent. Native Postgres TLS (`--datastore-ca-file`,
  `sslmode=disable|require|verify-ca|verify-full`) shipped in 0.14.0; `sslmode=disable`
  stays plaintext for trusted private networks. There is no read-replica
  auto-promotion and no `certificates.k8s.io/v1` CSR API. (Event-driven
  `WatchHub` and Postgres `LISTEN/NOTIFY` watch wakeup shipped in 0.15.0 — see
  below.)
- **Leader election:** `kube-system/h3s-controller-leader` Lease with the seeded
  `system:h3s:leader-elector` Role/RoleBinding gates controllers, scheduler,
  Traefik gateway listener and periodic maintenance. API serving, `/metrics` and
  embedded agents stay active-active; `SIGINT`/`SIGTERM` cancels children before
  releasing the Lease. See [`docs/ha-control-plane.md`](./docs/ha-control-plane.md)
  and [`docs/leader-election.md`](./docs/leader-election.md).
- **Agent failover and tunnel fanout:** `h3s agent --server` accepts repeated or
  comma-separated endpoints (and `config.yaml` single string or YAML list), binds
  persisted identity to the cluster CA + node + password format, fails over CA
  fetch/heartbeats/Pod sweep/proxy on transport or 5xx errors without retrying
  non-idempotent creates, and maintains one WSS tunnel per API server so
  `nodes/proxy` works through any surviving server.
- **NodeRestriction hardening:** Node identities are default-deny under additive
  RBAC, with an explicit allowlist and Node create/update guards for taints,
  scheduler-owned spec fields, restricted labels/annotations and protected
  metadata. See [`docs/node-access.md`](./docs/node-access.md).
- **Live proof:** The loopback 3-server Postgres 18 failover proof (primary +
  hot standby refusal, shared PKI/token, single leader, `kill -9` failover and
  old-leader rejoin, 3-endpoint agent failover/tunnel fanout, and live
  NodeRestriction denials including additive RBAC) is recorded in the project
  evidence for `G4a`.
- **Not shipped:** Firecracker, `libkrun`, macOS `h3s agent`, official
  Kubernetes conformance (`KP-41` Sonobuoy), 50-node soak, and `v1.0.0` remain
  reserved or unshipped. (`KP-39` static releases and the 0.14.0 GCE soak proof
  ship in 0.14.0 — see below.)

## Release artifacts, Postgres TLS, GKE join and soak (0.14.0)

- **Static `musl` attested releases (`KP-39`):** GitHub Releases publish
  `h3s-v<version>-linux-amd64` and `h3s-v<version>-linux-arm64` static `musl`
  binaries with `SHA256SUMS` and GitHub build-provenance attestations. Verify
  with `sha256sum -c SHA256SUMS` and `gh attestation verify <asset> --repo
  Hedronite/hedronetes-h3s`. The binary embeds no runtime; install optional
  host dependencies (containerd `2.3.5`, a seccomp/cgroup-v2 youki `0.7.0`,
  CNI/Flannel CNI, pause image) with the opt-in, checksum-verified
  [`integration/install-runtime.sh`](./integration/install-runtime.sh) — see
  [`docs/runtime-install.md`](./docs/runtime-install.md).
- **Native Postgres TLS:** `tokio-postgres-rustls` with the workspace
  `rustls` / `aws-lc-rs` provider. `--datastore-ca-file` (or
  `datastore-ca-file` in `config.yaml`) selects certificate verification;
  DSN `sslmode` accepts `disable`, `require`, `verify-ca`, or `verify-full`
  (absent defaults to `verify-full` with a CA file, otherwise `disable`).
  `verify-full` is recommended for HA; there is no silent downgrade. See
  [`docs/ha-control-plane.md`](./docs/ha-control-plane.md).
- **Stock-Kubernetes / GKE Standard join (`h3s agent --kubeconfig`):** Create a
  standard `kubernetes.io/kube-apiserver-client-kubelet` CSR for
  `system:node:<name>` in `system:nodes`, approve it, assemble a `0600`
  kubeconfig, and start `h3s agent --kubeconfig <path>` with no h3s server,
  token, or serving-certificate flow. The node reports `Ready`, populated
  `status.nodeInfo`, optional `--node-labels`, and renews its
  `kube-node-lease` Lease with microsecond RFC 3339 timestamps. Bound
  `TokenRequest`s send `boundObjectRef.apiVersion: v1` and omit `audiences` by
  default so the cluster issuer supplies its default audience. Step-by-step
  guide: [`docs/gke-join.md`](./docs/gke-join.md).
- **GKE join boundaries:** GKE **Standard** (not Autopilot) only; the external
  node does not add GKE CNI, kube-proxy/Service routing, or cluster DNS
  (`--service-proxy-nft` stays off); only the native `restricted-v1` Pod
  subset executes (GKE system DaemonSet Pods outside it remain unsynced); there
  is no h3s supervisor tunnel or GKE Konnectivity path for public-GKE
  `kubectl logs`/`exec` (inspect workloads with local `crictl` on the node).
- **`--max-nodes`:** `h3s server --max-nodes <1..=192>` (`max-nodes` in
  `config.yaml`, default `64`) bounds registered nodes.
- **Live proof (`G3a`):**
  - **GKE Standard `v1.34` join:** external Ubuntu 24.04 VM joined a GKE
    Standard `1.34.13` cluster with `--kubeconfig`, registered `Ready=True`
    with `nodeInfo` and `h3s.hedronite.io/role=agentic`, renewed its Lease
    across agent restart, logged zero `/v1-h3s` lines, and ran a
    GKE-scheduled `restricted-v1` Pod reading mounted ConfigMap/Secret data
    with a GKE-issued bound ServiceAccount JWT.
  - **GCE 3-server HA + Postgres 18 TLS (`KP-42`):** three `h3s server` VMs
    against one Postgres `18.7` primary with `sslmode=verify-full` (all three
    connections `ssl=t`, `TLSv1.3`) plus two `h3s agent` VMs joined to the
    three server endpoints.
  - **Idle RSS** (60 s sample, excluding containerd/youki/workloads):
    server medians `24,542` / `19,740` / `19,742` KiB; agent medians `16,752`
    / `16,640` KiB; single-node server+agent median sum **35.6 MiB** against
    the `<= 250 MiB` target.
  - **Leader failover:** three `kill -9` cycles took over in **11,443 ms**,
    **11,703 ms**, and **10,811 ms** with `leaseTransitions` advancing
    `1 -> 4`; all surviving `/readyz` and node `proxy/healthz` checks stayed
    `ok`.
  - **Churn soak:** 660 s of Pod/ConfigMap/Secret churn plus a 120 s quiet
    settle: **299 operations, 299 successes, 0 errors**; Pod Ready latency
    p50 **4,454 ms**, p95 **5,123 ms**, max **6,124 ms**; worst measured
    server+agent peak RSS sum **41.8 MiB**. Reproduce with
    [`integration/soak/gce-soak.sh`](./integration/soak/gce-soak.sh)
    (`PROJECT`, `ZONE`, `RUN_ID`, `H3S_BINARY`).
  - **Scope of the proof:** tested topology is **2 agents + 3 HA servers**,
    not a 50-node soak; it is not a Kubernetes conformance run. `v1.0.0`
    remains reserved for `KP-41` Sonobuoy `v1.34` conformance and the
    remaining backlog (Firecracker, `libkrun`, macOS `h3s agent`, 50-node
    soak).
- **Not shipped:** Firecracker, `libkrun`, macOS `h3s agent`, official
  Kubernetes conformance (`KP-41` Sonobuoy), 50-node soak, and `v1.0.0`.

## Release 0.19.0 — conformance uplift to 70/424, cap-free CoreDNS, and API surface

- **Conformance foundations (`#133`–`#136`):** pinned protobuf groups for
  conformance APIs; core/v1 `Event` wire/Table/selector support and
  scheduler-emitted Pod scheduling Events with node/scheduler RBAC grants;
  `networking.k8s.io/v1` `IngressClass`.
- **Collections, dry-run, metadata, and templates (`#137`–`#141`):**
  `DeleteCollection`, side-effect-free `dryRun=All` writes, `PodTemplate`,
  DNS-subdomain name and Secret-key validation, scoped unconditional updates,
  Namespace finalize/status handling, Endpoints strategic schema, and Table
  `406`/discovery slash normalization.
- **Convergence, security review APIs, CSR, and streaming (`#142`–`#149`):**
  Service type transitions and ledger reallocation; Service Endpoints and
  status convergence; virtual POST-only `TokenReview`, `SubjectAccessReview`,
  `SelfSubjectAccessReview`, and `LocalSubjectAccessReview` (zero storage
  writes, zero token/secret echo); `CertificateSigningRequest` CRUD/validation
  and approval subresource (PEM validation, no auto-approve/signer); Pod logs
  over HTTP/WebSocket and v5/legacy exec WebSocket framing.
- **Cap-free CoreDNS (`#150`):** default image
  `ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap`, `--coredns-image`
  override (CLI and server config YAML), and GHCR image workflow. Out-of-box
  CoreDNS reaches `Ready=True` under untouched `restricted-v1` with zero xattr
  stripping (`getfattr`/`getcap` empty) and resolves in-cluster names through
  `10.43.0.10`.
- **Conformance fixes (`#151`–`#156`):** protobuf deletes, WebSocket framing,
  list `remainingItemCount`; strategic schema/status edge cases;
  `LocalSubjectAccessReview`, Pod graceful deletion, EndpointSlice mirroring;
  `events.k8s.io/v1` Event; `ServiceCIDR` and `IPAddress`; DeleteCollection
  `409` retries, core/v1 Event `source` field selector, and `events.k8s.io/v1`
  Event list projection into core/v1 Event JSON.
- **Measured direct unproxied `v1.34.0` `[Conformance]` (`07f1a905`):**
  **70 / 424 passed** (`62` non-serial + `8` serial; **354 failed** = `237`
  Bucket A `restricted-v1` boundary + `50` Bucket B out-of-scope/PDB + `67`
  Bucket C remaining safe gaps; `0` pending); progression `24/424` baseline
  → `46/424` Run 1 → `66/424` Run 2 → **`70/424` Run 3**; `0`
  `observeEventAfterAction` hangs and `0` API chunking panics. **Not CNCF
  Certified Kubernetes**; `KP-41` remains pending; `PodDisruptionBudget` and
  `tetra-cli` `pod_profile_gen.rs` sync are slated for `v1.0.0`; CRDs,
  admission webhooks, automatic CA rotation, Firecracker, `libkrun`, macOS
  `h3s agent`, and `v1.0.0` remain unshipped. See
  [`docs/conformance.md`](./docs/conformance.md).

## Release 0.18.0 — conformance honesty, HA soak, and runtime polish

- **Out-of-box cluster defaults (`G0`):** `h3s server` seeds `default/kubernetes` Service (`10.43.0.1:443`) with Endpoints/EndpointSlice, seeds `storageclass.storage.k8s.io` `local-path` as the default StorageClass when no default exists (omitted `storageClassName` resolves to it), injects `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT` under `enableServiceLinks: false`, and falls back to `/run/systemd/resolve/resolv.conf` for `systemd-resolved` hosts.
- **Manual root CA rollover (`G1`):** multi-PEM CA trust bundles are parsed across consumers, and the offline three-phase `h3s certs rotate-ca --phase stage|cutover|finalize --confirm` workflow stages a new root CA, reissues server/admin leaves at cutover, and retires the old CA at finalize. **Rolling restarts and join-token refresh remain operator-driven; this is NOT automatic root CA rotation.** See [`docs/security-foundation.md`](./docs/security-foundation.md).
- **50-node-height runtime hardening (`G2`):** bounded Pod input/token caches with eviction, storage tombstone compaction + Postgres pool `8`/headroom `2048`, RBAC cache copy-on-write/typed parsing, and API `WATCH_HUB_CAPACITY=4096`.
- **Conformance blockers (`G3`):** Namespace admission accepts/validates all six standard `pod-security.kubernetes.io/*` labels (only `enforce` is enforced; `restricted-v1` unchanged), Node field selectors treat absent `spec.unschedulable` as `false`, and protobuf zero-default non-pointer scalars are omitted in dynamic JSON conversion while pointer booleans and empty map values remain intact.
- **Live 50-node HA Postgres `TLSv1.3` soak (`KP-42`):** 3 active-active `h3s server` processes + 50 real `h3s agent` processes on PostgreSQL 16.16 `sslmode=verify-full`; `POOL_SIZE=8` produced **27** connections all `TLSv1.3`; **50/50** nodes `Ready` in **21.648 s**; **13,650** mutating API ops (1,283 Pods, 87 Jobs, 2,715 Services) with **0 errors** and **0 crashes**; bounded post-settle RSS slopes (`-118.5 KiB/min` 3-server aggregate, `0.0 KiB/min` per-agent median); tombstone purge **110 → 0** in both registry tables; live `kill -9` leader failover in **14.563 s** with **50/50 Ready in all 53 samples**. See [`docs/ha-control-plane.md`](./docs/ha-control-plane.md).
- **Official `v1.34.0` conformance baseline (`KP-41` pending):** direct unproxied run against `https://127.0.0.1:6443`: **24 / 424 Passed, 400 Failed, 0 Pending** (20 non-serial + 4 serial), up from **0 / 424**. Failures are **221** `restricted-v1` security boundary refusals, **58** out-of-scope/unimplemented optional APIs, and **121** remaining safe API/kubelet gaps. **Not CNCF Certified Kubernetes; `v1.0.0` is not claimed.** Exact commands, CoreDNS `/coredns` `cap_net_bind_service=ep` image xattr disclosure, and full breakdown: [`docs/conformance.md`](./docs/conformance.md).

## Workloads, IPv4 NetworkPolicy, and CoreDNS add-on (0.17.0)

- **API, `/scale`, and `Table` UX:** `DaemonSet` (`apps/v1`, `ds`),
  `StatefulSet` (`apps/v1`, `sts`), `Job` (`batch/v1`), `CronJob` (`batch/v1`,
  `cj`), and `NetworkPolicy` (`networking.k8s.io/v1`, `netpol`) with
  `autoscaling/v1` `/scale` for `Deployment`/`ReplicaSet`/`StatefulSet`,
  server-side `meta.k8s.io/v1` `Table` (`-o wide`), and reserved `10.43.0.10`
  for `kube-system/kube-dns`.
- **Single-active controllers:** `DaemonSet`, `Job`, `CronJob` (zero-dep
  5-field UTC cron parser), and `StatefulSet` (`OrderedReady`/`Parallel`,
  `volumeClaimTemplates`, PVC retention policy, `RollingUpdate`/`OnDelete`) plus
  `h3s-kubelet` `spec.subdomain` DNS search and `setHostnameAsFQDN`.
- **IPv4 `NetworkPolicy` (`ip h3s_netpol`):** least-privilege node-bound
  `GET /v1-h3s/netpol` (`?watch=true`) projection keeping `NodeRestriction`
  `v1/pods` isolation intact; owned `ip h3s_netpol` table using `return`
  subchains (preventing same-node Ingress+Egress bypass) and trailing `drop`.
  **Host prerequisite:** same-node L2 bridge traffic requires `br_netfilter` and
  `net.bridge.bridge-nf-call-iptables=1`.
- **CoreDNS add-on (`--disable=coredns`):** leader-gated `get`-then-`create`
  bootstrap of `kube-system/coredns` and `Service/kube-dns` (`10.43.0.10`).
  Verified live against `h3s 0.17.0` on Linux (`7.0.0-1022-gcp`); `0.18.0`
  adds `KUBERNETES_SERVICE_HOST`/`PORT` injection under
  `enableServiceLinks: false`, the seeded `default/kubernetes`
  (`10.43.0.1:443`), and `systemd-resolved` `/run/systemd/resolve/resolv.conf`
  fallback. The upstream CoreDNS image's `/coredns` `cap_net_bind_service=ep`
  file capability remains incompatible with `restricted-v1` drop-ALL +
  `no_new_privs` and is disclosed in [`docs/conformance.md`](./docs/conformance.md).

## Live certificate hot-reload, kubectl UX, and zero CRAP debt (0.16.0)

- **Live `#40` leaf/node/admin cert rotation:** `ReloadableServerCert` and
  `ReloadableClientCert` hot-swap serving TLS leaves, node client certs, and
  WSS supervisor tunnel certs without restarting `h3s server` or `h3s agent`.
  Enrolled nodes renew via authenticated `POST /v1-h3s/renew`
  (`system:node:<name>`, `403` on non-node/cross-node callers); `h3s server`
  atomically rewrites admin kubeconfig (`0600`). Root CA key rotation is NOT
  automatic and remains a manual maintenance procedure.
- **Stock `kubectl` UX:** discovery advertises standard `shortNames` (`po`,
  `svc`, `no`, `cm`, `sa`, `ns`, `deploy`, `rs`, `pv`, `pvc`, `sc`, `ing`), and
  server-side `meta.k8s.io/v1` `Table` responses render full columns (`READY`,
  `STATUS`, `RESTARTS`, `TYPE`, `CLUSTER-IP`, `PORT(S)`, `UP-TO-DATE`,
  `AVAILABLE`, `DATA`, `AGE`, plus `-o wide` `IP`, `NODE`, `SELECTOR`).
- **Native agent default DNS:** `h3s agent` defaults `--cluster-dns` to
  `10.43.0.10` in native join mode (`--kubeconfig` mode remains unset unless
  explicitly passed).
- **Workspace CRAP & coverage:** `0` handwritten production functions `> 9.0`
  CRAP across all 13 workspace crates; 12 of 13 crates carry empty `coverage`
  debt (`h3s-storage` keeps `geode.rs` and `postgres.rs` baselines). Deferred
  non-handwritten exceptions: `h3s-api/src/pod_profile_gen.rs`,
  `h3s-cri/build.rs::main`, and `h3s-storage/src/geode.rs`.

## Event-driven performance and typed kubelet FSM (0.15.0)

- **Event-driven control plane and data plane:** `WatchHub` broadcast replaces
  50 ms MVCC polling loops on SQLite (with a WAL reader pool) and Postgres (with
  a connection pool and `LISTEN h3s_registry` / `NOTIFY` wakeup plus reconnect
  resync). RBAC, ServiceAccount, and Node-ref caches eliminate repeated per-call
  scans. Scheduler, controllers, kube-proxy, and kubelet run watch-driven
  reconciliation with zero idle polling wait, and `volumes::prepare` offloads
  blocking filesystem I/O via `tokio::task::spawn_blocking`.
- **Typed Pod/Container FSM (`#46`):** `h3s-kubelet::fsm` introduces pure,
  `#[non_exhaustive]` `PodRuntimeState`, `ContainerState`, `PodEvent`, and
  `PodEffect` transitions wired into `Runtime::sync` and service handlers.
- **Measured `v0.14.0` → `v0.15.0` results** (static `musl` stripped binaries,
  loopback SQLite/Postgres release benchmarks, and live GCE 3-server HA +
  Postgres `18.7` TLS `verify-full` soak with **2 agents + 3 HA servers**):

| Metric | `v0.14.0` | `v0.15.0` |
| --- | :---: | :---: |
| Static `musl` `linux-amd64` | ~40 MiB (unstripped) | **26.82 MiB** (`28,118,640` B, stripped) |
| Static `musl` `linux-arm64` | — | **21.59 MiB** (`22,642,224` B, stripped) |
| SQLite 10 idle watchers (`changes()` QPS) | `187.0/s` | **`0.00/s`** (`0.000` CPU s over 3 s) |
| SQLite `PUT -> watch` (50 sequential) | `p50 53.1 ms` | **`p50 1.523 ms`** (`min 1.150`, `p95 3.196`, `max 4.749 ms`) |
| Postgres `18.6` `TLSv1.3` `LISTEN/NOTIFY` | 50 ms poll | **`p50 1.708 ms`** (`p95/max 2.886 ms`) |
| Scheduler Pod create→bind (20 sequential) | `p50 2,035.3 ms` | **`p50 2.279 ms`** (`min 1.721`, `p95 3.918`, `max 4.320 ms`) |
| GCE Postgres `18.7` `pg_stat_ssl` | 3 rows `TLSv1.3` | **15 rows** (pooled, 5/server) `ssl=t, TLSv1.3` |
| GCE idle server+agent median RSS sum | `35.6 MiB` | **`29.5 MiB`** (`30,220` KiB; target `<= 250 MiB`) |
| GCE `3× kill -9` leader takeovers | `11,443` / `11,703` / `10,811` ms | `10,503` / `15,039` / `12,074` ms (`leaseTransitions 1 -> 4`) |
| GCE 660 s churn + 120 s settle | `299` ops, `0` errors | **`994` ops, `994` successes, `0` errors** |
| GCE Pod Ready latency | `p50 4,454` / `p95 5,123` / `max 6,124` ms | **`p50 988` / `p95 1,247` / `max 2,610` ms** |
| GCE worst soak server+agent peak RSS sum | `41.8 MiB` | **`65.7 MiB`** (`67,232` KiB; target `<= 250 MiB`) |

- **Honest RSS slope note:** Under 3.32× higher churn (`994` vs `299` ops in
  660 s), observed soak RSS slopes were `1,135–1,825 KiB/min` on servers and
  `297–313 KiB/min` on agents; leader `s2` peaked at `50,264` KiB and settled
  to median `45,888` KiB during the 120 s quiet window. Monitor in any future
  multi-hour or 50-node soak.
- **Not in this release:** 50-node soak (tested topology is **2 agents + 3 HA
  servers**), official Kubernetes conformance (`KP-41` Sonobuoy), cert
  hot-reload (`#40`), Firecracker, `libkrun`, macOS `h3s agent`, and `v1.0.0`.

## Add-ons

- Flavor follows k3s: optional cluster add-ons manifest-managed by the server, each skippable with `--disable=`.
- **Shipped today:** `h3s server --disable-agent`, and the packaged add-ons **Traefik + ServiceLB + CoreDNS** (all default-on; `--disable=traefik,servicelb,coredns` opts out — see [Shipped](#shipped)).
- **CoreDNS:** leader-gated, idempotent `get`-then-`create` (plus `409` race handling) bootstrapper creating `kube-system/coredns` (`ServiceAccount`, `ConfigMap`, `Deployment` on non-privileged `:1053` under `restricted-v1`), `ClusterRole`/`ClusterRoleBinding system:coredns`, and `Service kube-system/kube-dns` (`10.43.0.10`, `53/UDP -> 1053`, `53/TCP -> 1053`, `9153/TCP -> 9153`). Live `0.17.0` proof verified `CoreDNS-1.11.3` resolving headless `StatefulSet` pods and `kube-dns` using the auto-bootstrapped SA token. `0.18.0` adds `KUBERNETES_SERVICE_HOST`/`PORT` injection under `enableServiceLinks: false`, seeds `default/kubernetes` (`10.43.0.1:443`), and adds the `systemd-resolved` resolv.conf fallback. `0.19.0` defaults to the cap-free image `ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap` (`--coredns-image` override), which reaches `Ready=True` under untouched `restricted-v1` with zero xattr stripping (`getfattr`/`getcap` empty). The upstream image's `/coredns` `cap_net_bind_service=ep` incompatibility under `restricted-v1` remains disclosed in [`docs/conformance.md`](./docs/conformance.md).
- **`--disable=`** (k3s-style, comma-separated add-on names): shipped for `traefik`, `servicelb`, and `coredns`; see `SPEC.md` §12.
- **Flannel:** an explicit host daemon (systemd unit via the Nix flake), not a h3s add-on and never a DaemonSet. Run it per node yourself. See [`docs/addons.md`](./docs/addons.md).

## Platform services (Facet, Geode, HedronDB)

Deploy as **shared cluster services** — not per-agent PVCs:

- **[Facet](https://github.com/VirtualMachinist/facet)** — API recipe and run-history client. Agents call the cluster, and Geode, through Facet. `geode agent serve` is already driven from a Facet collection.
- **[Geode](https://github.com/Hedronite/geode)** — custody. Secret encryption at rest uses Geode `seal` / `open` (GDE1). h3s does not grow a second cipher.
- **[HedronDB](https://github.com/VirtualMachinist/hedrondb)** — durable intent store with HQL.

Agents reach them via normal Services and workload identity; platform durability does not require mounting a store PVC into every agent Pod.

## Binary

```text
h3s server   # control plane + datastore + supervisor (+ embedded agent)
h3s agent    # kubelet + kube-proxy + CNI + runtime + tunnel client (no datastore)
```

```bash
cargo run -p h3s -- --help
cargo run -p h3s -- server --help
cargo run -p h3s -- agent --help
```

## Shipped

The first three ship in tag `v0.11.0`. They were not in tag `v0.10.0`. The Postgres store and the durability commands ship in tag `v0.11.1`. Each row cites the commit that shipped the behavior.

- **Traefik and ServiceLB.** Shipped on `20abf97662a0c191ec1ba7ede78820ed9d9c6e02`, merged `1fe27f507fe249b00473f79ae20a1f66870ced88`. Default-on packaged add-ons: a LoadBalancer Service receives an address, an Ingress is served, and `--disable=traefik,servicelb` leaves both off.
- **Server-Side Apply.** Shipped on `c3fd6b5be3649ee4cea272d699f4f7174502d990`, merged `c76d4f6d87bf1795780af3857dfb21e397c7ffad`. Field managers; `kubectl apply --server-side` works.
- **Secrets encryption at rest.** Shipped on `43548fc5de88374dc2c9a8bb4d8998aae3808dbc`, merged `beaad03297300a9d84508cedd242163427797247`. Secret payloads sealed with Geode `seal` / `open`; Facet is the agent path to that vault; h3s grows no second cipher.
- **Multi-server Postgres store.** `PostgresStore` on `tokio-postgres` shipped on `174367d34e643b78a3e5a654b02e460de5ada3bf`: a revision, conflict on a stale `resourceVersion`, watch resume, compaction failing the old watch, and a Geode seal whose plaintext is absent from a raw SQL read and returned by `open`.
- **`--store=postgres`.** Shipped on `512f220de42ed989f937ad7625a7de732247797b`: requires `--datastore-endpoint` with a `postgres://` URL and talks to one Postgres primary; two `h3s server` processes share it — a create on the first is read on the second. SQLite stays the one-server default. `--secrets-encryption` on that store uses the existing Geode sealer. etcd, MySQL, and Xline are not implemented; `h3s agent` has no datastore.

## Durability

Shipped in tag `v0.11.1` on `e7e3d467b478a875bb7df818ef67bb38ed1d5c7a` (graded `e7e3d46`, merged in PR #66 on `e45c1764e49ccf4e5da61dd060f77ee6e74002d6`). This is not the HA milestone.

- **Token rotation.** `h3s token rotate --data-dir DIR` replaces `DIR/server/node-token` with one new value that passes `valid_token` (32–256 printable ASCII). It refuses while `DIR/server/db/.registry.lock` or `DIR/server/.node-token.lock` is held, does not log the secret, and prints the new secret once on stdout. After the next `h3s server` start, a join presenting the previous token fails and a join presenting the new token passes. No TTL; no second token stays valid.
- **Offline backup.** `h3s backup --data-dir DIR --output DEST` refuses while the registry lock is held; `DEST` must not already exist. The copy is `server/db/h3s.db`, `h3s.db-wal` and `h3s.db-shm` when those files exist, `server/tls/`, `server/ca.crt`, and `server/node-token` — not containerd or the rest of the runtime.
- **Restore.** `h3s restore --data-dir DIR --from DEST` refuses while the registry lock is held and puts that same set back; a throwaway server on the restored dir then answers `/readyz` with `ok`.
- **Upgrade, written only.** An upgrade is: stop, replace the `h3s` binary, start with the same data dir and the same flags. No schema-jump drill (e.g. 0.9.1 → 0.11) is described.

## Store maintenance

Shipped on `e64c14c4fa9b00035a6f65fcf2ef974ed354464c` (graded `e64c14c`, merged in PR #71 on `ffca6f4782732c960095a443ebf3b60090d16391`; `Storage::maintain` from `b700925`, merged in PR #70). Cargo stayed `0.11.1` at that slice. No tag. This is not the HA milestone.

- **Startup compact.** After the store opens and before `Api::new`, `h3s server` awaits `store.maintain(1024)`. `maintain` reads the head. When `current - 1024` is above the compacted floor, it calls the existing `compact` with that revision; otherwise the floor stays. It never compacts to the head. A store error from this call fails server start. A throwaway SQLite server seeded to a head of at least 1026 answers `/readyz` with `ok` and returns HTTP 410 for `resourceVersion=1`.
- **60 second task.** After that call, a spawned task calls `maintain(1024)` every 60 seconds. An error there is logged and does not stop the API.
- **Lease-row GC.** `maintain` deletes `registry_leases` rows whose `expires_ms` is at or before now, on SQLite and on Postgres, and returns the count. It does not delete registry objects. Leases stay unattached to keys.
- **Watch (historical at `e64c14c`; replaced in `0.15.0`).** At `e64c14c`, SQLite and Postgres watches slept 50 ms on a short MVCC page. `0.15.0` replaces both polling loops with `WatchHub` broadcast and Postgres `LISTEN h3s_registry` / `NOTIFY` wakeup with reconnect resync.

## In Development

- Full Kubernetes conformance (`KP-41` remains pending; measured `v1.34.0`
  direct unproxied scorecard `70 / 424` at `v0.19.0` in
  [`docs/conformance.md`](./docs/conformance.md)) and release backlog beyond
  the shipped 0.19.0 conformance uplift/soak baseline (see [Status](#status)).
  `PodDisruptionBudget` and `tetra-cli` `pod_profile_gen.rs` sync are slated
  for `v1.0.0`; CRDs and admission webhooks are not shipped.
- Ingress via Traefik shipped (see [Shipped](#shipped)); mesh and GitOps in development.
- Seamless Kubernetes integration.

## Status

**v0.9.0** is the first release that actually runs a cluster. **v0.9.1** is the structure substrate (split API dispatch, one PodRuntimeProfile, restarting supervisor). **v0.10.0** is the k3s-shaped single-server release: default Pods, bound ServiceAccount tokens, ClusterIP and NodePort, local-path PVC, and an API that survives controller death. One SQLite server. Not HA. **v0.11.0** adds Server-Side Apply, opt-in Geode secrets encryption, and default-on Traefik and ServiceLB. Store posture: one `h3s server` uses SQLite (shipped default); more than one `h3s server` shares one Postgres primary with `--store=postgres` plus `--datastore-endpoint` (shipped on `512f220de42ed989f937ad7625a7de732247797b`; `PostgresStore` on `tokio-postgres` shipped on `174367d34e643b78a3e5a654b02e460de5ada3bf`; two servers, no HA — no leader election, no automatic failover, no read replica); `--secrets-encryption` on that store seals Secret payloads with Geode; etcd, MySQL, and Xline stay not implemented; `h3s agent` has no datastore. Jev, HedronDB, and pgvector are companion products, not h3s store features. **v0.11.1** is the tag for that Postgres store and for `h3s token rotate`, `h3s backup`, and `h3s restore`. **v0.12.0** adds SQLite/Postgres GC maintenance, Rust-TOPS 0.7.0 adoption, the `node.k8s.io/v1` `RuntimeClass` API with admission, NodeAuthorizer read-only access and scheduler placement, dynamic kubelet CRI runtime handlers (`--default-runtime-handler`, `h3s runtime-info`), and Cloud Hypervisor microVM Pod packaging proven live on a nested-KVM `arm64` guest. **v0.13.0** adds three-server Postgres HA with shared PKI/token, CAS serialization and read-only replica refusal, `kube-system/h3s-controller-leader` Lease election and single-active gating, multi-endpoint agent failover with per-server WSS tunnel fanout, and default-deny `NodeRestriction` hardening, proven live on a zero-VM loopback 3-server Postgres 18 failover run. **v0.14.0** adds static `musl` `amd64`/`arm64` attested GitHub Release binaries (`KP-39`) with the opt-in external lazy runtime installer, native `rustls` Postgres TLS (`--datastore-ca-file`, `sslmode=disable|require|verify-ca|verify-full`), stock-Kubernetes/GKE Standard `v1.34` `h3s agent --kubeconfig` join mode with `status.nodeInfo`, `--node-labels` and default-omitted `TokenRequest` audience, `--max-nodes` (`1..=192`, default `64`), and live GKE Standard `v1.34` join plus GCE 3-server Postgres 18 TLS/soak proofs (3 servers + 2 agents; idle server+agent median 35.6 MiB, 3 `kill -9` failovers in 10.8–11.7 s, 299/299 churn operations over 11 minutes + 2 minute settle). Firecracker, `libkrun`, and macOS `h3s agent` are not shipped. Further stress testing is still needed before recommending it for production despite internal use. **v0.15.0** replaces 50 ms MVCC polling loops with event-driven `WatchHub`, SQLite WAL reader pool, Postgres connection pool + `LISTEN/NOTIFY` wakeup with reconnect resync, RBAC/ServiceAccount/Node-ref caches, watch-driven scheduler/controllers/proxy/kubelet, `spawn_blocking` volume prep, and the `#46` typed Pod/Container FSM. Stripped static `musl` binaries measure **26.82 MiB** (`linux-amd64`) and **21.59 MiB** (`linux-arm64`). Loopback release benchmarks measure SQLite `PUT -> watch` `p50 1.523 ms` (`0.000` idle CPU s across 10 watchers; `187.0/s -> 0.00/s` DB `changes()` QPS), Postgres `18.6` `TLSv1.3` `LISTEN/NOTIFY` `p50 1.708 ms`, and scheduler Pod create→bind `p50 2.279 ms` (down from `2,035.3 ms`). Live GCE 3-server HA + Postgres `18.7` TLS `verify-full` soak (2 agents + 3 HA servers) measured **15** pooled `TLSv1.3` connections, **29.5 MiB** idle server+agent median RSS, 3 `kill -9` failovers in `10.5–15.0 s`, and **994/994** churn operations with **0** errors (Pod Ready `p50 988 ms`, `p95 1,247 ms`, `max 2,610 ms`; worst soak peak RSS sum **65.7 MiB**; observed churn RSS slopes `1,135–1,825 KiB/min` servers / `297–313 KiB/min` agents). **v0.16.0** ships live `#40` serving/node/admin certificate renewal and hot-reload (authenticated `POST /v1-h3s/renew`, atomic `0600` admin kubeconfig rewrite; root CA rotation remains manual), stock `kubectl` discovery `shortNames` and server-side `meta.k8s.io/v1` `Table` (`-o wide`) formatting, default `--cluster-dns 10.43.0.10` on native `h3s agent`, deterministic `h3s-proxy` and `gce-soak.sh` fixes, and `0` handwritten production functions `> 9.0` CRAP across all 13 workspace crates (deferring only generated `pod_profile_gen.rs`, `h3s-cri/build.rs::main`, and `h3s-storage/src/geode.rs` stubs). Verified on loopback with live `cert_reload` tests and stock `kubectl v1.35.3`. **v0.17.0** added workloads (`DaemonSet`, `StatefulSet`, `Job`, `CronJob`), IPv4 `NetworkPolicy`, and the CoreDNS add-on. **v0.18.0** adds out-of-box `default/kubernetes` (`10.43.0.1:443`) and default `local-path` StorageClass, `KUBERNETES_SERVICE_*` injection and `systemd-resolved` resolv.conf fallback, multi-PEM CA trust bundles and manual operator-driven three-phase `h3s certs rotate-ca` (rolling restarts and join-token refresh are operator-driven; **NOT automatic root CA rotation**), bounded kubelet caches, storage tombstone compaction + Postgres pool tuning, RBAC cache hardening, `G3` admission/protobuf fixes, the measured live 50-node HA Postgres `TLSv1.3` soak (50/50 Ready in 21.648 s, 13,650 ops, 0 errors, tombstone purge 110 → 0, 14.563 s `kill -9` failover), and the honest direct unproxied official `v1.34.0` `[Conformance]` baseline (**24 / 424 passed; 221 `restricted-v1` boundary, 58 out-of-scope, 121 safe gaps; not CNCF Certified Kubernetes; `KP-41` pending**). **v0.19.0** adds PRs `#133`–`#156`: pinned protobuf groups, core/v1 + `events.k8s.io/v1` Events with list projection and live scheduler events, `IngressClass`, `PodTemplate`, `ServiceCIDR`/`IPAddress`, `CertificateSigningRequest` CRUD/approval (no auto-approve/signer), virtual POST-only `TokenReview`/`SAR`/`SSAR`/`LSAR` (zero storage writes, zero token echo), `DeleteCollection`, `dryRun=All`, Service transitions/Endpoints convergence, Pod logs/exec WebSocket streaming, `NodeAuthorizer` own-node core/v1 Event writes with Pod deletecollection deny, Namespace `/status` PSA revalidation, cap-free CoreDNS default image (`ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap`, `--coredns-image`), and an out-of-box `restricted-v1`-compliant CoreDNS proof; the direct unproxied official `v1.34.0` `[Conformance]` score rises **24/424 → 46/424 → 66/424 → 70/424** (**62 non-serial + 8 serial passed; 354 failed = 237 Bucket A `restricted-v1` boundary + 50 Bucket B out-of-scope/PDB + 67 Bucket C remaining safe gaps; 0 pending; 0 `observeEventAfterAction` hangs; 0 API chunking panics**). **Not CNCF Certified Kubernetes; `KP-41` remains pending.** **`v1.0.0` is not claimed; PodDisruptionBudget and `tetra-cli` `pod_profile_gen.rs` sync are slated for `v1.0.0`; CRDs, admission webhooks, automatic CA rotation, IPv6 `NetworkPolicy`, Firecracker, `libkrun`, and macOS `h3s agent` remain unshipped.**

A multi-node h3s cluster — native `server` + separate `agent` — runs workloads with stock `kubectl` and Helm. Proven on Colima VMs running NixOS, Debian, and Fedora.

## License

Apache-2.0
