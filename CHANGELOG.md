# Changelog

All notable changes to h3s are recorded here. The version is the git tag,
the Cargo workspace version, and `h3s --version`.

## 0.14.0 — 2026-12-20

Compatible additions on 0.x. Not Kubernetes conformance. Not `v1.0.0`.

### Added

- **Static `musl` attested releases (`KP-39`):** GitHub Releases publish
  static `musl` Linux `amd64` and `arm64` binaries
  (`h3s-v<version>-linux-amd64`, `h3s-v<version>-linux-arm64`) with
  `SHA256SUMS` and build-provenance attestations (`gh attestation verify`). The
  binary embeds no runtime; `integration/install-runtime.sh` is the opt-in,
  checksum-verified external installer for containerd `2.3.5`, a
  seccomp/cgroup-v2 youki `0.7.0`, CNI and Flannel CNI
  (`docs/runtime-install.md`).
- **Native Postgres TLS:** `tokio-postgres-rustls` with the workspace
  `rustls`/`aws-lc-rs` provider, `--datastore-ca-file` (and
  `datastore-ca-file` in `config.yaml`), and DSN
  `sslmode=disable|require|verify-ca|verify-full` (absent defaults to
  `verify-full` with a CA file, otherwise `disable`; no silent downgrade).
- **Stock-Kubernetes / GKE Standard join (`h3s agent --kubeconfig`):** join an
  existing Kubernetes or GKE Standard `v1.34` cluster with an approved
  `kubernetes.io/kube-apiserver-client-kubelet` node CSR and `0600` kubeconfig
  — no h3s server, token, serving-certificate flow, cluster CA private key or
  `/v1-h3s` route. Reports `status.nodeInfo` and `--node-labels`; Lease
  `renewTime` uses RFC 3339 microsecond precision; bound `TokenRequest`s send
  `boundObjectRef.apiVersion: v1` and omit `audiences` by default so the
  cluster issuer supplies its default audience. Guide: `docs/gke-join.md`.
- **`--max-nodes`:** `h3s server --max-nodes <1..=192>` (`max-nodes` in
  `config.yaml`, default `64`) bounds registered nodes.
- **Live proofs:** GKE Standard `1.34.13` external-VM join (`Ready=True`,
  `nodeInfo`, `h3s.hedronite.io/role=agentic`, Lease renewal across restart,
  zero `/v1-h3s` log lines, GKE-scheduled `restricted-v1` Pod reading
  ConfigMap/Secret data with a GKE-issued bound ServiceAccount JWT) and a GCE
  3-server HA + Postgres `18.7` TLS `verify-full` soak proof (`ssl=t`,
  `TLSv1.3` on all three connections) with 2 agents:
  - Idle RSS (60 s, excluding containerd/youki/workloads): server medians
    `24,542` / `19,740` / `19,742` KiB; agent medians `16,752` / `16,640` KiB;
    single-node server+agent median sum **35.6 MiB** vs `<= 250 MiB` target.
  - Leader failover: three `kill -9` cycles took over in **11,443 ms**,
    **11,703 ms**, and **10,811 ms** (`leaseTransitions` `1 -> 4`); surviving
    `/readyz` and node `proxy/healthz` stayed `ok`.
  - Churn soak (660 s churn + 120 s quiet settle): **299 operations, 299
    successes, 0 errors**; Pod Ready p50 **4,454 ms**, p95 **5,123 ms**, max
    **6,124 ms**; worst measured server+agent peak RSS sum **41.8 MiB**.
    Reusable script: `integration/soak/gce-soak.sh`.
  - Tested topology is **2 agents + 3 HA servers**, not a 50-node soak.

### Changed

- Workspace and member Cargo pins bumped from `0.13.0` to `0.14.0`; `h3s
  --version` reports `h3s 0.14.0`.
- README, SPEC §16, `docs/ha-control-plane.md` and `docs/gke-join.md` updated
  with measured 0.14.0 results and honest boundaries.

### Not in this release

No GKE Autopilot, no GKE CNI/Service proxy/cluster DNS integration on the
external node, no public-GKE Konnectivity `kubectl logs`/`exec` path, no
Firecracker, no `libkrun`, no macOS `h3s agent`, no official Kubernetes
conformance (`KP-41` Sonobuoy), no 50-node soak, no read-replica
auto-promotion, no Postgres `LISTEN/NOTIFY` watch cache, no
`certificates.k8s.io/v1` CSR API, and no crates.io upload.

## 0.13.0 — 2026-12-20

Compatible additions on 0.x. Not Kubernetes conformance. Not `v1.0.0`.

### Added

- **Multi-server HA (`KP-38`, G0–G4):** Postgres CAS serialization with
  `registry_meta ... FOR UPDATE`, shared `--pki-dir` / `--token-file` /
  `--tls-san` provisioning, cross-server Service and Node-CIDR allocation
  retries, read-only replica refusal before schema DDL, and a zero-VM loopback
  3-server Postgres 18 failover proof.
- **Leader election and single-active gating (G2):** `coordination.k8s.io/v1`
  Lease `kube-system/h3s-controller-leader`, seeded least-privilege
  `system:h3s:leader-elector` RBAC, unique per-process `holderIdentity`, CAS
  acquire/renew/release, and leader-only controllers, scheduler, Traefik gateway
  listener and periodic maintenance while APIs, `/metrics` and embedded agents
  stay active-active.
- **NodeRestriction hardening (G1):** Default-deny node authorizer allowlist and
  Node create/update admission guards for taints, scheduler-owned spec fields,
  restricted labels/annotations and protected metadata, including under additive
  RBAC. The `certificates.k8s.io/v1` CSR API remains not shipped.
- **Agent failover and tunnel fanout (G3):** Repeated/comma `--server` and YAML
  list configuration, CA/node-bound persisted identity migration, sticky
  endpoint failover with bounded backoff (no silent non-idempotent create
  retries), and one independent WSS tunnel worker per API server so
  `nodes/proxy` works through any surviving server.
- **Documentation and release prep (G4):** `docs/ha-control-plane.md`,
  multi-endpoint/shared-PKI updates in agent and supervisor docs, HA cross-links
  in scheduler/workload docs, and workspace version `0.13.0`.

### Not in this release

No `certificates.k8s.io/v1` CSR API, no Postgres `LISTEN/NOTIFY` watch cache,
no read-replica auto-promotion, no Firecracker, no `libkrun`, no macOS
`h3s agent`, no official Kubernetes conformance, no musl release automation
(`KP-39`), no Sonobuoy (`KP-41`), no soak (`KP-42`), and no crates.io upload.

## 0.12.0 — 2026-12-17

Compatible additions on 0.x. Not HA. Not conformance. Not `v1.0.0`.

### Added

- GC maintenance: `h3s server` compacts SQLite/Postgres MVCC history at startup
  and every 60 seconds, and `Storage::maintain` removes expired lease rows
  without changing the 50 ms watch poll.
- Rust-TOPS 0.7.0 adoption: per-crate gates and `h3s-kubelet` reconciled to the
  `library-util` class (CRAP agent 6, human 4).
- `node.k8s.io/v1` `RuntimeClass` API with admission, immutable lowercase DNS
  label handlers, fail-closed overhead, NodeAuthorizer read/list/watch-only
  access, scheduler placement, and Pod/Deployment/ReplicaSet templates.
- Kubelet dynamic CRI `runtime_handler` resolution from Pod RuntimeClass,
  fail-closed missing/invalid/unreported handlers, `--default-runtime-handler`
  / `default-runtime-handler` config, and `h3s runtime-info` reporting CRI
  `runtime_handlers` names and feature flags.
- Cloud Hypervisor microVM Pods: Kata Containers `4.4.0` `runtime-rs` and
  `virtiofsd` static-subset packaging with SHA-256 verified `amd64`/`arm64`
  archives, `examples/runtimeclass-cloud-hypervisor.yaml`,
  `examples/microvm-pod.yaml`, `docs/microvm-runtime.md`, and live KVM
  end-to-end proof on a nested-KVM `arm64` guest (upstream `clh-runtime-rs`
  declares `amd64`; Firecracker, `libkrun`, and macOS `h3s agent` are not
  shipped).

### Not in this release

No Firecracker, no `libkrun`, no macOS `h3s agent`, no HA leader election, no
Kubernetes conformance, and no crates.io upload.

## 0.11.1 — 2026-10-02

Compatible additions on 0.x. Not HA. Not conformance. Not `v1.0.0`.

### Added

- `--store=postgres` with `--datastore-endpoint` talks to one Postgres primary. Two `h3s server` processes share that primary. SQLite stays the one-server default. `PostgresStore` shipped on `174367d34e643b78a3e5a654b02e460de5ada3bf`. The server flag shipped on `512f220de42ed989f937ad7625a7de732247797b` (PR #62, merge `8bae4b55c48e0e46303a1e01310713b551970f2a`).
- `h3s token rotate` replaces `server/node-token` with one new token. It refuses a held registry lock or token lock, prints the secret once, and does not log it. After the next `h3s server` start the old token fails and the new token passes. No TTL.
- `h3s backup` and `h3s restore` copy the SQLite registry, its wal and shm files when present, `server/tls/`, `server/ca.crt`, and `server/node-token`. Not containerd. Graded on `e7e3d467b478a875bb7df818ef67bb38ed1d5c7a`, merged `e45c1764e49ccf4e5da61dd060f77ee6e74002d6` (PR #66).

### Changed

- The documented SQLite backup is the offline `h3s backup` / `h3s restore` pair. The upgrade sentence is written only: stop, replace the `h3s` binary, start with the same data dir and the same flags. Graded on `beddf9460e37cc20c3fb9263a7d125d1a65f5d36`, merged `571247a46ac0d371fa7af0dee6324cd1621eae8a` (PR #67).

### Not in this release

No leader election, no automatic failover, no read replica, no `h3s etcd-snapshot`, no etcd, MySQL, or Xline, no Kubernetes conformance, and no crates.io upload.

## 0.11.0 — 2026-10-01

Server-Side Apply, opt-in Geode secrets encryption, and default-on Traefik and ServiceLB. Tag `v0.11.0` at `ffd9b36e0253b42db297afdaa357902963a9d8da`. Not HA.
