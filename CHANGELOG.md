# Changelog

All notable changes to h3s are recorded here. The version is the git tag,
the Cargo workspace version, and `h3s --version`.

## [0.19.0] - 2027-01-01

Conformance uplift to **70 / 424** passed, cap-free out-of-box CoreDNS,
security review APIs, CSR approval, streaming logs/exec, and the
conformance-oriented API surface across PRs **#133–#156**. **Not CNCF
Certified Kubernetes; `KP-41` remains pending; not `v1.0.0`.**

### Added

- **Conformance foundations (#133, #134, #135, #136):** pinned protobuf
  groups for conformance APIs; core/v1 `Event` wire format, `Table`, and field
  selectors; `networking.k8s.io/v1` `IngressClass`; scheduler-emitted Pod
  scheduling Events with node/scheduler RBAC grants.
- **Collections, dry-run, metadata, and templates (#137, #138, #139, #140,
  #141):** `DeleteCollection`; side-effect-free `dryRun=All` writes;
  `PodTemplate`, DNS-subdomain name and Secret-key validation; scoped
  unconditional updates, Namespace finalize/status, and Endpoints strategic
  schema; `406` for unsupported `Table` accepts and discovery slash
  normalization.
- **Service convergence and streaming (#142, #143, #148, #149):** Service type
  transitions with ledger reallocation; Service Endpoints and status
  convergence; Pod logs over HTTP and WebSocket with full log options; v5 and
  legacy Pod exec WebSocket framing hardening.
- **Virtual review APIs, CSR CRUD, and approval (#144, #145, #146, #147):**
  virtual POST-only `TokenReview`, `SubjectAccessReview`,
  `SelfSubjectAccessReview`, and `LocalSubjectAccessReview` (zero storage
  writes, zero token/secret echo); `certificates.k8s.io/v1`
  `CertificateSigningRequest` CRUD/validation with base64→PEM request parsing,
  signer/usage validation, immutable spec fields, and explicit `/approval` and
  `/status` subresources (no auto-approve or automatic signer).
- **Cap-free CoreDNS and out-of-box proof (#150):** default
  `ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap`, `--coredns-image`
  CLI/config override, and GHCR workflow; out-of-box CoreDNS reaches
  `Ready=True` under untouched `restricted-v1` with zero xattr stripping
  (`getfattr`/`getcap` empty) and resolves in-cluster names via `10.43.0.10`.
- **Conformance fixes (#151, #152, #153, #154, #155, #156):** protobuf
  deletes, WebSocket framing, list `remainingItemCount`; strategic
  schema/status edge cases; `LocalSubjectAccessReview`, Pod graceful delete,
  EndpointSlice mirroring; `events.k8s.io/v1` Event support; `ServiceCIDR` and
  `IPAddress`; DeleteCollection `409` retries, core/v1 Event `source` field
  selector, and `events.k8s.io/v1` Event list projection into core/v1 Event
  JSON lists with duplicate suppression.
- **Conformance evidence (`docs/conformance.md`):** direct unproxied official
  Kubernetes `v1.34.0` `[Conformance]` scorecard at `07f1a905`: **70 / 424
  passed** (`62` non-serial + `8` serial; **354 failed** = `237` Bucket A
  `restricted-v1` boundary + `50` Bucket B out-of-scope/PDB + `67` Bucket C
  remaining safe gaps; `0` pending). Progression: `24/424` baseline →
  `46/424` Run 1 → `66/424` Run 2 → `70/424` Run 3; `0`
  `observeEventAfterAction` hangs, `0` API chunking panics, and live
  `h3s-scheduler` core/v1 Events shown by `kubectl describe pod` /
  `kubectl get events -A`.
- **Security documentation (`docs/security-foundation.md`):** documented
  virtual POST-only TokenReview/SAR/SSAR/LSAR boundaries, CSR PEM validation
  with no auto-approve/signer, NodeAuthorizer own-node core/v1 Event writes
  and Pod deletecollection deny, Namespace `/status` PSA revalidation, and
  untouched `restricted-v1` with cap-free CoreDNS.

### Changed

- Workspace and internal `h3s-*` Cargo pins bumped from `0.18.0` to `0.19.0`
  (external dependency versions unchanged in `Cargo.lock`); `h3s --version`
  reports `h3s 0.19.0`.
- Updated `README.md`, `SPEC.md` §16, `docs/conformance.md`,
  `docs/security-foundation.md`, and the `k3s-parity` acceptance record with
  the measured `v0.19.0` scorecard and honest boundaries. README hero/badge
  layout preserved.

### Known Boundaries

- `h3s` is **not CNCF Certified Kubernetes**; `KP-41` remains pending and
  `v1.0.0` is not claimed.
- `PodDisruptionBudget` and `tetra-cli` `pod_profile_gen.rs` sync are slated
  for `v1.0.0`; CRDs, admission webhooks, automatic CA rotation, IPv6
  `NetworkPolicy`, Firecracker, `libkrun`, and macOS `h3s agent` remain
  unshipped.
- `restricted-v1` is untouched; the remaining `354` failures are explicit
  (`237` Bucket A security-boundary refusals, `50` Bucket B out-of-scope/PDB,
  `67` Bucket C remaining safe gaps).

## [0.18.0] - 2026-12-31

Conformance honesty, manual root CA rollover CLI, runtime/HA hardening, and the
live 50-node HA Postgres `TLSv1.3` soak. **Not CNCF Certified Kubernetes;**
official Kubernetes `v1.34.0` `[Conformance]` baseline is **24 / 424 passed**
(`KP-41` remains pending). **Not `v1.0.0`.**

### Added

- **G0 — out-of-box defaults (#121, #122, #123):** seeded
  `default/kubernetes` Service (`10.43.0.1:443`) with Endpoints/EndpointSlice;
  default `local-path` StorageClass when no operator default exists (omitted
  `storageClassName` resolves to it); `KUBERNETES_SERVICE_HOST`/
  `KUBERNETES_SERVICE_PORT` injection under `enableServiceLinks: false`; and
  `/run/systemd/resolve/resolv.conf` fallback on `systemd-resolved` hosts.
- **G1 — manual CA rollover and trust (#124, #125, #126):** multi-PEM CA trust
  bundle parsing across TLS/join consumers; three-phase `ClusterPki` rollover
  state machine; and offline `h3s certs rotate-ca --phase stage|cutover|finalize
  --confirm` CLI with atomic exports. Rolling restarts and join-token refresh
  remain **operator-driven**, not automatic root CA rotation.
- **G2 — 50-node-height hardening (#127, #128, #129):** bounded/evicting
  kubelet Pod input and token caches; storage tombstone compaction on both
  registry tables plus Postgres pool `8` with watch headroom `2048`; RBAC cache
  copy-on-write/typed parsing and API `WATCH_HUB_CAPACITY=4096`.
- **G3 — conformance blocker fixes (#130, #131):** Namespace admission accepts
  and validates all six standard `pod-security.kubernetes.io/*` labels while
  enforcing only `enforce` and leaving `restricted-v1` unchanged; Node field
  selectors treat absent `spec.unschedulable` as `false`; protobuf zero-default
  non-pointer scalar fields are omitted in dynamic JSON conversion while
  explicit pointer booleans, non-zero numbers, maps, repeated elements, and
  empty messages are preserved.
- **Conformance evidence (`docs/conformance.md`):** official upstream
  `v1.34.0` artifact/SHA, exact direct unproxied reproduction commands, CoreDNS
  `/coredns` `cap_net_bind_service=ep` image-xattr disclosure, before/after
  scorecard (`b47b688c` `0/424` → `6cb2b017` `24/424`; 20 non-serial + 4
  serial), and the full `400`-failure breakdown: `221` `restricted-v1`
  boundary refusals, `58` out-of-scope optional APIs, `121` remaining safe
  API/kubelet gaps. `KP-41` stays pending; not CNCF Certified.
- **50-node soak evidence (`KP-42`):** live 3-server + 50-agent
  (`node-01`..`node-50`) PostgreSQL 16.16 `TLSv1.3` `verify-full` soak:
  `POOL_SIZE=8` → 27 connections; 50/50 Ready in 21.648 s; 13,650 mutating API
  ops (1,283 Pods, 87 Jobs, 2,715 Services) with 0 errors/0 crashes; bounded
  post-settle RSS slopes (`-118.5 KiB/min` aggregate, `0.0 KiB/min` per-agent
  median); tombstone purge `110 -> 0` in both tables; live `kill -9` failover
  in 14.563 s with 50/50 Ready in all 53 samples.

### Changed

- Workspace and internal `h3s-*` Cargo pins bumped from `0.17.0` to `0.18.0`
  (external dependency versions unchanged); `h3s --version` reports
  `h3s 0.18.0`.
- Updated `README.md`, `SPEC.md` §16, `docs/security-foundation.md`, and
  `docs/ha-control-plane.md` with the shipped `0.18.0` boundaries, manual
  three-phase `rotate-ca` procedure, 50-node soak results, and honest
  conformance baseline. Hero section preserved; no CNCF badge and no `v1.0.0`
  claim.

### Known Boundaries

- `KP-41` remains pending and `h3s` is not CNCF Certified Kubernetes; the
  400 failures remain explicit (`221` restricted-v1 security refusals, `58`
  out-of-scope APIs, `121` safe gaps).
- Root CA rotation is manual/operator-driven; automatic CA rotation, IPv6
  `NetworkPolicy`, Firecracker, `libkrun`, macOS `h3s agent`, and `v1.0.0`
  remain unshipped.

## [0.17.0] - 2026-12-27

Workloads (`DaemonSet`, `StatefulSet`, `Job`, `CronJob`), IPv4 `NetworkPolicy`
(`ip h3s_netpol`), and leader-gated CoreDNS add-on (`--disable=coredns`). Not
Kubernetes conformance. Not `v1.0.0`.

### Added

- **API, strategy, `/scale`, and `Table` UX:** registered `DaemonSet` (`ds`),
  `StatefulSet` (`sts`), `Job`, `CronJob` (`cj`), and `NetworkPolicy` (`netpol`)
  in `h3s-apiserver`, reserved `10.43.0.10` for `kube-system/kube-dns`, and
  added `autoscaling/v1` `/scale` for `Deployment`, `ReplicaSet`, and
  `StatefulSet`.
- **Controllers & kubelet DNS:** added `DaemonSet`, `Job`, `CronJob` (zero-dep
  5-field UTC cron evaluator), and `StatefulSet` controllers under
  `LeaderElector` plus `workload_gc` / namespace cleanup, `h3s-kubelet`
  `spec.subdomain` DNS search and `setHostnameAsFQDN`, and headless
  `EndpointSlice` `hostname` publishing.
- **IPv4 `NetworkPolicy` (`ip h3s_netpol`):** added sanitized node-bound
  `GET /v1-h3s/netpol` (`?watch=true`) keeping `NodeRestriction` `v1/pods`
  isolation intact, pure deterministic planner/renderer using `return`
  subchains (preventing same-node Ingress+Egress bypass), and parameterized
  `nft::Backend` + watch runtime wired into native `h3s-kubelet` mode only
  (`--kubeconfig` mode unaffected). Requires `br_netfilter` +
  `net.bridge.bridge-nf-call-iptables=1` for same-node bridged enforcement.
- **CoreDNS add-on (`--disable=coredns`):** leader-gated `get`-then-`create`
  (`409`-safe) bootstrapper in `h3s-controllers::coredns` using seeded
  `system:h3s:coredns-controller` RBAC, binding non-privileged `:1053` under
  `restricted-v1` behind `Service kube-system/kube-dns` (`10.43.0.10`).

### Changed

- Workspace and internal `h3s-*` Cargo pins bumped from `0.16.0` to `0.17.0`
  (external dependency versions unchanged).

### Known Boundaries & Follow-Ups (Observed on Live Linux Proof)

- Auto-bootstrapped `kube-system/coredns` needs follow-up wiring for
  `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT` (under
  `enableServiceLinks: false`), an auto-seeded `default/kubernetes` Service
  (`10.43.0.1:443`), and investigation of `coredns` exit `255` inside the
  `h3s-kubelet` sandbox on `systemd-resolved` hosts.
- Same-node L2 bridge `NetworkPolicy` enforcement requires host `br_netfilter`
  and `net.bridge.bridge-nf-call-iptables=1`.
- Automatic root CA rotation, IPv6 `NetworkPolicy`, 50-node soak, official
  conformance (`KP-41` Sonobuoy), Firecracker, `libkrun`, macOS `h3s agent`,
  and `v1.0.0` remain not shipped.

## [0.16.0] - 2026-12-26

Live certificate hot-reload (`#40`), stock `kubectl` UX, and zero handwritten
production functions `> 9.0` CRAP across all 13 workspace crates. Not Kubernetes
conformance. Not `v1.0.0`.

### Added

- **Live certificate renewal & hot-reload (`#40`):** `ReloadableServerCert`
  and `ReloadableClientCert` in `h3s-certs`, background server rotation loop
  with atomic `0600` admin kubeconfig rewrite (`crates/h3s/src/cert_reload.rs`),
  authenticated `POST /v1-h3s/renew` (`system:node:<name>`, `403` on
  non-node/cross-node callers), and live agent client/tunnel/serving renewal
  (native mode only; `--kubeconfig` mode unaffected). Root CA rotation remains
  manual.
- **Stock `kubectl` discovery `shortNames` & server-side `Table`:** standard
  short names (`po`, `svc`, `no`, `cm`, `sa`, `ns`, `deploy`, `rs`, `pv`,
  `pvc`, `sc`, `ing`) and `meta.k8s.io/v1` `Table` responses including `-o wide`
  columns (`IP`, `NODE`, `SELECTOR`).
- **Default native agent DNS:** `h3s agent` defaults `--cluster-dns` to
  `10.43.0.10` in native join mode (`--kubeconfig` mode remains unset).

### Changed

- Workspace and internal `h3s-*` Cargo pins bumped from `0.15.0` to `0.16.0`
  (external dependencies unchanged); `h3s --version` reports `h3s 0.16.0`.
- Decomposed remaining handwritten `> 9.0` CRAP functions across `h3s`,
  `h3s-api`, `h3s-apiserver`, `h3s-auth`, `h3s-certs`, `h3s-packaging`, and
  `h3s-supervisor` so **`0` handwritten production functions `> 9.0` CRAP**
  remain across all 13 crates (deferred: generated
  `h3s-api/src/pod_profile_gen.rs`, `h3s-cri/build.rs::main`, and
  `h3s-storage/src/geode.rs` stubs). 12 of 13 crates carry empty `coverage`
  debt (`h3s-storage` keeps `src/geode.rs: 0.0` and `src/postgres.rs: 81.94`).
- Fixed `integration/soak/gce-soak.sh` `/tmp/youki-src` & `/tmp/youki-bin`
  collision and added a deterministic `h3s-proxy::Runtime::apply_snapshot`
  branch test.
- Updated `README.md`, `SPEC.md` §16, `docs/security-foundation.md`, and
  `docs/ha-control-plane.md` with explicit CA lifetime boundaries and
  measured `0.16.0` loopback proofs.

### Verified

- Loopback `#40` live cert-rotation tests pass (`h3s::cert_reload`,
  `cert_reload::tests::server_rotation_loop_hot_swaps_tls_leaf_and_rewrites_kubeconfig`,
  and `h3s-apiserver::cert_reload`).
- Stock `kubectl v1.35.3` loopback proof passes (`api-resources`,
  `get po,svc,deploy,cm,ns`, `get pods -o wide`, `get svc -o wide`).

## 0.15.0 — 2026-12-25

Event-driven performance, structural decomposition, and typed kubelet FSM on 0.x.
Not Kubernetes conformance. Not `v1.0.0`.

### Added

- **Event-driven watch and storage pools (`#42`):** `WatchHub` broadcast
  eliminates 50 ms MVCC watch polling on SQLite (with a WAL reader pool) and
  Postgres (with a connection pool and `LISTEN h3s_registry` / `NOTIFY` wakeup
  plus reconnect resync).
- **Control-plane caches and watch-driven loops:** RBAC, ServiceAccount, and
  Node-ref caches remove repeated hot-path scans. Scheduler, controllers,
  kube-proxy, and kubelet reconcile from watch events without idle polling
  waits. `volumes::prepare` offloads blocking filesystem I/O onto
  `tokio::task::spawn_blocking`.
- **Typed kubelet Pod/Container FSM (`#46`):** pure `#[non_exhaustive]`
  `PodRuntimeState`, `ContainerState`, `PodEvent`, and `PodEffect` state
  machine wired into `Runtime::sync` and kubelet service handlers.
- **`hot_paths` declared across all five hot crates:** `h3s-storage`,
  `h3s-apiserver`, `h3s-scheduler`, `h3s-kubelet`, and `h3s-proxy`.

### Changed

- Workspace and internal `h3s-*` Cargo pins bumped from `0.14.0` to `0.15.0`
  (external dependencies `tokio-postgres-rustls` and `yamux` remain pinned at
  `0.14.0`); `h3s --version` reports `h3s 0.15.0`.
- CRAP and coverage ratchets across all six hot crates (`fad090b8` →
  `0b700632`):
  - `h3s-storage`: `20 -> 3` baselined functions (`>9`: `19 -> 3` untouched
    `geode.rs` only; `postgres.rs`/`sqlite.rs` max `6.0`, down from `342.0`).
  - `h3s-apiserver`: `83 -> 53` (`>9`: `65 -> 30` non-hot tail only; hot paths
    `<= 6.0`; crate coverage `96.0%` line / `95.0%` region).
  - `h3s-scheduler`: `8 -> 0` (`0` functions above CRAP `6.0`; `cov_debt 1 -> 0`).
  - `h3s-controllers`: `29 -> 11` (`>9`: `20 -> 0`; max `123.2 -> 8.6`;
    `cov_debt 3 -> 0`).
  - `h3s-proxy`: `14 -> 7` (`>9`: `11 -> 0`; max `380.0 -> 9.0`;
    `cov_debt 3 -> 0`; `21 -> 0` `plan.rs` `unwrap()`s).
  - `h3s-kubelet`: `55 -> 23` (`>9`: `42 -> 0`; max `2,652.0 -> 9.0`;
    `cov_debt 3 -> 0`, `probe.rs` `9.8% -> >= 90%`).
- Updated `README.md`, `SPEC.md` §16, and `docs/ha-control-plane.md` with
  measured `0.15.0` numbers and honest boundaries.

### Measured

- **Stripped static `musl` binaries:** `linux-amd64` **`28,118,640` B
  (`26.82 MiB`)**, `linux-arm64` **`22,642,224` B (`21.59 MiB`)** (both
  `< 40 MiB`).
- **Loopback release benchmarks (`0b700632`):**
  - SQLite 10 idle watchers: **`0.000` CPU s** over 3 s (`changes()` tx rate
    `187.0/s -> 0.00/s`).
  - SQLite `PUT -> watch` (50 sequential): **`p50 1.523 ms`** (`min 1.150`,
    `p95 3.196`, `max 4.749 ms`, vs `v0.14.0` `53.1 ms`).
  - Postgres `18.6` `TLSv1.3` `verify-full` cross-client `LISTEN/NOTIFY`:
    **`p50 1.708 ms`**, `p95/max 2.886 ms`.
  - Scheduler Pod create→bind (20 sequential): **`p50 2.279 ms`** (`min 1.721`,
    `p95 3.918`, `max 4.320 ms`, vs `v0.14.0` `2,035.3 ms`).
- **Live GCE 3-server HA + Postgres `18.7` TLS `verify-full` soak
  (2 agents + 3 HA servers):**
  - `pg_stat_ssl`: **15 rows** (pooled, 5/server), all `ssl=t`, `TLSv1.3`.
  - Idle RSS (60 s): server medians `23,842` / `16,928` / `16,932` KiB; agent
    medians `13,108` / `13,468` KiB; single-node server+agent median sum
    **`29.5 MiB`** (`30,220` KiB, vs `v0.14.0` `35.6 MiB`).
  - Leader failover (`3× kill -9`): **`10,503`**, **`15,039`**, and
    **`12,074` ms** (`leaseTransitions` `1 -> 4`); surviving `/readyz` and
    node `proxy/healthz` stayed `ok`.
  - Churn soak (660 s churn + 120 s quiet settle): **`994` ops, `994`
    successes, `0` errors** (vs `v0.14.0` `299` ops); Pod Ready latency
    **`p50 988 ms`**, `p95 1,247 ms`, `max 2,610 ms` (vs `v0.14.0`
    `p50 4,454 ms`); worst soak server+agent peak RSS sum **`65.7 MiB`**
    (`67,232` KiB, target `<= 250 MiB`).
  - **Honest RSS slope note:** under 3.32× higher churn, slopes were
    `1,193.8` / `1,824.5` (leader) / `1,135.1` KiB/min (servers) and
    `297.1` / `312.8` KiB/min (agents); post-settle leader `s2` receded from
    peak `50,264` to median `45,888` KiB. Watch in future multi-hour/50-node
    soaks.

### Not in this release

No 50-node soak, no official Kubernetes conformance (`KP-41` Sonobuoy), no cert
hot-reload (`#40`), no read-replica auto-promotion, no
`certificates.k8s.io/v1` CSR API, no Firecracker, no `libkrun`, no macOS
`h3s agent`, no crates.io upload, and no `v1.0.0`.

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
