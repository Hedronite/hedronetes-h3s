# Multi-server HA control plane

`h3s` 0.18.0 runs up to three active-active `h3s server` processes against one
Postgres primary. Every server serves the authenticated Kubernetes API, TLS
watches, `/livez`, `/readyz` and `/metrics`; one server holds the
`coordination.k8s.io/v1` Lease `kube-system/h3s-controller-leader` and runs all
single-active loops. A separate `h3s agent` can list all three server origins,
fail over API requests, and keep one WSS supervisor tunnel to each server.

This is a focused HA control-plane slice, not a Kubernetes conformance or
`v1.0.0` claim. Postgres connections can use native rustls TLS through
`--datastore-ca-file` and the DSN `sslmode` policy; `sslmode=disable` remains
plaintext for trusted private networks and is rejected when a CA file is
supplied. Do not expose a plaintext Postgres port publicly.

## Topology and shared bootstrap

- **Postgres primary:** one writable Postgres server stores the registry. Three
  `h3s server --store postgres --datastore-endpoint postgres://...` processes
  use distinct `--data-dir`, HTTPS, metrics and gateway ports. SQLite remains
  the single-server default with its exclusive `.registry.lock`.
- **Shared PKI and token:** pass one private `--pki-dir` (mode 0700) to every
  server, plus one shared `--token-file` (mode 0600, 32–256 printable ASCII
  bytes). Every server needs the same `--tls-san` union covering all API
  endpoints, VIPs and client names. `--pki-dir` serializes initial bundle
  creation/renewal and fails closed on a divergent `ca.crt` export. In
  `0.16.0`, each server polls expiry hourly and hot-swaps its own
  `ReloadableServerCert` in memory without restart (plus atomic `0600`
  rewrite of its admin kubeconfig when the admin leaf renews); root CA key
  rotation remains a manual maintenance procedure.
- **Replica refusal:** `PostgresStore::open` checks
  `pg_is_in_recovery()` and `transaction_read_only` before any schema DDL and
  refuses a hot standby/read-only replica with an explicit read-only replica
  error. A refused start creates no `registry_*` tables.
- **Cross-server writes:** Postgres `mutate` locks `registry_meta` `FOR UPDATE`
  before reading current state, assigns the revision in the same transaction,
  and returns a conflict for stale `resourceVersion`. Service ClusterIP/NodePort
  and Node CIDR allocation use CAS with bounded retry and create rollback so
  concurrent servers do not double-allocate.

## PostgreSQL TLS

`h3s` uses `tokio-postgres-rustls` with the workspace `rustls`/`aws-lc-rs`
provider. Supply `--datastore-ca-file <PATH>` (or `datastore-ca-file` in
`config.yaml`) and select `sslmode` in the `postgres://` URL or key-value DSN:

| `sslmode` | Behaviour |
| :--- | :--- |
| absent | `verify-full` when `--datastore-ca-file` is supplied; otherwise `disable` (backward-compatible plaintext). |
| `disable` | Plaintext `NoTls`; rejected when `--datastore-ca-file` is supplied. |
| `require` | TLS required, encryption-only (libpq semantics; skips certificate verification, so it is vulnerable to an active MITM). Rejected with `--datastore-ca-file` because the CA would be ignored. |
| `verify-ca` | TLS required; certificate chain verified against `--datastore-ca-file`; hostname/IP is not checked. Use only when the server address is otherwise authenticated. |
| `verify-full` | TLS required; chain and hostname/IP verified against `--datastore-ca-file`; recommended for HA and any untrusted network. |

`sslmode=prefer`, unknown values, empty values and duplicate `sslmode`
parameters are rejected with the allowed-values list; there is no silent
downgrade. `verify-ca` and `verify-full` require an explicit CA file and never
fall back to ambient system roots. The CA loader accepts a bounded (at most
1 MiB) regular PEM file, rejects symlinks, and does not log the DSN or any
password in errors.

The TLS handshake completes before `pg_is_in_recovery()` /
`transaction_read_only` is queried and before any schema DDL, so a read-only
replica is still refused before it can create `registry_*` tables. Recommended
HA configuration:

```sh
h3s server --store=postgres \
  --datastore-endpoint "postgres://registry@db.internal:5432/h3s?sslmode=verify-full" \
  --datastore-ca-file /etc/hedronetes/postgres-ca.crt
```

## Leader election and single-active loops

Every server runs the seeded `system:h3s:leader-elector` identity with a
namespaced Role/RoleBinding in `kube-system` limited to lease `get`, `list`,
`watch`, `create`, `update` and `patch`. Each process has a fresh
hostname/PID/UUIDv4 `holderIdentity`.

- A missing Lease is created; an existing Lease is taken over only when its
  holder is empty or `renewTime + leaseDurationSeconds` has expired, using
  resource-version CAS and incrementing `leaseTransitions`.
- The default duration is 15 seconds, renewal is attempted every 5 seconds, and
  followers retry every 2 seconds. Renewal checks the current holder and CAS
  version; holder mismatch, conflict or renew failure past the duration steps
  down and cancels leader children.
- `SIGINT`/`SIGTERM` cancels and drains leader children before clearing
  `holderIdentity`, allowing immediate takeover without waiting for TTL.
- Leader-only loops are the namespace, node-CIDR, endpoint, Deployment and
  ReplicaSet controllers, workload GC, ServiceLB (when enabled), Traefik
  controller and leader-only gateway listener bind, the scheduler, and periodic
  `maintain_forever`. API serving, `/metrics`, startup `maintain(1024)` and
  embedded local agents remain active-active.
- A `kill -9` leader fails over after Lease expiry; a restarted former leader
  joins as a follower with a new holder identity. See
  [`leader-election.md`](leader-election.md) for the state machine.

## Multi-endpoint agents and tunnel fanout

`h3s agent --server` accepts repeated flags and comma-separated HTTPS origins;
`config.yaml` accepts a single string or YAML list, with CLI flags overriding
config. Origins are validated, ordered and deduplicated into `Config.servers`.

- Without `--server-ca-file`, CA fetch tries configured endpoints in order and
  persists the first CA matching the secure token hash.
- Persisted `identity.json` binds the cluster CA, node name and password format
  rather than a fixed server URL, so moving or expanding the endpoint list works
  while a changed CA/node still fails closed.
- Requests use a sticky active endpoint that advances round-robin on transport
  errors or 5xx responses with bounded 0.25–4 second backoff. `GET`/`PUT` and
  idempotent enrollment/serving requests fail over; non-idempotent creates are
  not silently retried on another server. Heartbeats, Pod sweep/status and the
  Service proxy retain their last valid state during transient loss.
- The supervisor runs one independent WSS `/v1-h3s/connect` worker per server
  endpoint with independent 1–30 second backoff. Every surviving server's Hub
  therefore has an active tunnel for the node, so authorized
  `/api/v1/nodes/<name>/proxy/healthz` and related node-proxy requests work
  through any surviving server without VIP session affinity or a broker. A
  dropped server or stopped agent releases its Hub reservation cleanly.

## NodeRestriction hardening

Node identities (`system:node:<name>`) are default-deny in both the authorizer
and admission, even when additive or wildcard RBAC is bound to them. The
explicit allowlist covers own Node operations/status, assigned Pod reads/status/
delete, typed related Secret/ConfigMap reads, read-only Service/EndpointSlice/
RuntimeClass/PersistentVolume/PersistentVolumeClaim access, own
`kube-node-lease` Lease operations, and bound-Pod ServiceAccount token creation.
Node create/update/patch rejects administrator-owned `spec` fields (`taints`,
`unschedulable`, `externalID`, `providerID`, `podCIDR`, `podCIDRs`,
`configSource`), restricted labels/annotations
(`node-restriction.kubernetes.io/*` and administrative `kubernetes.io`/`k8s.io`
prefixes), and protected ownership/finalizer/deletion metadata. See
[`node-access.md`](node-access.md).

## Non-goals and boundaries

- Postgres TLS is client-side rustls only; there is no built-in TLS
  termination or auth proxy for Postgres. Use `verify-full` with
  `--datastore-ca-file` for authenticated server identity. `sslmode=require`
  is encryption-only and `verify-ca` skips hostname verification; `disable`
  is plaintext and appropriate only for a trusted private network.
- No read-replica auto-promotion or automated failover of Postgres itself.
- Postgres watches use a connection pool and `LISTEN h3s_registry` / `NOTIFY`
  wakeup into `WatchHub` with reconnect resync (`0.15.0`); a dropped listener
  reconnects and resyncs from the durable MVCC log so missed notifications cost
  latency, not events (loopback Postgres `18.6` `TLSv1.3` `verify-full`
  cross-client wake measured `p50 1.708 ms`, `p95/max 2.886 ms`).
- No `certificates.k8s.io/v1` `CertificateSigningRequest` API.
- No Raft/consensus fencing; controllers and scheduler retain CAS/UID checks
  within the Lease-based single-active window.
- No `v1.0.0` claim and no official Kubernetes conformance. `KP-39` static
  `musl` releases shipped in `0.14.0`; the 2-agent + 3-server GCE soak slice
  ran in `0.14.0`/`0.15.0`, and the live 50-node soak landed in `0.18.0`
  (below). `KP-41` Sonobuoy conformance remains pending and `v1.0.0` remains
  reserved.
- Firecracker, `libkrun` and macOS `h3s agent` remain unshipped.

The live zero-VM loopback proof covers a Postgres 18 primary plus streaming hot
standby, three shared-PKI API servers, cross-server namespace/ConfigMap/watch,
single leader, `kill -9` failover and old-leader rejoin, 3-endpoint agent
heartbeats/proxy health through surviving servers, and live NodeRestriction
denials with the joined node certificate.

The live GCE 3-server proof (0.14.0, reproducible with
`integration/soak/gce-soak.sh`) ran three `h3s server` VMs against one
Postgres `18.7` primary with `sslmode=verify-full` (`ssl=t`, `TLSv1.3` on all
three connections) plus two `h3s agent` VMs joined to the three server
endpoints. Three `kill -9` leader cycles took over in **11,443 ms**,
**11,703 ms** and **10,811 ms** (`leaseTransitions` `1 -> 4`), with surviving
`/readyz` and node `proxy/healthz` checks `ok`. Idle RSS (60 s, excluding
containerd/youki/workloads) had a server+agent median sum of **35.6 MiB**
against the `<= 250 MiB` target, and a 660 s Pod/ConfigMap/Secret churn soak
plus 120 s settle completed **299/299 operations with 0 errors** (Pod Ready
p50 4,454 ms, p95 5,123 ms, max 6,124 ms; worst server+agent peak RSS sum
41.8 MiB). This topology is **2 agents + 3 HA servers** — not a 50-node soak
and not Kubernetes conformance.

The `0.15.0` live GCE 3-server re-proof (same script and topology: 3 `h3s server`
VMs against one Postgres `18.7` primary with `sslmode=verify-full`, 2 `h3s agent`
VMs) showed **15** pooled `pg_stat_ssl` rows (5 per server, all `ssl=t`,
`TLSv1.3`). Three `kill -9` leader cycles took over in **10,503 ms**,
**15,039 ms**, and **12,074 ms** (`leaseTransitions` `1 -> 4`), with surviving
`/readyz`, node `proxy/healthz`, and old-leader follower rejoin `ok`. Idle RSS
(60 s) dropped to a server+agent median sum of **29.5 MiB** (`30,220` KiB:
servers `23,842` / `16,928` / `16,932` KiB, agents `13,108` / `13,468` KiB). The
660 s churn soak plus 120 s quiet settle completed **994/994 operations with 0
errors** (Pod Ready **p50 988 ms**, p95 **1,247 ms**, max **2,610 ms**; worst
server+agent peak RSS sum **65.7 MiB** / `67,232` KiB). Under 3.32× higher churn
(`994` vs `299` ops), observed soak RSS slopes were `1,193.8` / `1,824.5`
(leader) / `1,135.1` KiB/min on servers and `297.1` / `312.8` KiB/min on agents;
post-settle leader `s2` receded from peak `50,264` to median `45,888` KiB and
should be monitored in any future multi-hour or 50-node soak.

## Single-active workload controllers & CoreDNS (`0.17.0`)

Under `kube-system/h3s-controller-leader`, the active leader runs all six
workload controllers (`Deployment`, `ReplicaSet`, `DaemonSet`, `StatefulSet`,
`Job`, `CronJob`), `workload_gc`, namespace GC, and (unless
`--disable=coredns` is passed) the idempotent `get`-then-`create` CoreDNS
add-on bootstrapper (`system:h3s:coredns-controller`). `10.43.0.10` is reserved
out of automatic `ClusterIP` allocation for `kube-system/kube-dns`.

## 50-node HA Postgres `TLSv1.3` soak (`KP-42`, shipped in `0.18.0`)

The live 50-node soak ran on the `b47b688c` tree containing the G2 50-node
hardening (bounded kubelet caches/eviction, storage tombstone compaction,
Postgres `POOL_SIZE=8` + watch headroom `2048`, RBAC cache copy-on-write/typed
parsing, API `WATCH_HUB_CAPACITY=4096`). It used **3 active-active `h3s server`
processes** and **50 real `h3s agent` processes** (`node-01`..`node-50`) on one
PostgreSQL **16.16** primary with `sslmode=verify-full` and `TLSv1.3` only
(`max_connections=200`), sharing PKI/token and Lease `kube-system/h3s-controller-leader`.

- **Connections and enrollment:** `POOL_SIZE=8` per server (`8` pooled + `1`
  LISTEN) = **27** `pg_stat_ssl` connections across the 3 servers, all
  `TLSv1.3`; **50/50 agents `Ready=True` in `21.648 s`**.
- **300 s churn + 60 s quiet settle:** **13,650** mutating API operations;
  **1,283** Pod cycles (ConfigMap + Secret + restricted-v1 Pod with injected SA
  token mounts), **87** Job cycles, **2,715** Service create/delete cycles;
  **0 errors**, **0 server/agent crashes**, **0 Pods remaining** after settle;
  all 53 processes alive at every 5 s sample.
- **Latency and watch fan-out:** scheduler bind p50 `1401.5 ms`, p95
  `2051.0 ms`, p99 `2328.4 ms` (client POST sub-second reference p50
  `871.9 ms`, p99 `1927.9 ms`); Pod Ready p50 `1692.9 ms`, p95 `2481.0 ms`,
  p99 `2954.2 ms`; 50 node-scoped watchers saw 1,370 ADDED events with **0
  watch errors / 0 reconnects**.
- **Bounded memory:** post-settle 60 s RSS slopes were **−118.5 KiB/min**
  (3-server aggregate) and **0.0 KiB/min** per-agent median (max
  `+6.7 KiB/min`), after 300 s churn rose ~+21 MiB aggregate on servers and
  ~+36 MiB across 50 agents (~0.7 MiB/agent) then settled flat/down.
- **Postgres tombstone compaction:** an automatic leader maintenance pass after
  advancing the registry head purged `registry_versions` and `registry_current`
  tombstones **110 → 0 in both tables** (`max_tombstone_revision=0`).
- **Live `kill -9` leader failover:** leader `server-1` killed under 50-node
  load; surviving `server-2` acquired the Lease in **14.563 s**
  (`leaseTransitions 0 -> 1`). The 0.5 s node monitor took **53 samples** and
  measured **50/50 Ready in every sample** (`min=50`, `max=50`); 67 total Pod
  cycles completed during the failover window with **0 errors**; the restarted
  former leader returned `/readyz=ok` in 0.644 s and stayed follower; final
  state `50/50` nodes Ready, `3/3` servers `/readyz=ok`, PostgreSQL
  `TLSv1.3 | 27`.
- **Host note:** 50 real agents ran on one throwaway VM using distinct
  non-loopback `/32` aliases on `lo` as `--node-ip` (the kubelet validator
  rejects loopback node IPs); all traffic stayed host-local with no custom
  firewall rules.

This is a **3-server + 50-node** HA Postgres soak and failover proof. It is not
`v1.0.0` and not a Kubernetes conformance claim; `KP-41` remains pending and
the measured `v1.34.0` baseline is in `docs/conformance.md`.
