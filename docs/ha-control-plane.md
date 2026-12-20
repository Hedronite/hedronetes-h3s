# Multi-server HA control plane

`h3s` 0.13.0 runs up to three active-active `h3s server` processes against one
Postgres primary. Every server serves the authenticated Kubernetes API, TLS
watches, `/livez`, `/readyz` and `/metrics`; one server holds the
`coordination.k8s.io/v1` Lease `kube-system/h3s-controller-leader` and runs all
single-active loops. A separate `h3s agent` can list all three server origins,
fail over API requests, and keep one WSS supervisor tunnel to each server.

This is a focused HA control-plane slice, not a Kubernetes conformance or
`v1.0.0` claim. Postgres `NoTls` expects a private network or an encrypted
tunnel; do not expose the Postgres port publicly.

## Topology and shared bootstrap

- **Postgres primary:** one writable Postgres server stores the registry. Three
  `h3s server --store postgres --datastore-endpoint postgres://...` processes
  use distinct `--data-dir`, HTTPS, metrics and gateway ports. SQLite remains
  the single-server default with its exclusive `.registry.lock`.
- **Shared PKI and token:** pass one private `--pki-dir` (mode 0700) to every
  server, plus one shared `--token-file` (mode 0600, 32–256 printable ASCII
  bytes). Every server needs the same `--tls-san` union covering all API
  endpoints, VIPs and client names. `--pki-dir` serializes initial bundle
  creation/renewal and fails closed on a divergent `ca.crt` export.
- **Replica refusal:** `PostgresStore::open` checks
  `pg_is_in_recovery()` and `transaction_read_only` before any schema DDL and
  refuses a hot standby/read-only replica with an explicit read-only replica
  error. A refused start creates no `registry_*` tables.
- **Cross-server writes:** Postgres `mutate` locks `registry_meta` `FOR UPDATE`
  before reading current state, assigns the revision in the same transaction,
  and returns a conflict for stale `resourceVersion`. Service ClusterIP/NodePort
  and Node CIDR allocation use CAS with bounded retry and create rollback so
  concurrent servers do not double-allocate.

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

- Postgres connections use `NoTls`; a private network or tunnel is expected.
  There is no built-in TLS or auth proxy for Postgres.
- No read-replica auto-promotion or automated failover of Postgres itself.
- No Postgres `LISTEN/NOTIFY` watch cache; watches poll the MVCC log with a
  50 ms short-page sleep, and missed notifications cost latency, not events.
- No `certificates.k8s.io/v1` `CertificateSigningRequest` API.
- No Raft/consensus fencing; controllers and scheduler retain CAS/UID checks
  within the Lease-based single-active window.
- No `v1.0.0` claim and no official Kubernetes conformance. `KP-39` musl release
  automation, `KP-41` Sonobuoy conformance and `KP-42` soak remain reserved for
  `v1.0.0`.
- Firecracker, `libkrun` and macOS `h3s agent` remain unshipped.

The live zero-VM loopback proof covers a Postgres 18 primary plus streaming hot
standby, three shared-PKI API servers, cross-server namespace/ConfigMap/watch,
single leader, `kill -9` failover and old-leader rejoin, 3-endpoint agent
heartbeats/proxy health through surviving servers, and live NodeRestriction
denials with the joined node certificate.
