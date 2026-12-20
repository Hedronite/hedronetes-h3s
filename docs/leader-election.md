# Leader election and single-active control loops

`h3s server` elects one active control plane through a
`coordination.k8s.io/v1` Lease named `kube-system/h3s-controller-leader`.
Every server keeps the API server, observability endpoints (`/livez`,
`/readyz`, `/metrics`) and, unless disabled, the local embedded agent active.
The following loops run only on the leader:

- namespace, node-CIDR, endpoint, Deployment and ReplicaSet controllers;
- workload garbage collection and ServiceLB when enabled;
- Traefik reconciliation and its gateway HTTP listener bind, when enabled;
- the native scheduler; and
- periodic `maintain_forever` store compaction.

Startup `maintain(1024)` still runs before the API serves on every server.

## Lease protocol

The seeded `system:h3s:leader-elector` identity has a namespaced Role and
RoleBinding only in `kube-system`, granting `get`, `list`, `watch`, `create`,
`update` and `patch` on `coordination.k8s.io/v1` `leases` and no other
permission.

Each process generates a fresh `holderIdentity` from its hostname, PID and a
random UUIDv4; a restart never reuses the previous holder. The default lease
duration is 15 seconds, with renewal attempted every 5 seconds (`duration / 3`)
and follower retry every 2 seconds.

- **Acquire:** a missing Lease is created. An existing Lease is taken over only
  when its holder is empty or `renewTime + leaseDurationSeconds` has expired;
  takeover updates `holderIdentity`, `acquireTime`, `renewTime`,
  `leaseDurationSeconds` and increments `leaseTransitions` through the API's
  resource-version CAS. Concurrent create or update conflicts stay candidates.
- **Renew:** while leader, each renewal re-reads the Lease, verifies the holder
  is still this process, and replaces it with a fresh `renewTime` using CAS.
  A holder mismatch, missing Lease, conflict, or renew failure that persists
  past the lease duration steps down cleanly to follower, cancels the leader
  children, and resumes candidate retries.
- **Release:** on `SIGINT` or `SIGTERM`, the leader cancels and aborts its
  leader children first, then clears `holderIdentity` with a CAS update before
  the API server stops. A standby can acquire the released Lease immediately
  without waiting for the lease duration.

A killed leader cannot renew, so a standby takes over after lease expiry. A
restarted former leader has a new holder identity and joins as a follower while
an unexpired Lease is held by another server. Controller and scheduler writes
remain CAS/UID checked; this slice provides a lease-based single-active window,
not consensus fencing.

## Supervision and SQLite

Leader children are supervised inside a per-term `JoinSet` and receive a
cancellation token. Losing leadership cancels the token and aborts the set, so
supervision does not restart follower children. The scheduler's `SIGUSR1`
restart behavior applies only to the leader scheduler child. SQLite remains
strictly single-server under its existing exclusive `.registry.lock`; its one
server acquires the Lease and behaves as before. Multi-server HA requires the
Postgres backend and shared PKI/token configuration.

API integration tests cover the seeded elector Role and denials on other
namespaces, Secrets, Pods and cluster-scoped resources. Unit and two-server
integration tests with a shared store cover the state machine, unique holder
identity, lease expiry takeover, graceful release, transition counts,
restarted-follower behavior and cancellation of old leader children. A real
binary test verifies Lease creation, gateway startup and graceful release on
`SIGINT` and `SIGTERM`.
