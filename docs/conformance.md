# Kubernetes conformance evidence (`KP-41`)

**Certification status:** `h3s` is **NOT CNCF Certified Kubernetes**, and this
page does not claim certification or a passing conformance suite. `KP-41`
remains **pending**. The measured official Kubernetes `v1.34.0`
`[Conformance]` baseline is published below, including every failure category,
because h3s deliberately runs a strict `restricted-v1` runtime profile and
refuses Pods outside that boundary rather than weakening the profile to chase a
score.

## Official test artifact and direct unproxied reproduction

- Artifact: `https://dl.k8s.io/v1.34.0/kubernetes-test-linux-amd64.tar.gz`
- SHA-256: `5bbe0ca00c8f09e9bfc2616fd90aa276d4d6840a17a7c14d07cdbd6906cbc58f`
- `e2e.test --version`: `v1.34.0`
- Ginkgo CLI: `2.21.0`
- Test client target: admin kubeconfig pointing directly at
  `https://127.0.0.1:6443`; **no proxy, shim, port-forward, or request
  rewriting layer** sits between `e2e.test` and the API server.

Run the non-serial suite (8 Ginkgo nodes, skip `[Serial]`):

```bash
/opt/k8s-test/kubernetes/test/bin/ginkgo \
  --nodes=8 \
  --focus='\[Conformance\]' \
  --skip='\[Serial\]' \
  --timeout=8h --no-color \
  --junit-report=junit_nonserial.xml \
  --json-report=report_nonserial.json \
  --output-dir=/tmp/conformance-report-nonserial \
  /opt/k8s-test/kubernetes/test/bin/e2e.test -- \
  --provider=skeleton \
  --kubeconfig=/tmp/h3s-conf/admin.kubeconfig \
  --disable-log-dump=true
```

Run the serial suite (single Ginkgo node):

```bash
/opt/k8s-test/kubernetes/test/bin/ginkgo \
  --nodes=1 \
  --focus='\[Serial\].*\[Conformance\]' \
  --timeout=8h --no-color \
  --junit-report=junit_serial.xml \
  --json-report=report_serial.json \
  --output-dir=/tmp/conformance-report-serial \
  /opt/k8s-test/kubernetes/test/bin/e2e.test -- \
  --provider=skeleton \
  --kubeconfig=/tmp/h3s-conf/admin.kubeconfig \
  --disable-log-dump=true
```

### CoreDNS image disclosure

The upstream `registry.k8s.io/coredns/coredns:v1.11.3` image carries the file
capability `cap_net_bind_service=ep` on `/coredns`. Under `restricted-v1`
(drop-ALL capabilities + `no_new_privs`) both `youki` and `runc` fail to exec
it (`exec /coredns: operation not permitted`). The conformance runs stripped
that redundant xattr from `/coredns` in the local CoreDNS image copy on the
throwaway VM. `restricted-v1` was not relaxed. This is an add-on/image
compatibility item to fix separately.

## Measured scorecard: before vs after G3-1

Both runs used a fresh throwaway VM, one out-of-box `h3s server` with embedded
native agent, and the exact commands above.

| Revision | Non-serial (`395` selected) | Serial (`29` selected) | Combined (`424` selected) |
| :--- | ---: | ---: | ---: |
| Before `b47b688c` | 0 Passed / 395 Failed | 0 Passed / 29 Failed | **0 Passed / 424 Failed / 0 Pending** |
| After `6cb2b017` | 20 Passed / 375 Failed | 4 Passed / 25 Failed | **24 Passed / 400 Failed / 0 Pending** |

The baseline (`b47b688c`) had all 424 specs fail in `BeforeEach` while
`framework.CreateTestingNS` retried namespace creation: namespace admission
rejected the standard `pod-security.kubernetes.io/audit` and `/warn` labels.
After G3-1 (`6cb2b017`), namespace creation, Pod creation, watch, discovery,
and kubectl flows reach the real API/kubelet behavior. No `spec.unschedulable`
patch is required after G3-1a; `fieldSelector=spec.unschedulable=false`
matches a Node whose `spec.unschedulable` is absent.

### Report reconciliation notes

- The initial non-serial `--nodes=8` pass completed in `20m27.6s` and streamed
  377 failed-spec reports. The upstream `API chunking` `BeforeEach` calls
  `Failf` from a goroutine without `GinkgoRecover` when `PodTemplate` creation
  fails, which crashes that worker before aggregate report flush. Direct
  unproxied reruns resolved the 18 unreported specs (16 Passed, 2 Failed) and
  17 `[sig-cli]` specs whose first attempt lacked `kubectl` on `PATH`
  (4 Passed, 13 Failed). Final non-serial accounting is **20 / 375**.
- The initial serial pass reported 13 failures, then hung in
  `observeEventAfterAction` waiting on unimplemented `v1/events` for
  `SchedulerPredicates [Serial] validates resource limits of pods that are
  allowed to run`; it was interrupted after 35m04s and that spec is recorded
  as Failed. Remaining serial specs were run directly in bounded passes;
  `SchedulerPredicates ... NodeSelector ... if not matching` also hung in the
  same `v1/events` observer and is recorded as Failed. Final serial accounting
  is **4 / 25**.

## Failure breakdown: `400 = 221 A + 58 B + 121 C`

**Bucket A — `restricted-v1` security boundary refusals: 221.** Pods outside
the `restricted-v1` runtime profile are intentionally refused; the profile was
not weakened. Exact profile reason counts:

| Reason | Count |
| :--- | ---: |
| `exactly one ConfigMap or Secret volume source is required` | 91 |
| `runtime requires an explicit non-root UID` | 66 |
| `Pod contains an unsupported execution field` | 60 |
| `runtime requires allowPrivilegeEscalation=false` | 3 |
| `runtime requires all capabilities dropped` | 1 |

**Bucket B — out-of-scope / unimplemented optional Kubernetes APIs: 58.**

| Category | Count |
| :--- | ---: |
| CRDs / `apiextensions.k8s.io` | 22 |
| Optional CSI plugin APIs (CSIDriver/CSINode/CSIStorageCapacity/CSIInlineVolumes/VolumeAttachment/CSI PV source) | 7 |
| `v1/events` (Events API and `v1/events` observer hangs) | 6 |
| PodDisruptionBudget / DisruptionController | 5 |
| PriorityClass / scheduler preemption | 5 |
| ValidatingAdmissionPolicy | 4 |
| Admission webhooks / `admissionregistration.k8s.io` | 3 |
| API Priority and Fairness | 2 |
| Ingress / IngressClass API | 2 |
| Multi-node-only conformance requirements (`>= 2` nodes) | 2 |

**Bucket C — remaining safe API/kubelet/controller gaps: 121.** Top categories:

| Category | Count |
| :--- | ---: |
| Unimplemented API resource/subresource/verb | 26 |
| Missing protobuf API group/kind support (`batch`, `storage.k8s.io`, etc.) | 23 |
| `metadata.name` validation mismatch on Pod/ConfigMap create | 15 |
| Workload/controller/kubelet pod startup timeout | 14 |
| ReplicationController API missing | 10 |
| `DeleteCollection` / collection verb not implemented | 7 |
| Service proxy `SessionAffinity` (`ClientIP`) not implemented | 4 |
| EndpointSlice/Endpoints/Service status convergence | 3 |
| Auth review / Certificates API gaps | 3 |
| PodTemplate API missing (API chunking `BeforeEach`) | 2 |
| Service type transitions not supported | 2 |
| Websocket exec/log streaming framing gaps | 2 |
| Update requires `metadata.resourceVersion` semantics | 2 |
| Other single-spec API gaps (Pod graceful deletion timestamp, RuntimeClass overhead, empty Secret key, `dryRun`, kubectl proxy version subresource, Namespace status patch annotation, Endpoints strategic merge, Table 406/404) | 8 |

The 24 passing specs after G3-1 are 16 recovered non-serial specs (watch,
EndpointSlice/Service, immutable ConfigMap/Secret, Pod/Node/SA lifecycle,
server version), 4 `[sig-cli]` specs (`version`, `cluster-info`,
`api-versions`, proxy `--unix-socket`), and 4 serial namespace/scheduler specs.

## Live 50-node HA Postgres `TLSv1.3` soak (`KP-42`)

Measured on a throwaway VM with **3 active-active `h3s server` processes** and
**50 real `h3s agent` processes** (`node-01`..`node-50`) sharing one PostgreSQL
**16.16** primary with `sslmode=verify-full`, `TLSv1.3` only, and a single
leader Lease:

- **Pool & TLS:** `POOL_SIZE=8` per server (`8` pooled + `1` LISTEN) →
  **27** `pg_stat_ssl` connections across 3 servers, all `TLSv1.3`.
- **Enrollment:** **50/50 agents `Ready=True` in 21.648 s**.
- **300 s churn + 60 s settle:** **13,650** mutating API operations; **1,283**
  Pod cycles (ConfigMap + Secret + restricted-v1 Pod with SA-token mounts),
  **87** Job cycles, **2,715** Service create/delete cycles; **0 errors** and
  **0 server/agent crashes**; **0 Pods remaining** after settle.
- **Latency:** scheduler bind p50 `1401.5 ms`, p95 `2051.0 ms`, p99
  `2328.4 ms`; Pod Ready p50 `1692.9 ms`, p95 `2481.0 ms`, p99 `2954.2 ms`;
  50 node watchers saw `0` watch errors/reconnects.
- **Bounded memory:** post-settle 60 s RSS slopes −118.5 KiB/min (3-server
  aggregate) and `0.0` KiB/min per-agent median; all 53 processes remained
  alive in every sample.
- **Tombstone purge:** maintenance advanced the compacted floor and purged
  `registry_versions` and `registry_current` tombstones **110 → 0** in both
  tables.
- **Live `kill -9` failover:** new leader acquired the Lease in **14.563 s**;
  nodes stayed **50/50 Ready in all 53 samples** (0.5 s cadence); 67 Pod
  cycles completed during failover/test with **0 errors**; the restarted
  former leader rejoined as follower; all 3 servers `/readyz=ok` and Postgres
  still `TLSv1.3 | 27`.

## What this means for `KP-41`

`KP-41` stays **pending**: `h3s` is not CNCF Certified Kubernetes and the
official suite currently passes 24 of 424 `[Conformance]` specs. The published
number is an honest baseline measured directly against the API server; the
remaining safe Bucket C work is tracked separately and `restricted-v1` remains
enforced.
