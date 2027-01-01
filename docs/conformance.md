# Kubernetes conformance evidence (`KP-41`)

**Certification status:** `h3s` is **NOT CNCF Certified Kubernetes**, and this
page does not claim certification or a fully passing conformance suite. `KP-41`
remains **pending** and is reserved for `v1.0.0`. The measured official
Kubernetes `v1.34.0` `[Conformance]` score at `v0.19.0`
(`07f1a9058f12034cff07d5658c809c73b84a957e`) is **70 / 424 passed** directly
against the API server with zero proxies, zero shims, and zero `restricted-v1`
relaxation. `PodDisruptionBudget` and `tetra-cli` `pod_profile_gen.rs` sync are
slated for `v1.0.0`; they are not claimed in `v0.19.0`.

## Official test artifact and direct unproxied reproduction

- Artifact: `https://dl.k8s.io/v1.34.0/kubernetes-test-linux-amd64.tar.gz`
- SHA-256: `5bbe0ca00c8f09e9bfc2616fd90aa276d4d6840a17a7c14d07cdbd6906cbc58f`
- `e2e.test --version`: `v1.34.0`
- Ginkgo CLI: `2.21.0`
- Test client target: admin kubeconfig pointing directly at
  `https://127.0.0.1:6443`; **no proxy, shim, port-forward, or request
  rewriting layer** sits between `e2e.test` and the API server.
- No workarounds: zero `spec.unschedulable` patches, zero manual CoreDNS image
  xattr stripping, and zero `restricted-v1` relaxation.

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

## Out-of-box cap-free CoreDNS and live `v1/events`

`v0.19.0` ships the default CoreDNS image
`ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap` (digest
`sha256:cbf6a2fdb2c51cb00cdbcd624ae06c5666f1069d57029f3d54c3716da964148d`,
manifest list for `linux/amd64,linux/arm64`) and a `--coredns-image` override
(also accepted as `coredns-image` in server config YAML). On the pinned
Kubernetes `v1.34.0` conformance run:

- **Anonymous pull, zero auth:** no Docker credentials were present before
  server boot and `ctr -n k8s.io images ls` was empty pre-boot; the default
  image was pulled anonymously by CRI containerd as part of out-of-box
  `h3s server` add-on startup.
- **Zero xattr stripping:** mounting the image rootfs shows `/coredns` mode
  `-r-xr-xr-x`; `getfattr -d -m - -P /tmp/coredns-mnt/coredns` and
  `getcap /tmp/coredns-mnt/coredns` both produced empty output (no
  `security.capability` xattr and no file capabilities). No modification was
  performed.
- **Ready under untouched `restricted-v1`:** the `kube-system/coredns` Pod
  reached `1/1 Running` with `Ready=True` (`KubeletObservedReady`) and zero
  restarts, with Pod securityContext
  `{"runAsGroup":65532,"runAsNonRoot":true,"runAsUser":65532,"seccompProfile":{"type":"RuntimeDefault"}}`
  and container securityContext
  `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true}`.
- **In-cluster DNS:** a restricted-v1 proof Pod resolved
  `kubernetes.default.svc.cluster.local` to `10.43.0.1` and
  `kube-dns.kube-system.svc.cluster.local` to `10.43.0.10` through Service
  `kube-dns` (`10.43.0.10`, `53/UDP,53/TCP,9153/TCP`).
- **Live `v1/events` from `h3s-scheduler`:** `kubectl describe pod` and
  `kubectl get events -A` showed real core `v1` Events with
  `source.component: h3s-scheduler` and `reason: Scheduled` for both the
  CoreDNS Pod and the DNS proof Pod.

The upstream `registry.k8s.io/coredns/coredns:v1.11.3` image carries the file
capability `cap_net_bind_service=ep` on `/coredns`; under `restricted-v1`
(drop-ALL capabilities + `no_new_privs`) both `youki` and `runc` fail to exec
it (`exec /coredns: operation not permitted`). `v0.19.0` removes that
incompatibility at the image source with the cap-free default image instead of
stripping an xattr on the VM or relaxing `restricted-v1`. For operators who
override `--coredns-image`, an image whose `/coredns` binary has file
capabilities remains incompatible with `restricted-v1` and requires a cap-free
build.

## Measured scorecard: baseline `24` → `v0.19.0` `70 / 424`

All runs used a fresh throwaway Ubuntu 24.04 GCE `e2-standard-8` VM, one
out-of-box `h3s server` with embedded native agent and containerd/youki/CNI
runtime, and the exact commands above. Every row accounts for all `424`
selected specs with `0` pending.

| Stage | Revision | Non-serial (`395` selected) | Serial (`29` selected) | Combined (`424` selected) |
| :--- | :--- | ---: | ---: | ---: |
| Before G3-1 | `b47b688c` | 0 Passed / 395 Failed | 0 Passed / 29 Failed | **0 Passed / 424 Failed / 0 Pending** |
| G3-1 baseline | `6cb2b017` | 20 Passed / 375 Failed | 4 Passed / 25 Failed | **24 Passed / 400 Failed / 0 Pending** |
| Run 1 | `b4828f93` | 38 Passed / 357 Failed | 8 Passed / 21 Failed | **46 Passed / 378 Failed / 0 Pending** |
| Run 2 | `2c403be0` | 58 Passed / 337 Failed | 8 Passed / 21 Failed | **66 Passed / 358 Failed / 0 Pending** |
| **Run 3 (`v0.19.0`)** | **`07f1a905`** | **62 Passed / 333 Failed** | **8 Passed / 21 Failed** | **70 Passed / 354 Failed / 0 Pending** |

Run 3 timing and accounting: non-serial ran `395` of `7132` specs in
`2751.058 s` (suite `45m56.8s`); serial ran `29` of `7132` specs in
`2298.250 s` (suite `38m21.2s`). JSON/JUnit/Ginkgo reports account for all
`395 + 29 = 424` selected specs: **70 passed, 354 failed, 0 pending**.

- **`v1/events` `observeEventAfterAction` hangs: `0`.** Both logs contain `0`
  occurrences of `observeEventAfterAction` and `0` occurrences of
  `failed to list *v1.Event`. Both previously hanging serial scheduler
  predicates (`validates resource limits of pods that are allowed to run` and
  `validates that NodeSelector is respected if not matching`) passed.
- **API chunking worker panics: `0`.** The two API chunking specs ran to
  normal completion: one passed (`should return chunks of results for list
  calls`) and one failed with a normal assertion (`Expected <int>: 440 to be
  == <int>: 400` at `chunking.go:202`). No API chunking panic or worker crash
  occurred.
- **Observed panics:** 11 upstream goroutine `Fail()` entries (`7` non-serial
  at `apimachinery/resource_quota.go:2477`, `4` serial at
  `framework/daemonset/fixtures.go:85`); none is API chunking and none dropped
  a spec from the reports.

### Run 3 (`07f1a905`) deltas from Run 2 (`2c403be0`)

The `+4` passing delta comes from the G3-4a and G3-4b fixes:

- `[sig-network] ServiceCIDR and IPAddress API | should support IPAddress API operations [Conformance]`
- `[sig-network] ServiceCIDR and IPAddress API | should support ServiceCIDR API operations [Conformance]`
- `[sig-instrumentation] Events API | should ensure that an event can be fetched, patched, deleted, and listed [Conformance]` (Event `source` field selector)
- `[sig-node] Pods | should delete a collection of pods [Conformance]` (DeleteCollection 409 retry)

## Failure breakdown: `354 = 237 A + 50 B + 67 C`

Buckets follow the brief: **A** = `restricted-v1` security boundary refusals;
**B** = out-of-scope optional APIs / Pack B `PDB`; **C** = remaining safe
API/kubelet/controller gaps.

### Bucket A — `restricted-v1` security boundary refusals: 237

Pods outside the `restricted-v1` runtime profile are intentionally refused;
the profile was not weakened. Exact profile reason counts:

| Reason | Non-serial | Serial | Total |
| :--- | ---: | ---: | ---: |
| `exactly one ConfigMap or Secret volume source is required` | 100 | 0 | **100** |
| `runtime requires an explicit non-root UID` | 66 | 3 | **69** |
| `Pod contains an unsupported execution field` | 59 | 1 | **60** |
| `runtime requires allowPrivilegeEscalation=false` | 4 | 0 | **4** |
| `termination message policy is unsupported` | 3 | 0 | **3** |
| `runtime requires all capabilities dropped` | 1 | 0 | **1** |
| **Total** | **233** | **4** | **237** |

### Bucket B — out-of-scope optional APIs / Pack B `PDB`: 50

| Category | Non-serial | Serial | Total |
| :--- | ---: | ---: | ---: |
| CRDs / `apiextensions.k8s.io` | 22 | 0 | **22** |
| Optional CSI plugin APIs (`CSIDriver`/`CSINode`/`CSIStorageCapacity`/`CSIInlineVolumes`/`VolumeAttachment`/CSI PV source) | 7 | 0 | **7** |
| PriorityClass / scheduler preemption | 0 | 5 | **5** |
| PodDisruptionBudget / DisruptionController | 5 | 0 | **5** |
| ValidatingAdmissionPolicy | 4 | 0 | **4** |
| Admission webhooks / `admissionregistration.k8s.io` discovery | 3 | 0 | **3** |
| API Priority and Fairness (`FlowSchema`/`PriorityLevelConfiguration`) | 2 | 0 | **2** |
| Ingress / IngressClass API | 0 | 0 | **0** |
| Optional `events.k8s.io/v1` Events API | 0 | 0 | **0** |
| Multi-node-only conformance requirements (`>= 2` nodes) | 1 | 1 | **2** |
| **Total** | **44** | **6** | **50** |

### Bucket C — remaining safe API/kubelet/controller gaps: 67

| Category | Non-serial | Serial | Total |
| :--- | ---: | ---: | ---: |
| Workload/controller/kubelet pod startup or controller completion timeout (Jobs, CronJobs, StatefulSets, DaemonSets, ControllerRevision, activeDeadlineSeconds) | 25 | 7 | **32** |
| Unimplemented API resource/subresource/verb (`ResourceQuota` 12, `LimitRange` 2) | 14 | 0 | **14** |
| ReplicationController API missing | 11 | 4 | **15** |
| Service proxy `SessionAffinity` (`ClientIP`) not implemented | 4 | 0 | **4** |
| RuntimeClass overhead | 1 | 0 | **1** |
| API chunking `remainingItemCount` continue/metadata semantics | 1 | 0 | **1** |
| Core `v1` Event field selector (`source`) | 0 | 0 | **0** |
| Pod DeleteCollection resourceVersion conflict | 0 | 0 | **0** |
| **Total** | **56** | **11** | **67** |

Representative exact messages across the remaining failures:

```text
Error creating Pod: Pod cannot run under the restricted-v1 runtime profile (k8s-1.34-h3s-0.9.1):
exactly one ConfigMap or Secret volume source is required

creating CustomResourceDefinition: resource or subresource is not implemented
Waiting for the pdb to be created with minAvailable 0 in namespace disruption-4985: resource or subresource is not implemented
Conformance test suite needs a cluster with at least 2 nodes.

failed to ensure job completion in namespace: job-701: Timed out after 900.000s.
expected job "job-701/indexed-job" to have 4 successful pods. got 0
ClientIP affinity is not implemented by the native Service proxy
failed to create RuntimeClass resource: RuntimeClass overhead is not supported
Expected <int>: 440 to be == <int>: 400
```

`restricted-v1` remains enforced and untouched.

## What this means for `KP-41`

`KP-41` stays **pending**: `h3s` is **not CNCF Certified Kubernetes** and the
official `v1.34.0` suite passes **70 of 424** `[Conformance]` specs at
`v0.19.0` (`07f1a905`). The published number is the measured direct unproxied
scorecard, with the full remaining failure ledger above. `PodDisruptionBudget`
and `tetra-cli` `pod_profile_gen.rs` sync are slated for `v1.0.0`; `v1.0.0` is
not claimed, and `restricted-v1` remains enforced.

## Live 50-node HA Postgres `TLSv1.3` soak (`KP-42`, `v0.18.0`)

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
