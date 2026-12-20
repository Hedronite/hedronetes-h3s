# Native assigned-Pod runtime

`h3s agent --container-runtime-endpoint unix:///absolute/containerd.sock` runs a
native CRI reconciler alongside independent Node/Lease heartbeats and the
supervisor tunnel. Without the endpoint it still enrolls, but remains NotReady.
The endpoint must identify a local Unix socket. With runtime execution enabled,
run the agent with the privileges required by the configured runtime socket and
private Pod state; the tower lab fixture uses a root systemd service.

The node identity lists only Pods assigned to its node through the authenticated
API. A complete, validated list is required before orphan cleanup. Sandboxes and
containers carry h3s node and Pod UID labels; user Pod labels cannot override
these. After process restart the agent discovers/adopts existing runtime
objects. It handles committed-but-unacknowledged create/start operations on the
next reconciliation rather than assuming a failed RPC had no effect. Cleanup
checks ownership and removes only its own resources. Pod status writes retain
API resourceVersion/UID protection; conflicts retry from the next list.

The implementation creates sandbox network/PID/IPC isolation through CRI,
selects the configured `--default-runtime-handler` (default `youki`) or the
Pod RuntimeClass handler, creates and starts containers, observes CRI state, and
reports Pod/container IDs, addresses, restart counts and readiness.
A changed container specification replaces the container. Always, OnFailure
and Never govern exited-container restart; crash retries back off from ten to
300 seconds. An API failure does not remove workloads. Root Pod logs/state live
under `<data-dir>/agent/pods/<pod-uid>`. A successful orphan cleanup removes that
Pod's local state; container images remain cached.

Environment inputs support explicit values and Kubernetes-style `$(NAME)`
expansion, ConfigMap/Secret key references, envFrom, and basic downward identity
fields. References use node-scoped API access and resolve at container creation,
not on every sweep of a running container. Optional missing references are
honored. Binary ConfigMap data is not treated as environment text. Secret values
and CRI error bodies are not written to operator logs or Pod error messages.

CPU/memory limits translate with exact fixed-point arithmetic into CRI Linux
resources. The current security implementation requires an explicit non-root
numeric UID, disabled privilege escalation, dropped ALL capabilities and
RuntimeDefault seccomp. It preserves requested root-filesystem read-only mode and explicitly supplies the
Kubernetes v1.34 default masked/read-only proc paths. The container fingerprint
includes a runtime-profile version and Pod security context, so upgrading these
defaults replaces containers created with the older profile.
Image pull policy is honored for public images. Readiness supports exec, TCP and
HTTP with delay, period, timeout and success/failure thresholds; network probes
use the runtime-observed Pod IP, never a caller-selected host, credentials,
redirect destination or ambient proxy.

## RuntimeClass admission

The API now accepts an optional `spec.runtimeClassName` (DNS-1123 subdomain) in
the `restricted-v1` runtime profile after the `node.k8s.io/v1` `RuntimeClass`
API from G1 is present. On Pod create, after Pod Security and before the runtime
profile check, the API looks up the named `RuntimeClass`; a missing class is
403 Forbidden. A stored class with an invalid handler, invalid scheduling, or
non-null `overhead` fails closed (422 Invalid). The API merges
`scheduling.nodeSelector` into the Pod (conflicting Pod values are 403
Forbidden) and appends deduplicated `scheduling.tolerations`. The merge is
create-only; Pod updates and Server-Side Apply re-applies do not look up or
re-mutate the class, so image-only updates still work after a class is deleted.
The scheduler then places the Pod using the merged scheduling fields.

On the node, the kubelet resolves the Pod's `spec.runtimeClassName` after
validating assignment and before creating Pod state. A Pod without a class uses
the agent's `--default-runtime-handler` (a lowercase DNS label, default `youki`);
a Pod with a class fetches `apis/node.k8s.io/v1/runtimeclasses/{name}` through
its node-authorized API client, requires HTTP 200, rejects non-null `overhead`,
and validates the stored `handler` as a lowercase DNS label. Missing classes,
non-200 responses, invalid handlers and unsupported overhead fail closed; they
never fall back to the default handler. The agent also checks CRI
`StatusResponse.runtime_handlers`: when handlers are advertised, the resolved
name must be present; when a minimal fixture advertises none, only the
configured default handler is accepted. Failure is reported through the existing
PodSyncError retry path without calling `RunPodSandbox`.

The resolved handler is sent in `RunPodSandboxRequest.runtime_handler`, replaces
only ready sandboxes whose `runtime_handler` matches, and enters the container
fingerprint so handler changes recreate containers. Container sandbox/container
identity and `ImageSpec` pulling keep their existing default-handler behavior;
see the CRI v1 proto, where an empty `ImageSpec.runtime_handler` selects the
runtime default. `h3s runtime-info` reports `StatusResponse.runtime_handlers`
names and feature flags for operator verification. Cloud Hypervisor/Kata
packaging, configuration and the live KVM proof are documented in
[microvm-runtime](microvm-runtime.md). `spec.overhead` remains rejected by the profile.

## Current limits

This is an implementation checkpoint toward the full M1 workload contract.
Native [scheduling](scheduler.md), [Deployment/ReplicaSet reconciliation](workload-controllers.md),
the server's local agent and [ClusterFirst DNS translation](service-networking.md#clusterfirst-dns)
now ship. Cross-node Service/DNS traffic and complete Kubernetes conformance
remain incomplete. A Ready Node means its configured CRI runtime (and any
enabled Service proxy) report ready; it does not certify cross-node
Service/DNS or complete Kubernetes behavior.

The supported `restricted-v1` profile requires explicit restricted security
settings (non-root UID, `allowPrivilegeEscalation: false`, dropped ALL
capabilities, RuntimeDefault seccomp), `enableServiceLinks: false`,
ConfigMap/Secret (or the explicit local-path PVC) volumes, and a DNS policy of
Default, None or configured ClusterFirst. Optional `runtimeClassName` is
validated and removed from the generated profile probe; the kubelet resolves it
as the per-Pod CRI handler above. Bound ServiceAccount token projection ships
for the exact three-source projected volume (token, `kube-root-ca.crt`,
namespace) and `automountServiceAccountToken: true`; see
[ServiceAccount tokens](serviceaccounts.md). Service environment injection
(`enableServiceLinks: true`), init/ephemeral containers, emptyDir/hostPath/CSI
volumes, private image credentials, liveness/startup probes, host
networking/ports, custom security profiles and other unimplemented execution
fields return a PodSyncError instead of being silently ignored. Termination
grace is bounded to 0–30 seconds. Graceful Pod deletion/finalizers,
termination message files and full Kubernetes status/backoff conventions
remain incomplete. These limits do not waive any M1 acceptance requirement or
change M2's full-conformance scope.

[ConfigMap and Secret directory volumes](configuration-volumes.md) now provide
read-only CRI mounts, RAM-backed payloads, modes and eventual atomic updates.

The current API deletes Pods immediately; the reconciler removes the orphan's
runtime resources on its next complete list. General graceful API deletion,
finalizers/general garbage collection and hard power-loss behavior still
need their own implementation and verification.

## Verification

Workspace tests cover assignment/path/ownership boundaries, resource arithmetic,
probe destination restrictions, environment expansion, restart-policy/adoption
choices, stable condition transitions, and the existing authenticated API,
enrollment, supervisor and serving identities. A protocol/unit test is not proof
of a running container. Installed tests must create real Pods through stock
kubectl, inspect actual CRI IDs/processes, verify readiness and ConfigMap/Secret
consumption without leaking values, restart the agent/runtime, force a container
exit, observe replacement, and delete the Pod with scoped runtime cleanup.

The live acceptance manifest records the tested commit/package and the exact
configuration. Temporary tower lab root service installation is not the final
NixOS module or a portability result. The complete 24-check contract remains
in the acceptance lab.

Proc policy source: [Kubernetes v1.34 security-context utilities](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/securitycontext/util.go), Apache-2.0.
