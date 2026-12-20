# Node API access

Verified client certificates with CN `system:node:<name>` and organization
`system:nodes` now receive node API permissions without an administrator
kubeconfig or a broad `system:node` ClusterRole. Both identity attributes are
required. TLS validation and ordinary RBAC still apply; HTTP headers cannot
supply a node identity.

The [native agent](worker-bootstrap.md) now uses these permissions for token/CSR
enrollment, Node registration and Lease renewal. The [supervisor WebSocket transport](supervisor-tunnel.md) uses the same
node certificate. Authorized node proxy health/readiness requests now reach
the actual worker TLS API through that tunnel. The native CRI workload path
reports observed runtime readiness; Node registration alone does not demonstrate
container execution or cross-node network readiness.

## Supported permissions

| Resource | Built-in node access |
|---|---|
| Node | Create its own object; get or exact-name list/watch of itself; update/patch its own object and status, constrained by the field, taint, label and annotation guards below |
| Pod | Get assigned Pods; list/watch with an exact `spec.nodeName` selector or a related named Pod; update/patch assigned Pod status; delete assigned Pods with normal preconditions |
| Secret, ConfigMap | Get or exact-name list/watch when referenced by a Pod assigned to this node in the requested namespace |
| Lease | Get/create/update/patch/delete its own named Lease in `kube-node-lease` |
| Service, EndpointSlice | Read/list/watch for the node's service-network implementation |
| RuntimeClass (`node.k8s.io/v1`) | Read/list/watch only; writes and deletes are never granted and are denied by admission |
| PersistentVolume, PersistentVolumeClaim | Read/list/watch for assigned Pod volume mounts; writes and deletes are denied |
| ServiceAccount `token` | Create only when the TokenRequest is bound to a Pod assigned to this node; the token handler verifies the Pod name and UID |

There is no built-in grant to mutate workloads, bind Pods, read unrelated
Secrets, list all Pods, mutate RBAC, delete the node itself, or access `nodes/proxy`. That subresource requires
explicit API RBAC and uses the API's separate kubelet client identity. Discovery
uses the existing authenticated discovery binding. Unlisted resources and
verbs are denied by default for every verified node identity. Node identities
are not broadened by additive RBAC: even a wildcard `ClusterRoleBinding` to
`system:nodes` cannot authorize namespaces, services, deployments, RBAC,
Secrets/ConfigMaps outside their relationship checks, RuntimeClass mutations,
foreign leases or PersistentVolumeClaim mutations. The seeded read-only Node
topology grant (`h3s-network-topology`, when node CIDR allocation is enabled)
remains readable for Flannel; it grants no writes. Admission independently
rechecks the node write boundaries as defense in depth.

The pure permission policy lives in `h3s-auth`; the API supplies current
relationships from persisted Pod objects through its storage boundary. Secret
and ConfigMap relationships include ordinary and projected volumes, image pull
Secrets, env/envFrom for normal/init/ephemeral containers, and CSI node-publish
Secret references. Arbitrary names in annotations, literal environment values
or commands do not grant access. Legacy storage-plugin reference forms are not
implemented. A paginated registry snapshot supplies each relationship scan;
there is no separate node graph that can survive with stale grants after restart.

Parsed field selectors constrain the actual LIST/WATCH output. Name-only Pod
watches also acquire a node selector so deletion/recreation under the same name
on another node cannot expose that replacement. Relationship-based Secret and
ConfigMap streams recheck before emitting data; relationship loss produces a
watch ERROR/403 or closes a partially streamed list. Watch rechecks occur when
events arrive, not on a separate timer. Already delivered data cannot be revoked.

The API implements a default-deny Node allowlist rather than relying on RBAC
additivity. Role and ClusterRole bindings for node identities do not widen the
allowlisted surface except for explicit read-only Node topology access granted
by a Node-scoped RBAC rule. Node write admission still runs for every
node-identity mutation as defense in depth, including when an overbroad role is
present.

## Write restrictions

Admission is serialized with registry writes and uses the persisted object's
assignment, not a submitted `spec.nodeName`. A node may not bind Pods, update
their desired state, create ordinary or mirror Pods, modify foreign Pod status,
or delete foreign Pods. Pod resource-claim allocation status is protected.
Pod status strategy preserves stored spec and metadata before admission.
Node status preserves stored spec but accepts metadata changes, as required by
Flannel; node admission applies the restrictions below to those changes too.
See [strategic patch behavior and verification](strategic-patches.md).

A node identity may not create, update, patch or delete `node.k8s.io/v1`
RuntimeClass objects even when an additive ClusterRole grants those verbs;
node write admission returns 403 Forbidden.

Node creates and updates refuse administrator-owned `spec` fields:
`taints`, `unschedulable`, `externalID`, `providerID`, `podCIDR`, `podCIDRs` and
`configSource`. On update/patch those fields are immutable against the stored
Node; on create any node-supplied value is refused. Administrators retain
taint, scheduling and CIDR management through ordinary RBAC.

Node updates cannot add, change, or remove administrative labels in reserved
Kubernetes domains, and `node-restriction.kubernetes.io` labels and
annotations and their subdomains are always protected. The v1.34 kubelet label
exceptions and node/kubelet label namespaces remain available. Administrative
`kubernetes.io` and `k8s.io` annotation prefixes are refused on Node create and
update, while kubelet-owned standard annotations such as
`volumes.kubernetes.io/controller-managed-attach-detach`, kubelet/node
annotation namespaces and custom domains such as Flannel annotations remain
usable. Existing administrator labels and annotations are preserved. Nodes
cannot change Node ownership, finalizers, deletion timestamp or deletion grace
period metadata. Empty optional string/list representations are treated as
equivalent when checking these fields.

The Kubernetes `certificates.k8s.io/v1` `CertificateSigningRequest` (CSR) API
is not shipped. Native enrollment uses the API's `/v1-h3s/join` endpoint and
node serving-certificate issuance uses `/v1-h3s/serving`; neither creates a
`CertificateSigningRequest` resource. M1 also keeps network allocation and Node
ownership with administrative controllers. Mirror Pods, general certificate
rotation, storage allocation and delegated kubelet authentication remain
outside this surface; this does not claim full Kubernetes conformance.

Policy references: [Kubernetes v1.34 node authorization](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/node/),
[v1.34 NodeRestriction implementation](https://github.com/kubernetes/kubernetes/blob/v1.34.0/plugin/pkg/admission/noderestriction/admission.go),
and [kubelet label definitions](https://github.com/kubernetes/kubernetes/blob/v1.34.0/staging/src/k8s.io/kubelet/pkg/apis/well_known_labels.go).

## Verification

`cargo nextest run -p h3s-apiserver --test nodes` runs real rustls/HTTP requests
against the SQLite API. It covers self-registration and persisted status,
identity attributes, lease scope, overbroad-RBAC default-deny for unlisted
resources and Node create/update fields, taints and restricted annotations,
assigned/unassigned/foreign Pods, reference and namespace isolation,
status/binding/delete spoofing restrictions, bound-Pod TokenRequest, read-only
volume/service/runtime access, watch recreation, and Secret stream revocation.
`h3s-auth` tests cover the pure node allowlist and annotation policy. These are
API integration tests, not the two-VM join/runtime acceptance suite.
