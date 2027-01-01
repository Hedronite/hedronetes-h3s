# PKI and RBAC foundation

`h3s-certs` generates a ten-year ECDSA cluster CA and one-year API serving/client certificates with explicit ServerAuth or ClientAuth usage. The TLS configuration uses rustls/aws-lc-rs. Client usernames come from the verified certificate's CN and groups from its O attributes, with `system:authenticated` added. The bootstrap administrator is `h3s-admin` in `system:masters`; authorized node issuance uses `system:node:<name>` and `system:nodes`.

The CA, serving certificate/key, and administrator certificate/key are persisted together in `cluster-pki.json`, inside the caller's runtime PKI directory. The directory must have mode 0700 and the file 0600. Bootstrap writes and syncs a temporary file, then installs it only if the destination is absent. Concurrent callers load the winning bundle. Existing malformed, expired, insecure, symlinked, future-version, or key-mismatched material is rejected without silently regenerating the CA. Changing the configured serving SANs also fails if the persisted certificate does not cover them. Back up the complete secret bundle privately; do not place it in source control, a Nix expression/store, or evidence logs.

For multi-server layouts, `h3s server --pki-dir` points every server at one shared `cluster-pki.json` and `ca.crt` directory while `--tls-san` carries the complete serving-name union; `--token-file` supplies one shared enrollment credential. The PKI lock and atomic create-if-absent install keep concurrent startup on one CA, and a divergent CA export is rejected. Concurrent serves across separate processes share store-level compare-and-set ledgers for Service ClusterIP/NodePort allocation, node CIDR assignment and enrollment records, so per-process locks are not treated as cross-server exclusion. Postgres startup refuses a hot standby or read-only transaction before running schema DDL.

`ClusterPki::kubeconfig` returns a JSON kubeconfig containing embedded credentials and the trusted CA. The caller must persist it with mode 0600. Missing client certificates are permitted at the TLS layer solely to support public health/version and future bearer authentication. Invalid certificates fail TLS. The HTTP layer must require authentication and authorization for protected paths; neither missing certificates nor caller-supplied headers grant an identity.

`h3s-auth` evaluates stock `k8s-openapi` v1.34 Role, ClusterRole, RoleBinding, and ClusterRoleBinding objects supplied by the API. It denies by default, isolates namespace RoleBindings, resolves User/Group/ServiceAccount subjects, and matches exact resource names, verbs/groups/resources, `*/subresource`, and nonresource URL prefixes. A node certificate does not by itself authorize access to arbitrary objects. The Kubernetes `system:masters` break-glass group is the only built-in unrestricted identity.

The executable API checkpoint now uses verified TLS identities and this RBAC evaluator for its implemented resource handlers. Complete RBAC mutation validation and privilege-escalation prevention, remaining NodeRestriction coverage, bootstrap-token exchange, bound ServiceAccount tokens, root CA key rotation, and the full cluster workflow remain implementation work (leaf renewal shipped in `0.16.0`; see below). The tests do not claim these capabilities are complete.

Validation includes actual rustls handshake/data exchange, foreign CA and wrong-EKU rejection, hostname verification, expiry, corrupt/key-mismatched bundle rejection, private modes, concurrent bootstrap, and scoped RBAC decisions. The compiler pin remains 1.98.1; minimum Rust support was deliberately raised to 1.88 for rcgen 0.14.10 and is checked separately.

References: [Kubernetes authentication](https://kubernetes.io/docs/reference/access-authn-authz/authentication/), [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/), and the [v1.34 rule matching contract](https://github.com/kubernetes/kubernetes/blob/v1.34.0/pkg/apis/rbac/v1/evaluation_helpers.go).

The [node API policy](node-access.md) now grants the supported node operations and checks persisted Pod relationships; Node write restrictions also apply to RBAC-authorized requests. API tests cover scoped certificates, namespace isolation, watch revocation and overbroad-role rejection. This is a prerequisite for join, not a completed worker bootstrap.

## Strict X.509 compatibility and legacy serving repair

New serving and client certificates include an Authority Key Identifier. An
actual Python 3.13/OpenSSL probe rejected the earlier serving certificate under
its default strict verification, despite rustls and kubectl accepting it. Strict
verification remains enabled. Independent `openssl verify -x509_strict` tests
cover new clients/servers and reproduce the old failure before repair; OpenSSL
is a test dependency in the Nix package/development shell.

Opening a valid existing bundle now repairs only a serving leaf that lacks AKI.
A private advisory lock serializes bootstrap/repair, and fsync plus atomic
replacement persists the result. Repair retains the CA, serving private key,
subject, all existing DNS/IP SANs and original validity interval; it uses a new
serial. Existing administrator credentials/kubeconfigs are untouched. Corrupt,
expired, mismatched or insecure bundles still fail rather than being reset.
Subsequent opens are byte-stable. This targeted repair is not general renewal
or an expired-certificate recovery mechanism; legacy client renewal remains
separate work. The server must restart to begin serving the repaired leaf.

## Live leaf, node, and admin certificate rotation (`#40`, `0.16.0`)

`h3s` `0.16.0` rotates expiring **leaf** certificates without restarting
running servers or agents:

- **Server serving & admin certs:** `h3s server` serves TLS through
  `h3s_certs::ReloadableServerCert` and runs a background renewal loop
  (`crates/h3s/src/cert_reload.rs`, hourly poll against
  `h3s_certs::SERVING_RENEWAL_WINDOW`). When a serving leaf enters the renewal
  window, it persists the renewed bundle under the PKI advisory lock and swaps
  the live resolver in memory with zero restart and unchanged CA. When the
  bootstrap admin leaf renews, the admin kubeconfig is atomically rewritten
  (`0600` temp file + fsync + rename).
- **Agent client, tunnel & serving certs:** native `h3s agent` uses
  `h3s_certs::ReloadableClientCert` for both API HTTPS requests and WSS
  supervisor tunnels, plus `ReloadableServerCert` for kubelet serving TLS.
  Nodes renew client certificates live via authenticated
  `POST /v1-h3s/renew`. The handler requires a verified
  `system:node:<name>` client identity for the enrolled node matching the CSR
  and returns `403` for non-node and cross-node renewal requests. In
  `--kubeconfig` join mode, `h3s` does not run `/v1-h3s/renew`.
- **CA private-key lifetime boundary (honest non-claim):** automatic renewal
  covers serving, node, and admin **leaf** certificates only. It does **NOT**
  rotate the root CA key (10-year ECDSA validity). Root CA rotation remains a
  planned manual maintenance procedure.

## IPv4 `NetworkPolicy` isolation (`ip h3s_netpol`, `0.17.0`)

- **Least-privilege projection (`GET /v1-h3s/netpol`):** strictly node-bound via
  `user.node_name()` (`403` for non-node callers, `405` for non-`GET`),
  returning only sanitized `NetpolSnapshot` data (pod IPs, labels, ports,
  namespace labels, and `NetworkPolicy` specs — zero env, args, volumes, secret
  refs, or annotations). `NodeRestriction` isolation on `GET /api/v1/pods` is
  unchanged.
- **Dedicated owned nftables table (`ip h3s_netpol`):** owned with comment
  `hedronetes.io/netpol/v1:<digest>` (refuses foreign tables), separate from
  `ip h3s_proxy`. Per-pod subchains (`in_*` / `eg_*`) emit `return` on allow
  rules and end with `drop` so same-node Ingress+Egress policies cannot bypass
  one another. Enabled only in native `h3s agent` mode (`--kubeconfig` mode
  keeps `NetworkPolicy` disabled).
- **Scope & host prerequisite:** IPv4 only (IPv6 `NetworkPolicy` is not
  shipped). On Linux hosts using a CNI bridge, same-node pod-to-pod enforcement
  requires `br_netfilter` and `net.bridge.bridge-nf-call-iptables=1`.

## Manual three-phase root CA rollover (`0.18.0`)

`h3s certs rotate-ca` provides an **offline, operator-driven** three-phase
rollover of the cluster root CA against the shared PKI directory. It is
explicitly **not automatic root CA rotation**: there is no timer and no
background CA rotation loop, and the operator must distribute exports,
rolling-restart `h3s server` and `h3s agent` processes, and refresh join
tokens between phases.

```bash
h3s certs rotate-ca --phase stage    --data-dir /var/lib/hedronetes
h3s certs rotate-ca --phase cutover  --data-dir /var/lib/hedronetes
h3s certs rotate-ca --phase finalize --data-dir /var/lib/hedronetes --confirm
```

- **`stage`:** generates a new root CA and appends it to the persisted
  multi-PEM CA trust bundle without reissuing serving/client leaves. The active
  CA remains the original CA until cutover. The CLI atomically updates present
  `server/ca.crt` and `server/tls/ca.crt` exports, an existing admin kubeconfig
  (`--write-kubeconfig`, or the default data-dir kubeconfig target), and
  existing `K10...` join-token files with the new CA hash. Distribute updated
  `ca.crt`/kubeconfig and rolling-restart servers and agents before cutover;
  refresh external/printed join tokens with `h3s token rotate` (formatted
  `K10<new-ca-hash>::<secret>`).
- **`cutover`:** promotes the staged CA to active, keeps the previous CA in the
  trust bundle, and reissues the server and bootstrap admin leaves under the
  new CA (`--tls-san` overrides the reissued serving SANs when supplied).
  Rolling-restart servers and agents so all serving/client certificates are
  signed by the new CA, and verify all Nodes are `Ready` under the new CA
  before finalizing.
- **`finalize --confirm`:** requires `--confirm` as an operator attestation;
  retires the previous CA from the trust bundle, leaving only the active new
  CA. Rolling-restart servers and agents to drop trust in the old CA. Calling
  `finalize` without `--confirm`, repeating `stage`/`finalize`, or applying
  phases out of order fails closed without mutating the bundle.

**Multi-PEM CA trust bundles:** CA trust input accepts single- or multi-PEM
bundles (multiple `CERTIFICATE` blocks in one PEM, bounded and validated) for
TLS in `h3s-certs`, join CA fetch/hash validation, node client identity, and
admin kubeconfig trust. This allows the overlap window where old and new root
CAs are both trusted. During staged/cutover overlap, old-CA client leaves are
still trusted by servers until `finalize` retires the old CA; new leaves are
issued only under the new CA. The root CA private key never leaves the PKI
bundle, and bundle writes retain private permissions via atomic persistence.

## Conformance security surface (`0.19.0`)

- **Virtual POST-only review endpoints (`TokenReview`, `SAR`, `SSAR`,
  `LSAR`):** `authentication.k8s.io/v1` `TokenReview` and
  `authorization.k8s.io/v1` `SubjectAccessReview`,
  `SelfSubjectAccessReview`, and namespaced `LocalSubjectAccessReview` are
  virtual API surfaces. They accept only `POST` (`405` for other methods),
  return `201` with `metadata: {}` and a computed `status`, and are **never
  persisted** — tests assert the storage revision is unchanged after SAR,
  SSAR, and LSAR evaluation. `TokenReview` requires explicit RBAC on
  `tokenreviews` `create` (`403` for unprivileged callers), strips
  `spec.token` from responses, and returns a generic `authenticated: false`
  status without echoing the presented token for invalid, expired, or
  audience-mismatched tokens. `SSAR` evaluates only the authenticated caller
  (spoofed `spec.user`/`spec.groups` are ignored), `SAR` requires explicit
  RBAC and honors the NodeAuthorizer for node identities, and `LSAR` requires
  namespaced create RBAC, defaults/validates the request namespace, and
  rejects `nonResourceAttributes` (`400`) and namespace mismatches (`400`).
- **CSR PEM validation and explicit approval — no auto-approve or signer:**
  `certificates.k8s.io/v1` `CertificateSigningRequest` creation requires a
  non-empty `spec.signerName`, validates `spec.usages` against the supported
  Kubernetes usage list (usages are optional), and decodes `spec.request`
  from base64 to UTF-8 PEM that must contain a parseable
  `-----BEGIN CERTIFICATE REQUEST-----` block (`422` on bad base64, non-PEM,
  or invalid/malformed request). The server sets `spec.username`/`spec.groups`
  from the authenticated caller on create; `spec.request`, `spec.signerName`,
  `spec.username`, and `spec.groups` are immutable on update. Creation
  **never auto-approves or auto-signs** (status has no `Approved` condition or
  `certificate`); `/approval` requires an existing object, requires explicit
  RBAC, rejects contradictory `Approved` and `Denied` conditions (`422`), and
  preserves `spec`/metadata/`status.certificate`; `/status` likewise requires
  explicit RBAC and preserves `spec`. `h3s` does not run an automatic API CSR
  signer.
- **NodeAuthorizer own-node `v1/events` and Pod `deletecollection` deny:** Node
  identities remain default-deny and are restricted to their own Node
  boundaries. A node may `create`/`patch`/`update` namespaced core/v1 Events
  (`events`), while reads (`get`/`list`/`watch`), deletes,
  `deletecollection`, `events.k8s.io` events, the `events/status` subresource,
  cluster-scope events, and non-node identities are denied. Pod
  `deletecollection` is denied for node identities even when wildcard RBAC is
  granted; Pod read/delete and list/watch remain scoped to related Pods and
  the node's own `spec.nodeName` selection.
- **Namespace `/status` PSA revalidation:** Namespace `/status` updates merge
  incoming `metadata.labels`/`metadata.annotations` into the stored metadata,
  copy `spec` from the stored object, preserve the incoming `resourceVersion`,
  and re-run `admission::namespace`, so invalid
  `pod-security.kubernetes.io/*` settings are rejected with `422` even through
  `/status` and cannot bypass Pod Security Admission label validation. Valid
  labels/annotations still merge; only `enforce` is enforced and
  `restricted-v1` remains unchanged.
- **Untouched `restricted-v1` with cap-free CoreDNS:** the Pod runtime profile
  is unchanged and continues to refuse Pods outside `restricted-v1` (the
  `237` Bucket A conformance failures are enforced refusals). `v0.19.0` ships
  the default cap-free CoreDNS image
  `ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap` (and
  `--coredns-image` override), whose `/coredns` binary has no file
  capabilities or `security.capability` xattr (`getfattr`/`getcap` empty). It
  pulls anonymously, reaches `Ready=True` under untouched `restricted-v1`
  with zero manual xattr stripping, and resolves in-cluster DNS via
  `10.43.0.10`. See [conformance evidence](./conformance.md) for the
  `70 / 424` direct unproxied `v1.34.0` scorecard and failure ledger.
