# PKI and RBAC foundation

`h3s-certs` generates a ten-year ECDSA cluster CA and one-year API serving/client certificates with explicit ServerAuth or ClientAuth usage. The TLS configuration uses rustls/aws-lc-rs. Client usernames come from the verified certificate's CN and groups from its O attributes, with `system:authenticated` added. The bootstrap administrator is `h3s-admin` in `system:masters`; authorized node issuance uses `system:node:<name>` and `system:nodes`.

The CA, serving certificate/key, and administrator certificate/key are persisted together in `cluster-pki.json`, inside the caller's runtime PKI directory. The directory must have mode 0700 and the file 0600. Bootstrap writes and syncs a temporary file, then installs it only if the destination is absent. Concurrent callers load the winning bundle. Existing malformed, expired, insecure, symlinked, future-version, or key-mismatched material is rejected without silently regenerating the CA. Changing the configured serving SANs also fails if the persisted certificate does not cover them. Back up the complete secret bundle privately; do not place it in source control, a Nix expression/store, or evidence logs.

For multi-server layouts, `h3s server --pki-dir` points every server at one shared `cluster-pki.json` and `ca.crt` directory while `--tls-san` carries the complete serving-name union; `--token-file` supplies one shared enrollment credential. The PKI lock and atomic create-if-absent install keep concurrent startup on one CA, and a divergent CA export is rejected. Concurrent serves across separate processes share store-level compare-and-set ledgers for Service ClusterIP/NodePort allocation, node CIDR assignment and enrollment records, so per-process locks are not treated as cross-server exclusion. Postgres startup refuses a hot standby or read-only transaction before running schema DDL.

`ClusterPki::kubeconfig` returns a JSON kubeconfig containing embedded credentials and the trusted CA. The caller must persist it with mode 0600. Missing client certificates are permitted at the TLS layer solely to support public health/version and future bearer authentication. Invalid certificates fail TLS. The HTTP layer must require authentication and authorization for protected paths; neither missing certificates nor caller-supplied headers grant an identity.

`h3s-auth` evaluates stock `k8s-openapi` v1.34 Role, ClusterRole, RoleBinding, and ClusterRoleBinding objects supplied by the API. It denies by default, isolates namespace RoleBindings, resolves User/Group/ServiceAccount subjects, and matches exact resource names, verbs/groups/resources, `*/subresource`, and nonresource URL prefixes. A node certificate does not by itself authorize access to arbitrary objects. The Kubernetes `system:masters` break-glass group is the only built-in unrestricted identity.

The executable API checkpoint now uses verified TLS identities and this RBAC evaluator for its implemented resource handlers. Complete RBAC mutation validation and privilege-escalation prevention, remaining NodeRestriction coverage, bootstrap-token exchange, bound ServiceAccount tokens, certificate renewal, and the full cluster workflow remain implementation work. The tests do not claim these capabilities are complete.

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
