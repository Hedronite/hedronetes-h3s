# Native worker bootstrap

`h3s agent` enrolls with the h3s API, obtains a node-scoped client certificate,
registers its own Node, and renews its own Lease every ten seconds. The worker
creates and retains its private key locally. The server signs a verified CSR;
neither the CA key nor an administrator credential is sent to the worker.

The [supervisor transport](supervisor-tunnel.md) connects automatically and carries
mutually authenticated health/readiness requests to the worker's real loopback
API. An explicit CRI endpoint enables native Pod reconciliation and reports
observed runtime/network readiness. Without it, the agent reports `Ready=False`,
reason `RuntimeNotReady`. Cross-node Service networking and DNS remain unfinished.
The server now includes a [native local agent](server-agent.md) by default;
`--disable-agent` selects the API-only configuration shown below.

## Operator configuration

Start the server with a stable private data directory and the actual reachable
server address in its TLS SANs. Example for the isolated tower lab pair:

```sh
h3s server --disable-agent --data-dir /var/lib/hedronetes \
  --write-kubeconfig /etc/hedronetes/h3s.yaml --tls-san 192.168.104.1
```

On first startup, the server creates `/var/lib/hedronetes/server/node-token`
(256 random bits encoded as 64 hexadecimal characters) and exports the public
CA to `/var/lib/hedronetes/server/ca.crt`. These files are mode 0600. Later
starts preserve them and reject a CA export that disagrees with the private PKI.
An explicit `--token-file` or `H3S_TOKEN` supplies a different enrollment token;
use the same configuration on subsequent server starts. Token files must be
private regular files, at most 1 KiB; token values must be 32–256 printable ASCII
bytes. Tokens are validated without echoing their values. CLI `--token` is also
supported, but a private file avoids putting a secret in process arguments.

Copy **only the public CA and enrollment token** through an authenticated
operator channel to a private worker configuration directory. Do not fetch and
trust an unauthenticated CA or disable TLS verification. Do not place secrets in
Nix derivations, the Nix store, Git, evidence archives, or logs.

```sh
h3s agent --server https://192.168.104.1:6443 \
  --server https://192.168.104.2:6443,https://192.168.104.3:6443 \
  --server-ca-file /etc/hedronetes/ca.crt \
  --token-file /etc/hedronetes/node-token \
  --node-name hedronetes-worker --node-ip 192.168.104.3 \
  --data-dir /var/lib/hedronetes
```

`--server` accepts repeated flags and comma-separated HTTPS origins; the ordered,
deduplicated list is carried into the agent. In `config.yaml`, `server:` accepts
either a single string or a YAML list; explicit CLI `--server` flags override
the configured list. Each server URL must be an HTTPS origin with no user
information, extra path, query or fragment. Redirects, ambient proxies, system
trust roots and TLS key logging are disabled for this client. The explicitly
supplied CA pins trust for every configured endpoint; normal server hostname/IP
verification remains enabled. The node name follows lowercase DNS subdomain
syntax and the IP identifies its reachable interface.

Without `--server-ca-file`, CA fetch tries configured endpoints in order and
persists the first CA that matches the secure token-file hash. Requests use a
sticky active endpoint that advances round-robin on transport errors or 5xx
responses with bounded backoff; non-idempotent creates are never silently
retried on another server. Heartbeats, Pod reconciliation/status updates and the
Service proxy follow the surviving endpoint list.

## Shared multi-server PKI and enrollment token

Several `h3s server` processes with separate `--data-dir` directories and one
Postgres primary can share one PKI directory through `--pki-dir <PATH>` (or the
`pki-dir` key in `config.yaml`). The default is `<data-dir>/server/tls`. The
directory must be a real private directory with mode 0700; it holds the shared
`cluster-pki.json` bundle and an exported `ca.crt`. Concurrent startup
serializes bundle creation, legacy-leaf repair and renewal under the private
PKI lock, installs new bundles with create-if-absent atomic replacement, and
loads the winning CA. A divergent `ca.crt` export fails startup rather than
being overwritten.

Pass the same complete union of serving names to every server: `--tls-san`
accepts repeated values or a comma-separated list, and `tls-san` accepts a YAML
list in `config.yaml`. Include every API server address, VIP and load-balancer
name, and any additional loopback or node endpoint clients will verify; the
persisted serving certificate must cover every requested name. Servers sharing
one `--pki-dir` therefore need the same SAN union, not one server-specific SAN
list each. The bundled serving key is shared with the CA and admin credentials,
so protect the PKI directory as cluster-private state.

Supply one shared enrollment token with `--token-file` (or `token-file` in
`config.yaml`); the file must be a regular private file with mode 0600 and
contain 32–256 printable ASCII bytes. Do not rely on independently generated
`<data-dir>/server/node-token` files when wiring multiple servers. Each server
still renders its own admin kubeconfig at `--write-kubeconfig` with mode 0600;
that file embeds an administrator private key and must stay private to its
operator. It is not a public cluster configuration or a substitute for node
credentials. Do not share PKI bundles, tokens, or admin kubeconfigs through
source control, Nix stores, or logs.

## Stock Kubernetes / GKE join (`--kubeconfig`)

`h3s agent --kubeconfig <PATH>` selects `JoinMode::Kubeconfig` for a stock
Kubernetes or GKE API server. The kubeconfig is a private regular file (mode
0600; symlinks are rejected) whose `current-context` resolves to an HTTPS API
origin, the cluster CA (`certificate-authority-data` or
`certificate-authority`), and a client certificate/key pair
(`client-certificate-data`/`client-certificate` and
`client-key-data`/`client-key`). Relative file paths resolve against the
kubeconfig directory. The client certificate must verify against the cluster CA
and identify `system:node:<node_name>` in `system:nodes`; a missing or
mismatched identity, malformed field or non-HTTPS origin fails closed. File
contents, keys and certificates are never logged or included in errors.

`--kubeconfig` conflicts with the h3s enrollment flags `--server`, `--token`,
`--token-file` and `--server-ca-file`; `--server` is required only in the
default `JoinMode::H3s`. `kubeconfig` is accepted as an agent `config.yaml` key.

```sh
h3s agent --kubeconfig /etc/hedronetes/kubeconfig \
  --node-name hedronetes-gke-1 --node-ip 10.0.0.10 \
  --data-dir /var/lib/hedronetes \
  --container-runtime-endpoint unix:///run/containerd/containerd.sock
```

In `JoinMode::Kubeconfig` the agent never dials `/v1-h3s/join`,
`/v1-h3s/serving` or `/v1-h3s/connect`, and does not start the h3s serving
certificate flow, supervisor tunnel or loopback kubelet listener. Node
registration, ten-second heartbeats, `kube-node-lease` Lease updates, Pod
sweep/CRI execution, ConfigMap/Secret and bound ServiceAccount token projection,
and Pod status updates all use the stock Kubernetes API.

Node create/status carries standard `status.nodeInfo` fields
(`kubeletVersion`, `operatingSystem`, `architecture`,
`containerRuntimeVersion`, `kernelVersion`, `osImage`). Optional
`--node-labels key=value` (repeatable or comma-separated; `node-labels` in
`config.yaml`) adds kubelet-allowed labels such as
`topology.kubernetes.io/zone` or `example.com/team` for scheduling selectors.
Restricted `node-restriction.kubernetes.io/*` and administrative
`kubernetes.io`/`k8s.io` labels, kubelet-managed hostname/OS/arch labels, and
malformed or duplicate labels are rejected.

Bound ServiceAccount `TokenRequest`s omit `audiences` by default so Kubernetes
or GKE uses the cluster's default issuer audience; this satisfies GKE v1.34
`ServiceAccountNodeAudienceRestriction` without hardcoding
`https://kubernetes.default.svc`. An explicit `--token-audience <AUD>`
(`token-audience` in `config.yaml`) sends exactly that audience instead. The
request remains bound to the assigned Pod name and UID. Stock Kubernetes
defaults `enableServiceLinks` to true, while the h3s `restricted-v1` Pod profile
requires `enableServiceLinks: false`; GKE CNI, Service routing, DNS and CSI
volumes are not provided by this join mode.

## Identity, restart and recovery

`<data-dir>/agent/identity.json` (0600, in a 0700 directory) persists the
original server origin, CA, node name, private key, signed CSR, random node
password, and issued certificate. The persisted identity binds to the cluster CA,
node name and password format rather than a fixed server URL: an existing file
remains valid when the configured endpoint moves or expands to the multi-server
list, while a different CA, renamed node or unsupported format is rejected. A
process lock prevents concurrent agents using this directory. Pending enrollment
is saved atomically before the network exchange, so a lost response can be
retried without losing the original node password.

A separate `<data-dir>/agent/serving.json` persists the worker-generated kubelet
serving key, CSR, node/CA binding and signed certificate with the same private
file protections. The node client certificate obtains this ServerAuth-only
leaf after registration. It does not reuse the client key. The listener binds
only `127.0.0.1`, with port 10250 by default (`--kubelet-port` selects another
local port). See [the private kubelet API](supervisor-tunnel.md#private-kubelet-api)
for TLS names, access control, proxy commands and recovery limits.

The API stores only the node password's SHA-256 hash under its internal
`/registry/h3s-node-identities/<name>` key. This key is not a Kubernetes resource.
The shared token allows new enrollment but cannot reclaim an enrolled name
without its original random node password. A pre-existing Node with no
registration record is rejected; there is no automatic adoption. These checks
and registry writes serialize against ordinary API mutations.

After successful enrollment, omit `--token-file` and remove the worker's shared
token copy. Startup uses the stored node identity and requires no shared token.
The CA file is still required. A restart validates the certificate chain, expiry,
key pair and exact node subject before contacting the API; changing the origin,
CA or node name fails without rewriting the saved identity. The server must
retain both PKI and registry across restarts. Back up private state through an
appropriate private operator channel.

The Node and Lease survive ordinary process restarts. If an administrator
deletes the Node, the agent recreates it and updates its existing Lease's owner
UID. Loss of the worker identity is not automatically recoverable with the
shared token. Enrollment record reset, certificate renewal/revocation, token
rotation orchestration, automatic IP discovery and a declarative NixOS service
module are not implemented yet. Certificates currently expire after one year;
no renewal claim is made.

## Protocol and validation

`POST /v1-h3s/join` accepts strict JSON (`node_name`, `password`, `csr_pem`) with
exactly one `Authorization: Bearer …` header. Impersonation headers are rejected.
The body is bounded to 16 KiB and ten seconds, the CSR to 8 KiB, and concurrent
accepted enrollment requests to four. The signer verifies the CSR signature
and replaces requested subject, SANs, extensions and privileges with a
client-auth leaf for `CN=system:node:<name>, O=system:nodes`. The response contains
only the public certificate and uses `Cache-Control: no-store`. First enrollment
returns 201, a valid retry 200, and invalid credentials 401 without secret data.
Ordinary Kubernetes API bearer authentication is not enabled by this endpoint.

```sh
cargo test -p h3s-apiserver --test bootstrap --locked
```

Real HTTPS tests cover token and CSR failure, oversized bodies, privilege
requests, duplicate/impersonation headers, competing node-name claims,
persisted name ownership, actual agent enrollment and scoped API operations,
process exclusion, restarts without a token, API restart, Node/Lease recovery,
CA/name rebinding and insecure-origin rejection. The separate two-VM evidence
must still establish the installed native worker's behavior on NixOS; these
in-process tests alone do not satisfy the full M1 join/tunnel acceptance check.
