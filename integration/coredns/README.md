# Cap-free CoreDNS image for h3s

## Root cause

Upstream `registry.k8s.io/coredns/coredns:v1.11.3` expects to bind privileged
port 53 and carries a `security.capability` xattr (`cap_net_bind_service=+ep`)
on `/coredns`. h3s runs CoreDNS unprivileged on port 1053 with the
`restricted-v1` pod profile: `capabilities.drop: ["ALL"]`,
`allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`,
`runAsNonRoot: true`, and UID/GID 65532. The file capability is both
unnecessary on `:1053` and incompatible with the restricted profile's no
privilege gain contract.

## Reproducible cap-free image

`integration/coredns/Dockerfile` repacks the pinned multi-arch upstream binary
using `FROM --platform=$BUILDPLATFORM alpine:3.21`. It copies the binary through
`cat /tmp/coredns > /coredns`, `chmod 0555`, and `cmp` verification. Writing a
new file through a POSIX shell strips file capabilities/xattrs reliably and
works on any POSIX shell. The final `scratch` image contains only the CA bundle
and `/coredns`, runs as `65532:65532`, and exposes `1053`, `1053/udp`, `8080`,
`8181`, and `9153`.

Build and verify locally:

```sh
docker build -t coredns-nocap:test integration/coredns
docker run --rm --cap-drop=ALL --security-opt=no-new-privileges:true \
  --user=65532:65532 --read-only coredns-nocap:test -version
```

The image is published multi-arch (`linux/amd64`, `linux/arm64`) by
`.github/workflows/coredns-image.yml` to:

```
ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap
```

## Using a custom image

The server defaults to the cap-free image above. Override it with the CLI flag
or server config key:

```sh
h3s server --coredns-image ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap
```

```yaml
server:
  coredns-image: ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap
```

The `h3s-controllers` CoreDNS bootstrapper uses the supplied image for newly
created CoreDNS Deployments and leaves the `restricted-v1` `securityContext`
untouched.

## Existing cluster migration

For an existing cluster whose CoreDNS Deployment still references the upstream
image (CoreDNS bootstrap is create-if-missing), update the image in place:

```sh
kubectl -n kube-system set image deploy/coredns coredns=ghcr.io/hedronite/hedronetes-h3s/coredns:v1.11.3-nocap
```
