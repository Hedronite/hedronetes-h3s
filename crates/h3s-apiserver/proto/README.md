# Kubernetes Protobuf descriptors

These Apache-2.0 schemas are copied unchanged from the Kubernetes `api` and `apimachinery` repositories at `v0.34.11`. Original copyright/license headers remain in every file. `sources.json` records each upstream URL and SHA-256. They define wire types, not a Go control plane or runtime dependency.

The checked-in `kubernetes-v1.34.bin` descriptor was regenerated with `libprotoc 31.1` (`protoc-bin-vendored 3.2.0`). Its SHA-256 is `26ac379370ebb3b6bd5eb573f14553f7a98facbdfc4ee46df32736225c100bd5`. Runtime decoding uses prost-reflect and the descriptor; ordinary Cargo builds do not require protoc or network schema downloads.

Regenerate from the repository root using `nix develop --option builders "" --command bash crates/h3s-apiserver/proto/regenerate.sh`. Review descriptor/hash changes and re-run wire/client integration tests whenever schemas or the generator change.

The decoder verifies the `k8s\0` prefix, runtime.Unknown envelope, and supported GVK before decoding the raw resource. Kubernetes-specific Time, Quantity, IntOrString, raw JSON, bytes, and integer representations are converted before the same k8s-openapi validation used for JSON requests. The descriptor includes several upcoming M1 groups, but the API only accepts kinds registered in its implemented resource table.
