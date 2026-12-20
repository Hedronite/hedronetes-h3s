# External runtime installation

`h3s` ships as a static `musl` Linux binary for `amd64` and `arm64`. The binary
does **not** embed or extract containerd, youki, CNI plugins or the pause image.
Runtime components are explicit operator-managed host dependencies.

## Dependency matrix

| Component | Required | Pinned source / version | Notes |
| :--- | :--- | :--- | :--- |
| `h3s` binary | yes | GitHub Release `h3s-v<version>-linux-<amd64\|arm64>` + `SHA256SUMS` | Static `musl` release artifact; verify checksum and provenance before install. |
| containerd | yes | `2.3.5` static archive (`containerd-static-2.3.5-linux-<amd64\|arm64>.tar.gz`) | Supplies `containerd`, `containerd-shim-runc-v2` and `ctr`. A compatible CRI v1 runtime may be configured instead. |
| youki | yes for Pods | `0.7.0` / patched `0.7.0-h3s.1` built with `v2,systemd,seccomp,cgroupsv2_devices` | Must report cgroup v2 + systemd enabled in `youki features` and a `libseccomp` version. Do not use the unpatched upstream `youki 0.7.0` static musl release: it lacks cgroup/seccomp support and is rejected by the installer. |
| CNI plugins | yes | `containernetworking/plugins` `v1.9.1` (`bridge`, `host-local`, `loopback`, `portmap`) | Static archives for `amd64` and `arm64`. |
| Flannel CNI plugin | yes for Flannel | `flannel-io/cni-plugin` `v1.9.1-flannel3` (`flannel-<amd64\|arm64>` installed as `flannel`) | The Flannel daemon itself is a host service, not a h3s DaemonSet. |
| nftables | optional | Distribution `nft` package | Required only when `--service-proxy-nft /path/to/nft` is enabled. |
| Cloud Hypervisor / Kata | optional | Kata Containers `4.4.0` `runtime-rs` static subset (~164 MiB) | Used by `examples/runtimeclass-cloud-hypervisor.yaml` / `examples/microvm-pod.yaml`; see [microvm-runtime](microvm-runtime.md) and `integration/microvm/configure-cloud-hypervisor.sh`. |
| pause image | yes for sandbox Pods | Pinned image digest in the sample containerd config (`registry.k8s.io/pause@sha256:f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4`) | Not embedded; containerd pulls/imports it according to your config. |

The h3s kernel/host prerequisites are Linux with cgroups v2, namespaces, and a
CRI socket reachable by `h3s agent` (for example
`unix:///run/hedronetes/containerd/containerd.sock`). Flannel, bridge,
netfilter and `br_netfilter` setup remain host/operator configuration.

## Opt-in installer (`integration/install-runtime.sh`)

`integration/install-runtime.sh` is a root-run, opt-in host installer. It
downloads the pinned upstream archives for the detected architecture, verifies
every archive against the SHA-256 digest published in that release's checksum
file, extracts only allowlisted binaries, and installs them into a versioned
directory under `--prefix` (default `/opt/hedronetes/runtime`):

```text
/opt/hedronetes/runtime/containerd-2.3.5-cni-1.9.1-flannel-1.9.1-flannel3/bin/
  containerd
  containerd-shim-runc-v2
  ctr
  bridge
  host-local
  loopback
  portmap
  flannel
  youki        # present only when a verified youki was supplied
```

It never edits `/etc/containerd`, never enables or installs systemd units, and
never deletes older bundle directories. It prints the installed paths and a
sample containerd v4 configuration snippet on success.

```bash
# Inspect the plan, URLs and pinned digests without downloading or writing
integration/install-runtime.sh --dry-run

# Install containerd + CNI + Flannel CNI and a prebuilt seccomp-capable youki
sudo integration/install-runtime.sh \
  --prefix /opt/hedronetes/runtime \
  --youki-path /usr/local/bin/youki

# Include a pointer to the optional Kata/Cloud Hypervisor installer
sudo integration/install-runtime.sh --youki-path /usr/local/bin/youki --with-microvm
```

### youki verification and source build

By default the installer **fails closed** if no suitable `youki` is available.
It checks the binary passed with `--youki-path` (or `youki` on `PATH`):

- executable regular file;
- `youki --version` succeeds and reports a `libseccomp` version;
- `youki features` reports `"v2": true` and `"systemd": true`.

The unpatched upstream `youki 0.7.0` static musl release is not accepted. Build
from pinned upstream source when a distro package is not available:

```bash
# Debian/Ubuntu dependencies
sudo apt-get install -y build-essential git cargo rustc \
  libseccomp-dev libelf-dev zlib1g-dev pkg-config

# Fedora dependencies
# sudo dnf install -y gcc git cargo rust libseccomp-devel \
#   elfutils-libelf-devel zlib-devel pkgconf-pkg-config

git clone https://github.com/youki-dev/youki.git
cd youki
git checkout v0.7.0
# Optional project patch: integration/tower/patches/youki-0.7.0-exec-seccomp.patch
cargo build --release --locked -p youki \
  --features v2,systemd,seccomp,cgroupsv2_devices
sudo install -m 0755 target/release/youki /usr/local/bin/youki
sudo integration/install-runtime.sh --youki-path /usr/local/bin/youki
```

Distro packages may be used only when they pass the same version/features
checks. `--skip-youki-check` is available for installing only containerd/CNI
pieces while preparing a node; it prints an explicit warning and the node stays
`NotReady` until a verified youki is supplied.

### `--with-microvm`

`--with-microvm` points to `integration/microvm/configure-cloud-hypervisor.sh`
and prints the exact architecture-appropriate invocation; it does not run the
Kata installer automatically. Run that script separately after reviewing
[docs/microvm-runtime.md](microvm-runtime.md):

```bash
sudo integration/microvm/configure-cloud-hypervisor.sh --arch amd64
# or: --arch arm64
```

## Pinned upstream digests

The installer carries these SHA-256 digests, verified against the release-published
`.sha256sum`/`.sha256` files and by downloading the archives and recomputing
`sha256sum`:

| Archive | Architecture | SHA-256 |
| :--- | :--- | :--- |
| `containerd-static-2.3.5-linux-amd64.tar.gz` | amd64 | `9226314c72cf8e6145dc6ec6b9368324edee191252ec3a6f218751c0d183d78d` |
| `containerd-static-2.3.5-linux-arm64.tar.gz` | arm64 | `026cd6e28f60da9cebbe8cf0c602a935c6aa48aa257495fec478d021f71b4ff5` |
| `cni-plugins-linux-amd64-v1.9.1.tgz` | amd64 | `b98f74a0f8522f0a83867178729c1aa70f2158f90c45a2ca8fa791db1c76b303` |
| `cni-plugins-linux-arm64-v1.9.1.tgz` | arm64 | `56171987d3947707c3563db2f4001bccaf50fd63468611b9f3cbecb1375ee7ec` |
| `cni-plugin-flannel-linux-amd64-v1.9.1.tgz` | amd64 | `5d2354d0662885d1290573dbf78c79f11e7fcf0706fb325c3125a77edd6cdaf6` |
| `cni-plugin-flannel-linux-arm64-v1.9.1.tgz` | arm64 | `691c01b5a3375e2b13910ef7b713bc2b8137047fb09fba363f2f3e3796ad84d9` |

Upstream checksum sources:

- containerd `v2.3.5`: `https://github.com/containerd/containerd/releases/download/v2.3.5/containerd-static-2.3.5-linux-<arch>.tar.gz.sha256sum`
- CNI plugins `v1.9.1`: `https://github.com/containernetworking/plugins/releases/download/v1.9.1/cni-plugins-linux-<arch>-v1.9.1.tgz.sha256`
- Flannel CNI `v1.9.1-flannel3`: `https://github.com/flannel-io/cni-plugin/releases/download/v1.9.1-flannel3/cni-plugin-flannel-linux-<arch>-v1.9.1.tgz.sha256`

Verify a downloaded archive manually with:

```bash
sha256sum -c containerd-static-2.3.5-linux-amd64.tar.gz.sha256sum
sha256sum -c cni-plugins-linux-amd64-v1.9.1.tgz.sha256
sha256sum -c cni-plugin-flannel-linux-amd64-v1.9.1.tgz.sha256
```

Release binaries are accompanied by a combined `SHA256SUMS` and build
provenance attestations. Verify on a workstation with:

```bash
sha256sum -c SHA256SUMS
gh attestation verify h3s-v0.14.0-linux-amd64 \
  --repo Hedronite/hedronetes-h3s
```

## Manual installation

### Release binary on Debian/Ubuntu

```bash
sudo apt-get update
sudo apt-get install -y curl ca-certificates tar

# Download the static release binary and SHA256SUMS from GitHub Releases, then:
sha256sum -c SHA256SUMS
sudo install -m 0755 h3s-v0.14.0-linux-amd64 /usr/local/bin/h3s
h3s --version

# Optional runtime dependencies and youki build dependencies:
sudo apt-get install -y git cargo rustc build-essential pkg-config \
  libseccomp-dev libelf-dev zlib1g-dev nftables

sudo integration/install-runtime.sh --youki-path /usr/local/bin/youki
```

### Release binary on Fedora

```bash
sudo dnf install -y curl ca-certificates tar
sha256sum -c SHA256SUMS
sudo install -m 0755 h3s-v0.14.0-linux-amd64 /usr/local/bin/h3s
h3s --version

sudo dnf install -y git cargo rust gcc pkgconf-pkg-config \
  libseccomp-devel elfutils-libelf-devel zlib-devel nftables

sudo integration/install-runtime.sh --youki-path /usr/local/bin/youki
```

### NixOS

The repository flake exports `h3s`, `containerd`, `youki`, `cni-plugins` and
`flannel-cni` helper packages and the `nixosModules.h3s` module for the
aarch64-linux path. The flake does not embed runtime binaries in `h3s` and
currently marks x86_64-linux unsupported; on x86_64 use the static release
binary and external runtime installer above, or add x86_64-linux packages to
the flake separately. Keep runtime paths outside the Nix store where they are
mutable (for example `/opt/hedronetes/runtime` or `/var/lib/hedronetes`).

### Service configuration

The installer does not write `/etc/containerd/config.toml` or install a systemd
unit. Use the printed sample snippet as a starting point, point
`BinaryName` at the installed `.../bin/youki`, point containerd's CNI `bin_dirs`
at `.../bin`, and keep the config under operator control. Start `h3s` with an
explicit runtime endpoint, for example:

```bash
h3s server --container-runtime-endpoint \
  unix:///run/hedronetes/containerd/containerd.sock
```

The optional MicroVM/Kata path is documented separately in
[docs/microvm-runtime.md](microvm-runtime.md).
