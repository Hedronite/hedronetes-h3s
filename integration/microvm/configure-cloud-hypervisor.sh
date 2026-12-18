#!/usr/bin/env bash
# Install the minimal Kata Containers 4.4.0 runtime-rs Cloud Hypervisor subset.
set -euo pipefail

KATA_VERSION="4.4.0"
AMD64_URL="https://github.com/kata-containers/kata-containers/releases/download/${KATA_VERSION}/kata-static-${KATA_VERSION}-amd64.tar.zst"
ARM64_URL="https://github.com/kata-containers/kata-containers/releases/download/${KATA_VERSION}/kata-static-${KATA_VERSION}-arm64.tar.zst"
AMD64_SHA256="ccbc0cbc591089d0c57012b78da64b23ef43e0bac0f869dc7bfebe8588c33986"
ARM64_SHA256="9dd4407d4b756858fe9ce33322a605f5a932743839a8ec47108e8513dcc3aaa3"
ARCH=""
KATA_CACHE="${KATA_CACHE:-/var/cache/hedronetes/kata-containers}"
ARCHIVE=""
KATA_PREFIX="${KATA_PREFIX:-/opt/kata}"
CONFIG_PATH="${KATA_CONFIG:-/etc/kata-containers/runtime-rs/configuration.toml}"
SNIPPET_PATH="${KATA_SNIPPET:-/var/lib/hedronetes/containerd/kata-clh.toml}"
DEFAULT_RUNTIME="${KATA_DEFAULT_RUNTIME:-youki}"
RECONNECT_TIMEOUT_MS="${KATA_RECONNECT_TIMEOUT_MS:-120000}"
TEMPLATE=""
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<'USAGE'
Usage: configure-cloud-hypervisor.sh [options]

Options:
  --arch amd64|arm64          Target architecture (default: uname -m)
  --archive FILE              Use a local Kata 4.4.0 tarball and verify SHA-256
  --cache-dir DIR             Directory for cached tarball (default: /var/cache/hedronetes/kata-containers)
  --prefix DIR                Install prefix (default: /opt/kata)
  --config FILE               Rendered Kata config path (default: /etc/kata-containers/runtime-rs/configuration.toml)
  --snippet FILE              Output containerd v4 kata-clh runtime snippet path
  --default-runtime NAME      Default containerd OCI handler in snippet (default: youki)
  --reconnect-timeout-ms MS   Kata agent reconnect timeout (default: 120000; 3000 bare metal)
  --template FILE             Configuration template path
  --help                      Show this help

The tarball is SHA-256 verified and only the runtime-rs shim, Cloud Hypervisor,
virtiofsd, guest kernel, guest image, symlinks and edk2 notice are extracted
(about 164 MiB). The full tarball is never expanded inside the guest.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch) ARCH="${2:?--arch needs a value}"; shift 2 ;;
    --archive) ARCHIVE="${2:?--archive needs a value}"; shift 2 ;;
    --cache-dir) KATA_CACHE="${2:?--cache-dir needs a value}"; shift 2 ;;
    --prefix) KATA_PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
    --config) CONFIG_PATH="${2:?--config needs a value}"; shift 2 ;;
    --snippet) SNIPPET_PATH="${2:?--snippet needs a value}"; shift 2 ;;
    --default-runtime) DEFAULT_RUNTIME="${2:?--default-runtime needs a value}"; shift 2 ;;
    --reconnect-timeout-ms) RECONNECT_TIMEOUT_MS="${2:?--reconnect-timeout-ms needs a value}"; shift 2 ;;
    --template) TEMPLATE="${2:?--template needs a value}"; shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$ARCH" ]]; then
  case "$(uname -m)" in
    aarch64|arm64) ARCH="arm64" ;;
    x86_64|amd64) ARCH="amd64" ;;
    *) echo "unsupported architecture: $(uname -m); use --arch amd64|arm64" >&2; exit 2 ;;
  esac
fi

case "$ARCH" in
  amd64) URL="$AMD64_URL"; EXPECTED="$AMD64_SHA256" ;;
  arm64) URL="$ARM64_URL"; EXPECTED="$ARM64_SHA256" ;;
  *) echo "unsupported architecture: $ARCH; use amd64 or arm64" >&2; exit 2 ;;
esac

if [[ ! "$RECONNECT_TIMEOUT_MS" =~ ^[1-9][0-9]*$ ]]; then
  echo "reconnect timeout must be a positive integer number of milliseconds" >&2
  exit 2
fi
if [[ ! "$DEFAULT_RUNTIME" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || (( ${#DEFAULT_RUNTIME} > 63 )); then
  echo "default runtime must be a lowercase DNS label" >&2
  exit 2
fi
if [[ -z "$TEMPLATE" ]]; then
  TEMPLATE="$SCRIPT_DIR/configuration-clh-runtime-rs.toml.tmpl"
fi
[[ -f "$TEMPLATE" ]] || { echo "template not found: $TEMPLATE" >&2; exit 2; }

if [[ -z "$ARCHIVE" ]]; then
  mkdir -p "$KATA_CACHE"
  ARCHIVE="$KATA_CACHE/kata-static-${KATA_VERSION}-${ARCH}.tar.zst"
  if [[ ! -f "$ARCHIVE" ]]; then
    partial="$ARCHIVE.partial"
    rm -f "$partial"
    echo "downloading Kata ${KATA_VERSION} ${ARCH} static tarball"
    curl -fL --retry 3 --retry-delay 2 -o "$partial" "$URL"
    mv "$partial" "$ARCHIVE"
  fi
fi
[[ -f "$ARCHIVE" ]] || { echo "archive not found: $ARCHIVE" >&2; exit 2; }

actual="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
if [[ "$actual" != "$EXPECTED" ]]; then
  echo "SHA-256 mismatch for $ARCHIVE: expected $EXPECTED got $actual" >&2
  exit 1
fi

install -d -m 0755 "$KATA_PREFIX"
# Stream-extract only the Cloud Hypervisor runtime-rs subset. Archive paths are
# ./opt/kata/...; strip three components so they land under KATA_PREFIX.
tar --zstd -xf "$ARCHIVE" -C "$KATA_PREFIX" --strip-components=3 \
  --no-wildcards-match-slash --wildcards \
  './opt/kata/runtime-rs/bin/containerd-shim-kata-v2' \
  './opt/kata/bin/cloud-hypervisor' \
  './opt/kata/libexec/virtiofsd' \
  './opt/kata/share/kata-containers/kata-ubuntu-resolute.image' \
  './opt/kata/share/kata-containers/kata-containers.img' \
  './opt/kata/share/kata-containers/vmlinux.container' \
  './opt/kata/share/kata-containers/vmlinux-[0-9]*' \
  './opt/kata/share/kata-qemu/qemu/edk2-licenses.txt' \
  --exclude='*-debug*' --exclude='*-nvidia-gpu*' --exclude='*-dragonball*'

for required in \
  runtime-rs/bin/containerd-shim-kata-v2 \
  bin/cloud-hypervisor \
  libexec/virtiofsd \
  share/kata-containers/kata-ubuntu-resolute.image \
  share/kata-containers/kata-containers.img \
  share/kata-containers/vmlinux.container; do
  [[ -e "$KATA_PREFIX/$required" ]] || { echo "missing extracted file: $KATA_PREFIX/$required" >&2; exit 1; }
done
[[ -x "$KATA_PREFIX/runtime-rs/bin/containerd-shim-kata-v2" ]]
[[ -x "$KATA_PREFIX/bin/cloud-hypervisor" ]]
[[ -x "$KATA_PREFIX/libexec/virtiofsd" ]]

install -d -m 0755 "$(dirname "$CONFIG_PATH")"
rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT
sed -e "s|@KATA_ROOT@|$KATA_PREFIX|g" \
  -e "s|@RECONNECT_TIMEOUT_MS@|$RECONNECT_TIMEOUT_MS|g" \
  "$TEMPLATE" > "$rendered"
install -m 0644 "$rendered" "$CONFIG_PATH"

install -d -m 0755 "$(dirname "$SNIPPET_PATH")"
cat > "$SNIPPET_PATH" <<SNIPPET
# Hedronetes containerd v4 snippet for the Kata Containers 4.4.0 Cloud Hypervisor
# runtime handler. Merge into the project containerd config or import it, and
# keep the default runtime as selected by --default-runtime.
version = 4

[plugins."io.containerd.cri.v1.runtime".containerd]
  default_runtime_name = "$DEFAULT_RUNTIME"

  [plugins."io.containerd.cri.v1.runtime".containerd.runtimes.kata-clh]
    runtime_type = "io.containerd.kata.v2"
    runtime_path = "$KATA_PREFIX/runtime-rs/bin/containerd-shim-kata-v2"
    privileged_without_host_devices = false
    sandboxer = "podsandbox"
SNIPPET
chmod 0644 "$SNIPPET_PATH"

du -sh "$KATA_PREFIX"
echo "installed Kata ${KATA_VERSION} (${ARCH}) Cloud Hypervisor runtime-rs subset under $KATA_PREFIX"
echo "rendered $CONFIG_PATH (reconnect_timeout_ms=$RECONNECT_TIMEOUT_MS)"
echo "wrote containerd v4 snippet $SNIPPET_PATH (default_runtime_name=$DEFAULT_RUNTIME)"
