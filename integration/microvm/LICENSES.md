# MicroVM static-subset licences and provenance

`configure-cloud-hypervisor.sh` installs a minimal subset of the upstream Kata
Containers `4.4.0` static release tarballs for Cloud Hypervisor microVMs. The
upstream tarballs ship only `edk2-licenses.txt`; this notice records the
component provenance and the Apache-2.0 / BSD-3-Clause terms that apply to the
installed binaries.

## Provenance

| Component | Version | Upstream source | Archive member installed |
| --- | --- | --- | --- |
| Kata Containers static release | `4.4.0` | <https://github.com/kata-containers/kata-containers/releases/tag/4.4.0> | `opt/kata/runtime-rs/bin/containerd-shim-kata-v2`, `opt/kata/share/kata-containers/kata-ubuntu-resolute.image`, `opt/kata/share/kata-containers/vmlinux-*`, symlinks |
| Cloud Hypervisor | `v54.1` | <https://github.com/cloud-hypervisor/cloud-hypervisor/tree/v54.1> | `opt/kata/bin/cloud-hypervisor` |
| virtiofsd | `1.14.0` | <https://gitlab.com/virtio-fs/virtiofsd> | `opt/kata/libexec/virtiofsd` |
| EDK2 licence notice | from Kata `4.4.0` archive | <https://github.com/tianocore/edk2> | `opt/kata/share/kata-qemu/qemu/edk2-licenses.txt` |

Upstream tarballs and SHA-256 digests:

| Architecture | Tarball | Size (bytes) | SHA-256 |
| --- | --- | ---: | --- |
| `amd64` | `kata-static-4.4.0-amd64.tar.zst` | `1046924760` | `ccbc0cbc591089d0c57012b78da64b23ef43e0bac0f869dc7bfebe8588c33986` |
| `arm64` | `kata-static-4.4.0-arm64.tar.zst` | `684580274` | `9dd4407d4b756858fe9ce33322a605f5a932743839a8ec47108e8513dcc3aaa3` |

The installed subset is about 164 MiB, not the full extracted release tree.
The `containerd-shim-kata-v2` binary reports Kata Containers Rust shim `4.4.0`
(commit `3fa2b14eec026be731b345ca955eed4cdc74db26`); the guest kernel is
`6.18.62` (`vmlinux-6.18.62-211` with `vmlinux.container` symlink) and the
guest rootfs image is `kata-ubuntu-resolute.image` with `kata-containers.img`
symlink.

## Licence notices

- **Kata Containers `4.4.0`** — Apache License 2.0 (`Apache-2.0`). The
  runtime-rs shim, Kata agent and supporting utilities are distributed under
  the Apache-2.0 terms; the guest kernel and guest image retain their own
  upstream licences and notices.
- **Cloud Hypervisor `v54.1`** — Apache License 2.0 and BSD 3-Clause
  (`Apache-2.0 AND BSD-3-Clause`). Copyright Cloud Hypervisor contributors.
- **virtiofsd `1.14.0`** — Apache License 2.0 and BSD 3-Clause
  (`Apache-2.0 AND BSD-3-Clause`). Copyright virtio-fs contributors.
- **EDK2** — `edk2-licenses.txt` is extracted unchanged into
  `<prefix>/share/kata-qemu/qemu/edk2-licenses.txt` to preserve the upstream
  notice shipped in the static archive.

## Apache License 2.0

The full Apache License 2.0 text is available at
<https://www.apache.org/licenses/LICENSE-2.0> and is also reproduced in this
repository at `integration/tower/licenses/containerd-LICENSE` (the same
Apache-2.0 terms apply to the components listed above). The repository's own
`LICENSE` file is Apache-2.0.

## BSD 3-Clause License

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice,
   this list of conditions and the following disclaimer.
2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.
3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software
   without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
