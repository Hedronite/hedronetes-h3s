<!-- Rust-TOPS adoption record (PROTOCOL.md §14.4). `cargo tops init` fills
the marks in double braces from the rust-tops.yaml it writes. Keep this file
current by hand: one row per rust-tops.yaml, every exemption in force, every
deviation. -->
# Rust-TOPS adoption record

This repository adopts the Rust-TOPS protocol from
[Hedronite/rust-tops](https://github.com/Hedronite/rust-tops).

| Item | Value |
| --- | --- |
| Protocol version | `1.7.0` |
| Spec | <https://github.com/Hedronite/rust-tops/blob/v0.8.2/PROTOCOL.md> |
| cargo-tops | 0.8.2 (`cargo install cargo-tops --version 0.8.2 --locked`) |

## Crates and thresholds

One row per `rust-tops.yaml`. The numbers are that file's `gates`.

| Crate | Class | Instance | Line % | Region % | Per-file line % | CRAP agent | CRAP human |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `h3s` | `binary-cli` | `crates/h3s/rust-tops.yaml` | 80 | 75 | 90 | 8 | 6 |
| `h3s-api` | `library-core` | `crates/h3s-api/rust-tops.yaml` | 95 | 90 | 90 | 6 | 4 |
| `h3s-apiserver` | `library-core` | `crates/h3s-apiserver/rust-tops.yaml` | 95 | 90 | 90 | 6 | 4 |
| `h3s-auth` | `library-core` | `crates/h3s-auth/rust-tops.yaml` | 95 | 90 | 90 | 6 | 4 |
| `h3s-certs` | `library-core` | `crates/h3s-certs/rust-tops.yaml` | 95 | 90 | 90 | 6 | 4 |
| `h3s-controllers` | `library-util` | `crates/h3s-controllers/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |
| `h3s-cri` | `library-util` | `crates/h3s-cri/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |
| `h3s-kubelet` | `library-util` | `crates/h3s-kubelet/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |
| `h3s-packaging` | `library-util` | `crates/h3s-packaging/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |
| `h3s-proxy` | `library-util` | `crates/h3s-proxy/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |
| `h3s-scheduler` | `library-util` | `crates/h3s-scheduler/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |
| `h3s-storage` | `library-core` | `crates/h3s-storage/rust-tops.yaml` | 95 | 90 | 90 | 6 | 4 |
| `h3s-supervisor` | `library-util` | `crates/h3s-supervisor/rust-tops.yaml` | 90 | 85 | 90 | 6 | 4 |

## Run the gate locally

This repository is a virtual workspace with 13 instances. Check and gate each
member with its own `--path`:

```sh
cargo tops check --path crates/<name>
cargo tops gate --max-tier 1 --path crates/<name>
```

The gate fails when coverage is under a floor above, when a new production
function's CRAP is over the agent threshold, or when an existing function's
CRAP rises (PROTOCOL.md §2.1, §7.5, §16).

## Baseline

Baseline: `rust-tops-baseline.json` under each `crates/<name>/` instance.

The crap layer compares each production function with that member's baseline
file. Without it, every function is judged as new. To refresh it, run the gate
for that member, then `cargo tops baseline --path crates/<name>`, and commit the
result with the change that moved the scores. Refresh it to record code that
got better or code that is new and under the threshold. Never refresh it to let
a score rise.

## Exemptions in force

Copy each `exemptions` entry of each `rust-tops.yaml` here.

| Path | Symbol | Layer | Reason | Owner | Expires |
| --- | --- | --- | --- | --- | --- |

None.

## Known deviations

None recorded.

## Why each class

- `h3s`: given with --class.
- `h3s-api`: given with --class.
- `h3s-apiserver`: given with --class.
- `h3s-auth`: given with --class.
- `h3s-certs`: given with --class.
- `h3s-controllers`: given with --class.
- `h3s-cri`: given with --class.
- `h3s-kubelet`: given with --class.
- `h3s-packaging`: given with --class.
- `h3s-proxy`: given with --class.
- `h3s-scheduler`: given with --class.
- `h3s-storage`: given with --class.
- `h3s-supervisor`: given with --class.
