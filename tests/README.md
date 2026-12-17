# Testing Mahoro

Run `cargo test --workspace --locked` from the repository root. The CLI suite in
`crates/mahoro-cli/tests` runs the native binary. Shared inputs in `tests/fixtures`
include recorded wire data and Go programs used as peers. Normal Rust builds and
tests do not require Go.

## Compare against Mihomo

Use an isolated checkout of the reference at tag `v1.19.34`. The following commands
prepare a new checkout on Linux and run the CLI and controller suites.

```sh
git clone --branch v1.19.34 --depth 1 https://github.com/MetaCubeX/mihomo.git reference/mihomo
test "$(git -C reference/mihomo rev-parse HEAD)" = 0455d0d28c4526937380505153e65a843d8612e8
CGO_ENABLED=0 go -C reference/mihomo build -tags with_gvisor -o bin/mihomo .
cargo build --locked -p mahoro-cli
python3 tests/version-contract.py target/debug/mahoro
python3 tests/parity/cli-flags-parity.py
python3 tests/parity/config-diagnostics-parity.py --build target/debug/mahoro
python3 tests/parity/provider-options-parity.py --build target/debug/mahoro
```

Use Python 3.11 or later. The version check skips the reference tag check when
the checkout is absent. Feature-specific builds require the matching options
shown by `python3 tests/version-contract.py --help`.

## Protocol and platform checks

`python3 -B tests/parity/workspace-ignored-parity.py` builds local peers, then
runs the ignored workspace tests serially in a private Linux network namespace.
It needs the pinned source, cached Go dependencies, user namespaces, iproute2
and firewall tools. Platform suites for TUN or system DNS can change routes or
interface settings. Run those in disposable environments.

Use `python3 tests/parity/controller-core-upgrade-parity.py --target-dir target/upgrade-check`
to check forced installation, backup and restart against a loopback server. This
build embeds a temporary update URL. Keep it separate from distributable builds.
