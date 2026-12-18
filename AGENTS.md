# Repository Guidelines

## Project Structure

Mahoro is a Rust proxy kernel that aims to preserve Mihomo compatibility. The Cargo workspace members are under `crates/`. Start in `mahoro-cli` for the `mahoro` binary and daemon, `mahoro-core` for configuration and runtime logic, and `mahoro-api` for the controller API. Protocol code lives in `mahoro-inbound`, `mahoro-outbound`, and `mahoro-transport`. DNS, routing rules, TLS, and TUN have dedicated crates. `vendor/` holds patched dependencies.

CLI integration cases live in `crates/mahoro-cli/tests/`. Shared fixtures and differential scripts live in `tests/fixtures/` and `tests/parity/`. See the [architecture decisions](docs/architecture/DECISIONS.md), [research](docs/research/) and [historical acceptance records](docs/archive/README.md).

## Build, Test, and Run

Use the stable toolchain selected by `rust-toolchain.toml`. Run these commands from the repository root.

- `cargo build -p mahoro-cli` builds `mahoro` in `target/debug/`.
- `cargo run -p mahoro-cli -- -f /path/to/config.yaml` starts the daemon. Add `-t` to validate the config and exit.
- `cargo fmt --all -- --check` checks formatting. Run `cargo fmt --all` to apply it.
- `cargo clippy --workspace --all-targets -- -D warnings` checks lints.
- `cargo test --workspace` runs workspace tests. Use `cargo test -p mahoro-transport --test anytls_padding` to run one integration target.

## Coding Style

Follow Rust 2024 and rustfmt defaults, including four-space indentation. Use `snake_case` for files, modules, and functions and `UpperCamelCase` for types. Keep platform-specific code behind the existing `cfg` guards and follow the workspace lint policy, which denies unsafe code by default.

## Testing and Compatibility

Use source-local `#[test]` or `#[tokio::test]` tests and crate-level `tests/` for integration coverage. Name tests for the behavior they verify, such as `randomized_sizes_stay_below_the_upper_bound`. CI runs formatting, Clippy, and tests on Linux, macOS, and Windows. For changes to configuration, CLI, controller, or wire behavior, run the relevant parity cases against the pinned Mihomo reference in the ignored `reference/mihomo/` directory. Setup and commands are in [the test guide](tests/README.md).

## Commits and Pull Requests

- **每完成一个功能点，提交一次。** Make one commit per feature as soon as it is complete and verified.
- Use short imperative subjects, such as `Preserve binary ALPN in DNS service binding records`.
- In the PR, describe behavior changes, link related issues when available, and list the checks run, including relevant platforms and parity results.

## Agent skills

### Issue tracker

GitHub Issues (`VOD-Studio/mahoro`, via `gh` CLI); external PRs are not a triage surface. See `docs/agents/issue-tracker.md`.

### Triage labels

Default five canonical labels (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`CONTEXT.md` + `docs/adr/`), plus existing `docs/architecture/GLOSSARY.md` and `docs/architecture/DECISIONS.md`. See `docs/agents/domain.md`.
