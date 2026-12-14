# ZeroTier multipath bonding

This standalone crate follows [bonding.go in the pinned Go engine](https://github.com/metacubex/zerotier-go/blob/13fa6f45da5f/bonding.go).
See [LICENSE](LICENSE) and [NOTICE](NOTICE) for attribution. The node supplies
decoded frame payloads. The typed Go policies and nested options cannot cross
the generated cgo bridge, so ADR-003 applies.

Run the differential suite from the repository root with the pinned Go
dependencies cached locally.

```sh
python3 rust/app-cases/fixtures/zerotier-bonding-parity.py
```

The fixture compiles an ephemeral copy under Mihomo's module graph with
network module downloads disabled. It runs the upstream bonding tests and
compares Rust results to the Go engine via standard input and output.
