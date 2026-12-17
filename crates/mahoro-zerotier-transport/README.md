# ZeroTier physical transport

This unit ports `transport/` and `tcpfallback/` from
`github.com/metacubex/zerotier-go` at `13fa6f45da5f`. The port retains
the upstream MPL 2.0 terms and attribution in LICENSE and NOTICE.

Run the checks from the repository root with the pinned Go module cached.
The byte stream fixtures never dial an external address. The Go probe
uses global addresses only to evaluate the pure address classification
functions.

```sh
unit=crates/mahoro-zerotier-transport
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/zerotier-tcpfallback.go | cmp - "$unit/tests/records.jsonl"
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/zerotier-tcpfallback-session.go | cmp - "$unit/tests/session.jsonl"
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/zerotier-transport-config.go | cmp - "$unit/tests/config.jsonl"
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/zerotier-transport.go | cmp - "$unit/tests/transport.jsonl"
bash rust/app-cases/fixtures/zerotier-transport-scope.sh | cmp - "$unit/tests/scope.jsonl"
cargo test --locked --manifest-path "$unit/Cargo.toml"
cargo clippy --locked --manifest-path "$unit/Cargo.toml" --all-targets -- -D warnings
bash rust/app-cases/fixtures/zerotier-tcpfallback-gate.sh
```

The temporary rust-anything bridge covers `HelloRecord` and `NewPolicy`.
Go exposes no fields of Policy to its JSON encoder. The independent
fixture therefore checks timed decisions and direct UDP recovery through
the public methods. It also checks IPv4-only relay encoding, IPv6 reception,
truncation and remaining input bytes. Each compact byte vector holds a
hexadecimal prefix followed by the specified number of raw 0xa5 bytes.
Following ADR-003, the socket and callback APIs use direct Rust integration
tests and pinned Go probes. The generated cgo bridge stays outside production.

The adapter injects interface discovery, socket policy and a node callback.
Call `start` once. On shutdown, call `close` and then await `wait` outside
the callback before retiring the node. The socket-selection fixture uses a
synthetic Go dialer. The network tests also use local loopback peers and a
paused clock to check relay setup, port rotation and peer eviction.
