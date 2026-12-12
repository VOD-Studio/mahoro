# Kcptun configuration and KCP stream

This standalone prerequisite implements `transport/kcptun.Config.FillDefaults` value normalization and the 24-byte little-endian KCP segment used by the pinned Mihomo transport. Its codec borrows the segment payload and reads or appends one segment at a time, including when several segments share a datagram.

The pinned Mihomo Go probe evaluates eight configuration profiles and exchanges real `kcp-go` segments between two in-memory endpoints. Seven datagrams cover bidirectional binary data, ACKs, a filled receive window, a window request, and a window advertisement coalesced with a data segment. Each Rust decoder result is checked field by field and each Rust encoder result is checked against the complete Go datagram. The probe checks that the Go peers read back the sent payloads and that both finish with empty send queues. Timestamps come from the Go monotonic clock.

Run the checked-in vectors from the repository root, or set `KCPTUN_GO_VECTORS` to regenerate the differential against the local pinned source. The live command assumes that the pinned Go dependencies are already cached.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-wire.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo \
  run -mod=readonly "$PWD/rust/units/kcptun-rs/tests/reference.go" > "$scratch/vectors.json"
KCPTUN_GO_VECTORS="$scratch/vectors.json" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path rust/units/kcptun-rs/Cargo.toml
```

## Plain KCP stream milestone

The native session exchanges ordered bytes through standard KCP, with an MTU, bounded send and receive windows, cumulative and selective acknowledgments, and retransmission from the initial 200 ms timeout. The local pinned Go `UDPSession` transfers 5,918 bytes in each direction with a 128-byte MTU, both normally and with the first Rust datagram withheld. It uses `ServeConn(nil, 0, 0, ...)` on loopback, below the Mihomo config defaults that supply FEC shard counts. The in-memory Rust tests also exercise out-of-order delivery, partial reads, duplicate suppression, closed receive windows, and window reopening.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-session.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/session-peer" "$PWD/rust/units/kcptun-rs/tests/session-peer.go"
KCPTUN_GO_SESSION_PEER="$scratch/session-peer" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path rust/units/kcptun-rs/Cargo.toml --test session -- --ignored
```

- The MIT-licensed Go reference uses stream mode, accepts one-segment receive windows, and starts zero-window probes at 500 ms. [Go reference](https://github.com/MetaCubeX/kcp-go)
- The MIT-licensed `kcp` crate has stream-mode and caller-provided time APIs. Version 0.6.0 starts probes at 7 seconds and applies a receive-window floor of 128 segments. [License](https://docs.rs/crate/kcp/0.6.0/source/LICENSE), [0.6.0 source](https://docs.rs/crate/kcp/0.6.0/source/src/kcp.rs)
- The MIT-licensed `kcp-core` crate is a synchronous Rust engine that reads its own monotonic clock. Its companion async layer uses the `tokio_kcp` convention of initially sending conversation zero. [Manifest](https://raw.githubusercontent.com/leihuxi/rust-kcp/main/kcp-core/Cargo.toml), [engine](https://raw.githubusercontent.com/leihuxi/rust-kcp/main/kcp-core/src/engine.rs)
- The original MIT-licensed C engine would bring a C toolchain and an FFI boundary. [Upstream KCP](https://github.com/skywind3000/kcp)

Reusing a crate could reduce protocol maintenance, with timing and window behavior requiring pinned-reference verification. The native session uses the existing wire codec and needs no additional dependencies. Maintaining it in this repository requires extending the state-machine differential alongside the supported behavior.

Future transport work includes RTT estimation, fast retransmit, a timer for zero-window probes, congestion control and pacing, config diagnostics, UDP packet encryption and FEC, SMUX sessions, pooling, and runtime integration, including the standalone Snappy codec.
