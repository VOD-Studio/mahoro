# Kcptun SMUX v1 interoperability

This test package compiles the workspace SMUX implementation from `crates/mahoro-transport/src/smux.rs` and `crates/mahoro-transport/src/smux/client.rs`. Its build script stages those same files in Cargo's build output so their module layout resolves. It needs only the existing SMUX dependencies and the standalone `kcptun-rs` packet carrier.

The pinned Mihomo fixture calls `kcptun.NewServer` and `kcptun.NewClient.OpenStream`. It uses the default SMUX v1 and 10+3 FEC, with `crypt: null`, a 128-byte UDP MTU, and `nocomp: true` to isolate SMUX. A Tokio duplex stream connects the native SMUX implementation to `PacketSession` over UDP loopback. Both endpoint directions open streams 3 and 5 on one KCP session and echo separate binary payloads of 497 and 5,719 bytes. The Rust client also closes stream 3, confirms that Go received its FIN, and exchanges a further 117 bytes on stream 5 before closing it.

Kcptun selects an 8,192-byte maximum send frame, a 4 MiB receive budget, a 2 MiB stream budget, and 10-second keepalives with a default 30-second timeout. The workspace v1 implementation uses a 32 KiB maximum send frame and a shared 4 MiB receive budget. This gate uses writes below 8 KiB. Configurable frame and buffer limits, keepalive and idle timeout behavior, default Snappy composition, and v2 `UPD` flow control remain separate. The pinned v2 stream starts with 256 KiB of peer credit and updates it through `UPD` frames.

Run from the repository root with the pinned Go dependencies already cached.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-smux.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/smux-peer" "$PWD/rust/units/kcptun-smux-check/tests/peer.go"
KCPTUN_GO_SMUX_PEER="$scratch/smux-peer" TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path rust/units/kcptun-smux-check/Cargo.toml -- --include-ignored
```
