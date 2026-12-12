# Kcptun SMUX v1 interoperability

This test package compiles the workspace SMUX implementation from `crates/mahoro-transport/src/smux.rs` and `crates/mahoro-transport/src/smux/client.rs`. Its build script stages those same files in Cargo's build output so their module layout resolves. The harness uses the existing SMUX dependencies and the standalone `kcptun-rs` packet carrier and `kcptun-snappy-rs` codec.

The pinned Mihomo fixture calls `kcptun.NewServer` and `kcptun.NewClient.OpenStream`. It uses the default SMUX v1 and 10+3 FEC, with `crypt: null` and a 128-byte UDP MTU. Both endpoint directions run with default Snappy compression and with `nocomp: true`. A Tokio duplex stream connects the native SMUX implementation to `PacketSession` over UDP loopback. Every run opens streams 3 and 5 on one KCP session and echoes separate binary payloads of 497 and 5,719 bytes. The client then closes stream 3. After the server confirms that close, stream 5 echoes a further 117 bytes and closes independently.

The test-only Snappy adapter encodes each accepted write independently, drains framed output on flush and shutdown, and keeps incomplete input until a frame can be decoded. A small duplex test checks byte-for-byte write framing and fragmented reads independently of the Go loopback.

Kcptun selects an 8,192-byte maximum send frame, a 4 MiB receive budget, a 2 MiB stream budget, and 10-second keepalives with a default 30-second timeout. The workspace v1 implementation keeps its default 32 KiB maximum send frame and shared 4 MiB receive budget. Native callers can opt into a smaller send frame with `open_single_with_max_frame_size` or `serve_with_max_frame_size`. The wire gate captures one 20,000-byte write by the pinned Go client and a single Rust server echo at the 8,192-byte limit. Each sends data frames of 8,192, 8,192, and 3,616 bytes. A native client test also checks the existing 32 KiB default and the 8 KiB opt-in.

Configurable buffer limits, keepalive and idle timeout behavior, v2 `UPD` flow control, and daemon wiring remain separate. The pinned v2 stream starts with 256 KiB of peer credit and updates it through `UPD` frames.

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
