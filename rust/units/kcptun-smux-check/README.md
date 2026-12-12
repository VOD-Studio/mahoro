# Kcptun SMUX v1 interoperability

This test package compiles the workspace SMUX implementation from `crates/mahoro-transport/src/smux.rs` and `crates/mahoro-transport/src/smux/client.rs`. Its build script stages those same files in Cargo's build output so their module layout resolves. The harness uses the existing SMUX dependencies and the standalone `kcptun-rs` packet carrier and `kcptun-snappy-rs` codec.

The pinned Mihomo fixture calls `kcptun.NewServer` and `kcptun.NewClient.OpenStream`. The two-stream cases use the default SMUX v1 and 10+3 FEC, with `crypt: null` and a 128-byte UDP MTU. Both endpoint directions run with default Snappy compression and with `nocomp: true`. Every two-stream run opens streams 3 and 5 on one KCP session and echoes separate binary payloads of 497 and 5,719 bytes. The client then closes stream 3. After the server confirms that close, stream 5 echoes a further 117 bytes and closes independently.

The connected UDP carrier also echoes 497 and 196,627 bytes against the pinned server at its default MTU with AES, 10+3 FEC, and Snappy. A second AES profile disables both FEC and compression. The shared-listener case runs three real pinned Go clients against a native listener capped at two carriers. Each uses default AES, 10+3 FEC, and Snappy and checks the same two echo lengths with distinct payloads. The third client enters after the first carrier closes while the second remains active.

The test-only Snappy adapter encodes each accepted write independently, drains framed output on flush and shutdown, and keeps incomplete input until a frame can be decoded. A small duplex test checks byte-for-byte write framing and fragmented reads independently of the Go loopback.

Kcptun selects an 8,192-byte maximum send frame, a 4 MiB receive budget, a 2 MiB stream budget, and 10-second keepalives with a default 30-second timeout. The workspace v1 implementation keeps its default 32 KiB maximum send frame and shared 4 MiB receive budget. Native callers can opt into a smaller send frame with `open_single_with_max_frame_size` or `serve_with_max_frame_size`. The wire gate captures one 20,000-byte write by the pinned Go client and a single Rust server echo at the 8,192-byte limit. Each sends data frames of 8,192, 8,192, and 3,616 bytes. A native client test also checks the existing 32 KiB default and the 8 KiB opt-in.

Native clients and servers can enable keepalive with `SessionOptions` and `KeepAlive::new`. Existing entry points leave it disabled. The pinned Go Kcptun server and an opted-in Rust client exchange empty NOP frames on stream ID 0 after about 10 seconds, then use the same application stream for another echo. The gate runs with default Snappy and `nocomp: true` in parallel. Paused-clock tests check the independent 30-second idle intervals, a received NOP preserving the session through one interval, and data delivery after receive backpressure clears. The pinned timeout checks whether a complete header arrived during each interval. A silent session can survive the first check if it previously received a header.

Configurable buffer limits, v2 `UPD` flow control, and daemon wiring remain separate. The pinned v2 stream starts with 256 KiB of peer credit and updates it through `UPD` frames.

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
