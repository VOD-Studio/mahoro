# Kcptun SMUX interoperability

This test package compiles the workspace SMUX implementation from `crates/mahoro-transport/src/smux.rs` and `crates/mahoro-transport/src/smux/client.rs`. Its build script stages those same files in Cargo's build output so their module layout resolves. The harness uses the existing SMUX dependencies and the standalone `kcptun-rs` packet carrier and `kcptun-snappy-rs` codec.

The named adapters validate defaulted SMUX settings when a carrier opens. The inbound parity runner starts each side with nine invalid profiles, checks the outbound controller warning or rejection by the bound UDP listener, then exchanges data on the same port after reloading valid settings. Keepalive seconds and the derived timeout use signed 64-bit nanoseconds. A negative interval is rejected on session creation to avoid starting a ticker with a nonpositive period.

The pinned Mihomo fixture calls `kcptun.NewServer` and `kcptun.NewClient.OpenStream`. The two-stream cases use the default SMUX v1 and 10+3 FEC, with `crypt: null` and a 128-byte UDP MTU. Both endpoint directions run with default Snappy compression and with `nocomp: true`. Every two-stream run opens streams 3 and 5 on one KCP session and echoes separate binary payloads of 497 and 5,719 bytes. The client then closes stream 3. After the server confirms that close, stream 5 echoes a further 117 bytes and closes independently.

The connected UDP carrier also echoes 497 and 196,627 bytes against the pinned server at its default MTU with AES, 10+3 FEC, and Snappy. A second AES profile disables both FEC and compression. The shared-listener case runs three real pinned Go clients against a native listener capped at two carriers. Each uses default AES, 10+3 FEC, and Snappy and checks the same two echo lengths with distinct payloads. The third client enters after the first carrier closes while the second remains active.

The harness uses the standalone `kcptun_snappy_rs::SnappyIo` stream. Its own duplex tests check byte-for-byte write framing, fragmented reads, flush, shutdown, and cancellation. [Snappy stream tests](../kcptun-snappy-rs/README.md)

Kcptun selects an 8,192-byte maximum send frame, a 4 MiB receive budget, a 2 MiB stream budget, and 10-second keepalives with a default 30-second timeout. The workspace v1 implementation keeps its default 32 KiB maximum send frame and shared 4 MiB receive budget. Native callers can opt into a smaller send frame with `open_single_with_max_frame_size` or `serve_with_max_frame_size`. The wire gate captures one 20,000-byte write by the pinned Go client and a single Rust server echo at the 8,192-byte limit. Each sends data frames of 8,192, 8,192, and 3,616 bytes. A native client test also checks the existing 32 KiB default and the 8 KiB opt-in.

Native clients and servers can enable keepalive with `SessionOptions` and `KeepAlive::new`. Existing entry points leave it disabled. The pinned Go Kcptun server and an opted-in Rust client exchange empty NOP frames on stream ID 0 after about 10 seconds, then use the same application stream for another echo. The gate runs with default Snappy and `nocomp: true` in parallel. Paused-clock tests check the independent 30-second idle intervals, a received NOP preserving the session through one interval, and data delivery after receive backpressure clears. The pinned timeout checks whether a complete header arrived during each interval. A silent session can survive the first check if it previously received a header.

Kcptun applies `smuxbuf` as the session-wide receive limit. When at least one byte of credit remains, the v1 receiver accepts a complete frame and pauses the next header until credit is positive again. `streambuf` is validated against `smuxbuf`. In v1 it leaves the session credit behavior unchanged. Native and pinned Go fixtures use a 10-byte session pool and a 2-byte stream limit, verify a 12-byte frame and a second child waiting through zero available credit, and check that consuming one more byte resumes the second child. The named Shadowsocks replay also exercises receive limits below its configured frame size and changes the limits on a listener reload.

SMUX v2 is an explicit session option. Each child starts with 256 KiB of peer credit. Its first read and each subsequent half-window of consumed bytes advertise cumulative consumption and the configured stream window in an eight-byte `UPD` payload. The native wire cases check the update fields, the initial send limit, and FIN waking a blocked writer. The AES, 10+3 FEC, and Snappy case runs against the pinned Go Kcptun server with an 8 KiB window. Stream 3 pauses at its credit limit while stream 5 echoes. Stream 3 then resumes and echoes 16,405 bytes. Both streams close independently.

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
