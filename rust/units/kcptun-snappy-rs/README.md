# Kcptun Snappy framing

This standalone codec handles the Snappy stream used by Mihomo's Kcptun `CompStream`. `Encoder::encode_write` encodes each write immediately and caps each chunk at 65,536 plaintext bytes. It emits the stream identifier on the first nonempty write, uses the Go encoder's match and compression choices, and puts a masked CRC32C in each data chunk. `Decoder::decode_chunk` consumes one complete chunk at a time. A caller can retain incomplete wire bytes and resume when more arrive.

`SnappyIo::new(carrier)` makes the same codec available as a Tokio `AsyncRead` and `AsyncWrite` stream. It buffers one accepted write and retains partial frames across reads. Flush drains the pending wire bytes and flushes the carrier. Shutdown drains those bytes and closes the carrier's write half. Canceling while draining preserves the wire offset. After shutdown reaches the carrier, retrying shutdown is allowed and new writes return `BrokenPipe`.

The pinned Go probe captures `CompStream.Write` output from in-memory connections. It covers empty and short writes, binary and compressible data, the compression cutoff, extended literal and copy lengths, and writes of 65,535, 65,536, 65,537, and 131,089 bytes. The differential checks exact output for each write, chunk boundaries, and Rust decoding from fragmented Go input. With the live probe enabled, Go also reads every Rust-generated stream and verifies the plaintext.

The async stream tests check byte-exact write boundaries, fragmented reads, and canceled reads, writes, flushes, and shutdowns. The pinned Kcptun loopback runs `SnappyIo` in both endpoint roles over AES and 10+3 FEC. [Kcptun replay](../kcptun-smux-check/README.md)

Run from the repository root with the pinned Go dependencies cached locally.

```sh
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/kcptun-snappy.XXXXXX")
TMPDIR="$scratch" GOTMPDIR="$scratch" GOPROXY=off go -C reference/mihomo build -mod=readonly \
  -o "$scratch/reference" "$PWD/rust/units/kcptun-snappy-rs/tests/reference.go"
"$scratch/reference" > "$scratch/vectors.json"
KCPTUN_SNAPPY_GO_VECTORS="$scratch/vectors.json" KCPTUN_SNAPPY_GO_PROBE="$scratch/reference" \
  TMPDIR="$scratch" CARGO_TARGET_DIR="$scratch/rust-target" \
  cargo test --offline --manifest-path rust/units/kcptun-snappy-rs/Cargo.toml
```

Running the Cargo test with the checked-in vectors also checks exact encoding and Rust decoding. Daemon integration remains part of the Kcptun port.
