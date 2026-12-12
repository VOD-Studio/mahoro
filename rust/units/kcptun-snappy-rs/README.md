# Kcptun Snappy framing

This standalone codec handles the Snappy stream used by Mihomo's Kcptun `CompStream`. `Encoder::encode_write` encodes each write immediately and caps each chunk at 65,536 plaintext bytes. It emits the stream identifier on the first nonempty write, uses the Go encoder's match and compression choices, and puts a masked CRC32C in each data chunk. `Decoder::decode_chunk` consumes one complete chunk at a time. A caller can retain incomplete wire bytes and resume when more arrive.

The pinned Go probe captures `CompStream.Write` output from in-memory connections. It covers empty and short writes, binary and compressible data, the compression cutoff, extended literal and copy lengths, and writes of 65,535, 65,536, 65,537, and 131,089 bytes. The differential checks exact output for each write, chunk boundaries, and Rust decoding from fragmented Go input. With the live probe enabled, Go also reads every Rust-generated stream and verifies the plaintext.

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

Running the Cargo test with the checked-in vectors also checks exact encoding and Rust decoding. This prerequisite leaves async carrier integration and Kcptun session wiring for the transport port.
