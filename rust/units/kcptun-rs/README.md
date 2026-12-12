# Kcptun configuration and segments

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

The remaining transport work includes config diagnostics, retransmission and flow control, UDP packet encryption and FEC, Snappy, SMUX sessions, pooling, and adapter integration.
