# OpenVPN packet framing

This standalone Rust crate implements the plain control packet fields and TCP length prefix. The decoder borrows payload data and accepts partial TCP reads, so the caller can keep a partially buffered frame without losing the next packet.

The pinned Mihomo oracle generates ten vectors with its actual control packet and TCP packet encoders. The vectors cover client and server resets, soft reset, control messages, standalone acknowledgments and an eight-entry acknowledgment window. Rust compares the encoder bytes and decoded fields, including every partial TCP frame boundary and concatenated frames. A separate test covers the full 65,535-byte TCP packet length.

Run from the repository root with the pinned Go dependencies cached.

```sh
unit="$PWD/rust/units/openvpn-framing-rs"
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/openvpn-framing.XXXXXX")
export TMPDIR="$scratch" GOTMPDIR="$scratch"
GOWORK=off GOPROXY=off GOSUMDB=off go -C reference/mihomo \
  run -mod=readonly "$unit/tests/reference.go" > "$scratch/go-wire.tsv"
cmp "$unit/tests/go-wire.tsv" "$scratch/go-wire.tsv"
cargo test --offline --manifest-path "$unit/Cargo.toml" --target-dir "$scratch/rust-target"
```

Control-channel cryptography, reliable delivery, TLS sessions, the data channel and the outbound adapter are separate work.
