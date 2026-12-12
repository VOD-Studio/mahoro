# Mieru session framing

This standalone crate implements the SOCKS request/reply header and UDP stream envelope used inside authenticated Mieru sessions. Callers can pass the encoded address from Mahoro’s `SocksAddr` and use the same codec to parse the remaining address. The decoder borrows its input so the session can retain a partially buffered frame.

The fixtures come from the Mieru module pinned by Mihomo, `github.com/enfein/mieru/v3 v3.39.0`. The Go probe runs the real `apis/model` and `apis/common` encoders in memory. It covers IPv4, IPv6, domain addresses, CONNECT, UDP ASSOCIATE, the listener’s synthetic success reply, and concatenated UDP frames with empty or binary application data. Cargo tests check the same bytes and incremental decoding at every boundary in the recorded UDP frames. The authenticated carrier and daemon integration remain separate.

Run from the repository root using the pinned reference checkout and cached Go modules.

```sh
unit_root="$PWD/rust/units/mieru-framing-rs"
unit_scratch="$PWD/target/mahoro-parity-tmp/mieru-framing"
mkdir -p "$unit_scratch/tmp"
export TMPDIR="$unit_scratch/tmp"
(cd reference/mihomo && GOWORK=off GOPROXY=off GOSUMDB=off go run -mod=readonly "$unit_root/oracle.go") \
  > "$unit_scratch/go-wire.txt"
cmp "$unit_root/go-wire.txt" "$unit_scratch/go-wire.txt"
cargo test --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$unit_scratch/target"
```

## TCP segment metadata

`tcp_metadata` encodes and decodes the 32-byte plaintext header for opening and closing sessions and for ordinary data in both directions. It preserves the sequence, acknowledgement, window, fragment, payload length and padding fields. The caller supplies the Unix minute and handles encryption, authenticated transport and session transitions.

The second oracle emits seven metadata records using the pinned `pkg/protocol` Go encoders and checks native Go decoding with a live clock before fixing the recorded minute. It also verifies one authenticated TCP session over loopback with multiplexing off. This Go session is a reference check. The Rust check decodes and re-encodes the plaintext metadata.

Run these commands from the repository root. The Go module copy gives the test access to the package-private codec without changing the module cache or reference checkout.

```sh
unit_root="$PWD/rust/units/mieru-framing-rs"
scratch_parent="$PWD/target/mahoro-parity-tmp"
mkdir -p "$scratch_parent"
scratch=$(mktemp -d "$scratch_parent/mieru-tcp-metadata.XXXXXX")
mkdir -p "$scratch/tmp" "$scratch/reference"
export TMPDIR="$scratch/tmp" GOTMPDIR="$scratch/tmp" GOWORK=off GOPROXY=off GOSUMDB=off
module=$(cd reference/mihomo && go list -m -mod=readonly -f '{{.Dir}}' github.com/enfein/mieru/v3)
cp -R "$module/." "$scratch/reference/"
chmod u+w "$scratch/reference/pkg/protocol"
cp "$unit_root/tests/reference_metadata_test.go" "$scratch/reference/pkg/protocol/mahoro_reference_metadata_test.go"
cp reference/mihomo/go.mod "$scratch/mihomo.mod"
cp reference/mihomo/go.sum "$scratch/mihomo.sum"
(cd reference/mihomo &&
    go mod edit -modfile "$scratch/mihomo.mod" -replace "github.com/enfein/mieru/v3=$scratch/reference" &&
    go test -mod=readonly -modfile "$scratch/mihomo.mod" -count=1 -timeout 15s -v \
      -run '^TestMahoroMieru(TCPMetadata|SingleTCPSession)$' github.com/enfein/mieru/v3/pkg/protocol) \
    > "$scratch/oracle.log"
sed -n 's/^TCP_METADATA //p' "$scratch/oracle.log" > "$scratch/go-tcp-metadata.txt"
cmp "$unit_root/go-tcp-metadata.txt" "$scratch/go-tcp-metadata.txt"
cargo test --offline --manifest-path "$unit_root/Cargo.toml" --target-dir "$scratch/target"
```
