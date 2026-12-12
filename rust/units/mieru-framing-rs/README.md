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
