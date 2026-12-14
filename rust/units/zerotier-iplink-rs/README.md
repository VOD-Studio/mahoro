# ZeroTier IP link

This crate translates IP packets and ZeroTier Ethernet frames. It follows
`github.com/metacubex/zerotier-go` at `13fa6f45da5f`, pinned in Mihomo's Go
module. The Rust translation of `mac.go`, `managed_ip.go` and `iplink/link.go`
retains the MPL 2.0 terms and the upstream attribution in LICENSE and NOTICE.

The address vectors cover 40-bit truncation, the reserved node range, the
special first MAC octet, and RFC 4193 and 6plane address generation and
reversal. Reproduce them from the repository root with the pinned checkout.

```sh
unit=rust/units/zerotier-iplink-rs
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/zerotier-addresses.go | cmp - "$unit/tests/addresses.jsonl"
cargo test --manifest-path "$unit/Cargo.toml"
cargo clippy --manifest-path "$unit/Cargo.toml" --all-targets -- -D warnings
```
