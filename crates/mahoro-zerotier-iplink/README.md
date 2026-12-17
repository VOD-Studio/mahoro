# ZeroTier IP link

This crate translates IP packets and ZeroTier Ethernet frames. It follows
`github.com/metacubex/zerotier-go` at `13fa6f45da5f`, pinned in Mihomo's Go
module. The Rust translation of `mac.go`, `managed_ip.go` and `iplink/link.go`
retains the MPL 2.0 terms and the upstream attribution in LICENSE and NOTICE.

The address vectors cover 40-bit truncation, the reserved node range, the
special first MAC octet, and RFC 4193 and 6plane address generation and
reversal. Route vectors compare source selection and destination validation for
21 destinations across 16 configurations, including mapped gateways and invalid
assignments. Tests also inject subscription failures during configuration and
check that the old addresses, routes and subscriptions survive. Reproduce them from the repository root with the pinned checkout.

```sh
unit=crates/mahoro-zerotier-iplink
python3 -B rust/app-cases/zerotier-iplink-parity.py
go -C reference/mihomo test -mod=readonly github.com/metacubex/zerotier-go/iplink
cargo test --manifest-path "$unit/Cargo.toml"
cargo clippy --manifest-path "$unit/Cargo.toml" --all-targets -- -D warnings
```

The in-memory peer trace follows 61 steps. It compares both sides of ARP
and NDP exchanges, buffered delivery in order, IPv6 extension headers,
invalid frames, direct managed IPv6 delivery and MTU diagnostics. The
Rust scheduler tests use controlled instants for queue expiry, stale
neighbor probes and eviction. The caller owns the link exclusively during
a packet or configuration change and calls `process_background_tasks` once
per second.

The 69-step membership trace covers IGMPv1 through IGMPv3 and MLDv1 and
MLDv2, including overlapping MAC addresses, split source reports, router
queries, timeout renewal and configuration changes. A temporary Go module
copy and a test-only overlay supply a deterministic clock. The script checks
all four traces byte for byte without modifying the source or recordings.
Rust tests also cover the 4,096-entry group and source limits, rollback,
truncated packets and compressed response intervals.

The Go constructor expects a `FrameSender` interface. The bridge cannot
represent this interface, so the differential tests exercise the stateful
link directly as described in ADR-003.
