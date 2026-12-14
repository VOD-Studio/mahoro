# Mahoro's WireSock BoringTun 0.10.0

The [pinned upstream revision](https://github.com/Wiresock-Foundation/wiresock-boringtun/tree/93ee37da7f4a25a6813aace9d46c287b77cfce43/boringtun)
is the same revision previously used by `mahoro-outbound` through Git.
The upstream [license](LICENSE.md) covers Cloudflare and WireSock contributions.

The copy keeps the standalone Rust library, its unit tests, mock clock and
packet fixtures. `Cargo.toml.orig` preserves the original package manifest.
The local manifest builds an rlib and omits the device, FFI, JNI, CLI,
benchmarks, packaging files and their dependencies. The crate root omits
the three module declarations for the excluded source trees so rustfmt can
resolve the library. Conditional compilation gates the remaining helpers. The parser uses `usize::MAX`.

Mahoro invokes `Tunn::handshake_for_queued_data` after a second packet enters
the outbound queue. This matches the pinned Go devices' `SendHandshakeInitiation(false)`.
The method resets the retry budget even when the minimum interval suppresses
the initiation. The ordinary timer keeps its previous random deadline.

`Tunn::expire_sessions` ages keys while a delayed handshake is being built.
`Tunn::retain_latest_initiation` reproduces the Go handshake index replacement
when two such sends overlap. A delayed response for a previous index cannot
release application data.

Run the library tests with
`cargo test --manifest-path vendor/wiresock-boringtun/Cargo.toml --lib --features mock-instant`.
The loopback differential test is
`python3 rust/app-cases/wireguard-parity.py --only-awg-retry-budget`.
Run `--only-awg-key-expiry` for real-time expiry and overlapping rekeys.
