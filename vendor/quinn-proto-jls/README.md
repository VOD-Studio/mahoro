# quinn-proto-jls

Vendored from the crates.io `quinn-proto-jls` 0.4.1 release at source revision `6afb0d35e064db6fcb5eb021f8acb60d84d4ff5b`. The original MIT and Apache-2.0 licenses are included. [Registry release](https://crates.io/crates/quinn-proto-jls/0.4.1)

Mahoro adds explicitly selected QUIC v2 packet types, TLS key selection, Retry integrity, and authenticated version information. QUIC v2 is enabled through `EndpointConfig::supported_versions`. The carrier uses a fixed version for each connection, with separate endpoints and TLS session stores for v1 and v2. The pinned mihomo peer can complete a fixed-version handshake without sending `version_information`. [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html) · [RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html)

Mahoro supplies `EndpointConfig::jls_packet_forwarder` so a ShadowQUIC listener can hand unauthenticated traffic to the configured UDP tunnel. The hook receives captured datagrams, unsupported-version probes, and subsequent packets for the forwarding path. Known QUIC connections keep their own packet routes.

```sh
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml --target-dir target/quinn-proto-jls
cargo build --manifest-path rust/app-cases/fixtures/shadowquic-carrier/Cargo.toml --target-dir target/quinn-proto-jls
python3 rust/app-cases/shadowquic-carrier-parity.py
```
