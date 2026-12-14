# Optional Tailscale TLS utility dependency

The source is the published `geiserx_ts_tls_util-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `466727274526496de81f2da2d9afb3371907ee42a954c4cf7852689c5f08d597`.

The local changes add `src/underlay.rs` (`AsyncStream`, `BoxAsyncStream`, `TcpDialer`, and `NetUnderlay`) plus `connect_with_roots` and `connect_alpn_with_roots` in `src/lib.rs` so Mahoro can route Tailscale TCP/TLS underlay dials through its dialer hooks and custom trust root store.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
