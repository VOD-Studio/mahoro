# Optional Tailscale TLS utility dependency

The source is the published `geiserx_ts_tls_util-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `2bcea5d42072b46a6c1f31420fe0561026d70fe16ec6bf05308238706d675bc2`.

The local changes add `src/underlay.rs` (`AsyncStream`, `BoxAsyncStream`, `UnderlayTcpDialer`, and `NetUnderlay`) plus `connect_with_roots` and `connect_alpn_with_roots` in `src/lib.rs` so Mahoro can route Tailscale TCP/TLS underlay dials through its dialer hooks and custom trust root store.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.68.0.crate` archive at the same revision. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.
