# Optional Tailscale control dependency

The source is the published `geiserx_ts_control-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `afa7ec26fbd3f6d9f0ec26031191f7ba017694cbfb48e0b92b66d34b2ecab076`.

The local change in `src/dns.rs` retains HTTP(S) resolver URLs (including `UseWithExitNode` and fallback lists) and explicitly empty local DNS zones from the resolver lists for Mahoro. The backend's UDP resolver lists and transport behavior remain unchanged. The decoder in `src/tokio/map_stream.rs` normalizes escaped ampersands in Headscale JSON so that borrowed resolver URLs retain the query parameters. The IPv6 paths in `src/control_dialer.rs` and `src/tokio/connect.rs` pass unbracketed IP addresses to the socket and TLS APIs while keeping the URL authority for HTTP. `Config` and `ControlDialer` also carry `ts_tls_util::NetUnderlay` so control plane key fetches and Noise connections use Mahoro's underlay dialer and custom trust roots. The remaining published files match the source archive byte for byte, excluding the crate's own Cargo.lock. The workspace and Front Door resolve their own dependency graphs.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
