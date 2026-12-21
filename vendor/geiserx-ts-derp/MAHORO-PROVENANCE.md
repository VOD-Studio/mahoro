# Optional Tailscale DERP dependency

The source is the published `geiserx_ts_derp-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `bf55d888c162cbfca25f7f72c137a485b64eaaaa57b7319ca44a5460a45a3446`.

The local changes re-export `NetUnderlay` from `ts_tls_util` and add `dial_region_tls_with`, `dial_region_tcp_with`, `dial_server_with`, and `DefaultClient::connect_with` so DERP connections can traverse Mahoro's underlay dialer (including `dialer-proxy` without local peer IPs) and custom trust roots.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.68.0.crate` archive at the same revision. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.
