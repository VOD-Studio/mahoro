# Optional Tailscale HTTP utility dependency

The source is the published `geiserx_ts_http_util-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `a4eba190f17edf6e6a46cb8212a986256bc873c160626916bb6fdb1e215c2b38`.

The local changes re-export `NetUnderlay` from `ts_tls_util` and add `dial_tcp_with`, `dial_tls_with`, `http1::connect_tcp_with`, and `http1::connect_tls_with` so Tailscale HTTP/1 and Noise control connections can use Mahoro's underlay dialer and custom trust roots.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.68.0.crate` archive at the same revision. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.
