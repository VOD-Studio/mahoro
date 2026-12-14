# Optional Tailscale HTTP utility dependency

The source is the published `geiserx_ts_http_util-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `e7c5a4dd47f4be21e26448431a6dca80d3e2af5ce64396d46da0988947a9a285`.

The local changes re-export `NetUnderlay` from `ts_tls_util` and add `dial_tcp_with`, `dial_tls_with`, `http1::connect_tcp_with`, and `http1::connect_tls_with` so Tailscale HTTP/1 and Noise control connections can use Mahoro's underlay dialer and custom trust roots.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
