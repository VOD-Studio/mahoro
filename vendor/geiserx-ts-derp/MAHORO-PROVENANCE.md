# Optional Tailscale DERP dependency

The source is the published `geiserx_ts_derp-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `1d7e1692d390133a38275e5f8467b733eed03af9efa2e0d40b086c565880e5dd`.

The local changes re-export `NetUnderlay` from `ts_tls_util` and add `dial_region_tls_with`, `dial_region_tcp_with`, `dial_server_with`, `connect_with`, and `DefaultClient::connect_with` so DERP connections can traverse Mahoro's underlay dialer (including `dialer-proxy` without local peer IPs) and custom trust roots.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
