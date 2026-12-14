# Optional Tailscale high-level client dependency

The source is the published `geiserx_tailscale-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.

The local changes re-export the underlay dialer and UDP socket binder traits, add `net_underlay` and `udp_binder` to `Config`, and pass them into `ts_control::Config` and `ts_runtime::Runtime::spawn_with_udp_binder`.

The BSD-3-Clause LICENSE, NOTICE and PATENTS are carried unchanged from the published archive.
