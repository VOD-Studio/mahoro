# Optional Tailscale high-level client dependency

The source is the published `geiserx_tailscale-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.

The local changes re-export the underlay dialer and UDP socket binder traits, add `net_underlay` and `udp_binder` to `Config`, and pass them into `ts_control::Config` and `ts_runtime::Runtime::spawn_with_udp_binder` or `spawn_with_network`. The facade also exposes injected interface snapshots, link monitoring and browser URL notifications, and avoids logging key-file paths. Nested Cargo.lock and new changelog tooling are excluded.

The BSD-3-Clause LICENSE, NOTICE and PATENTS are carried unchanged from the published archive.
