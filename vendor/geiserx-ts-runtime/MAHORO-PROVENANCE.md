# Optional Tailscale runtime dependency

The source is the published `geiserx_ts_runtime-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `d3c558c312053523176d9798d2af6fc143bc44a4767ef97d893b531d10518166`.

The local changes thread `NetUnderlay` and `UdpSocketBinder` through `ForwarderConfig`, `Env`, `Runtime::spawn_with_udp_binder`, `Multiderp`, `DerpLatencyMeasurer`, and `DirectManager`, and wire WireGuard-only (`IsWireGuardOnly`) peer endpoints and lookups into `DirectManager`. Additional changes cover device-owned link monitoring and interface snapshots, live authorization and revocation, stale-link filtering on the IPN bus, and diagnostic redaction. The nested lock and the differential recording driver are excluded.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.68.0.crate` archive at the same revision. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.
