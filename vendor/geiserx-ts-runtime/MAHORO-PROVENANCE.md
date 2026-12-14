# Optional Tailscale runtime dependency

The source is the published `geiserx_ts_runtime-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `a657b0c54e740516404fd6f49b5481090077542ca24ffbe2b88ce4087f6f06fe`.

The local changes thread `NetUnderlay` and `UdpSocketBinder` through `ForwarderConfig`, `Env`, `Runtime::spawn_with_udp_binder`, `Multiderp`, `DerpLatencyMeasurer`, and `DirectManager`, and wire WireGuard-only (`IsWireGuardOnly`) peer endpoints and lookups into `DirectManager`.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
