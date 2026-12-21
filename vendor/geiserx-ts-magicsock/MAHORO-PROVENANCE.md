# Optional Tailscale magicsock dependency

The source is the published `geiserx_ts_magicsock-0.68.0.crate` archive at revision `d1428959511f901b123ab2244bb3fc3c30045d70`. Its SHA-256 is `3140761ccfec69752da5150a3958096d812279fb1df94d6429e1a9d2fcf93aa1`.

The local changes add `PacketSocket`, `BoundUdpSocket`, `UdpSocketBinder`, and `MagicSock::bind_with_binder` so UDP sockets honor Mahoro's socket options and `dialer-proxy` UDP chaining, and add `DirectPeerKey` plus WireGuard-only (`IsWireGuardOnly`) direct UDP peer send/receive support without DISCO or DERP. Injected interface snapshots replace system address enumeration and are invalidated at rebind or re-probe.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.68.0.crate` archive at the same revision. Its SHA-256 is `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.
