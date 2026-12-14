# Optional Tailscale magicsock dependency

The source is the published `geiserx_ts_magicsock-0.63.0.crate` archive at revision `eeeac732f7bc470a911c728b009230bbb656c005`. Its SHA-256 is `e40b1c71f9feee52064c9548c6c2d3b62697dd6c95a3426e603f91ca03877fe5`.

The local changes add `PacketSocket`, `BoundUdpSocket`, `UdpSocketBinder`, and `MagicSock::bind_with_binder` so UDP sockets honor Mahoro's socket options and `dialer-proxy` UDP chaining, and add `DirectPeerKey` plus WireGuard-only (`IsWireGuardOnly`) direct UDP peer send/receive support without DISCO or DERP.

The BSD-3-Clause LICENSE, NOTICE and PATENTS match the companion `geiserx_tailscale-0.63.0.crate` archive at the same revision. Its SHA-256 is `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.
