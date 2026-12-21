# Local optional Tailscale dependency provenance

- `smoltcp-0.14.0.crate` SHA-256 `b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f`.
- `geiserx_ts_netstack_smoltcp_core-0.68.0.crate` SHA-256 `636d7a3e737d3a3036ecb53d5f9ea65aa1e0b6a927dba8bc09b6ceff510b0c5e`.
- `geiserx_tailscale-0.68.0.crate` SHA-256 `636ea2cfd6a41bc488c4daa2a3950537a4c3f16a593ee32ce96cef70b6171eba`.

The pre-exclusion source check matched all 134 published smoltcp files byte for byte, including the 0BSD license. Its source archive records commit `cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3`. Registry extraction metadata was excluded. [Official smoltcp release revision](https://github.com/smoltcp-rs/smoltcp/commit/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3)

The published GeiserX core archive records commit `d1428959511f901b123ab2244bb3fc3c30045d70`. The BSD-3-Clause LICENSE, NOTICE and PATENTS match the corresponding facade archive. Both smoltcp dependency declarations in Cargo.toml point to `../smoltcp-tailscale`. The UDP socket buffer in `src/socket_impl/udp.rs` keeps the small initial allocation but permits reassembled payloads up to `u16::MAX`. The core archive's Cargo.lock is excluded. The adapter explicitly pins this optional core version to 0.68.0.

The published smoltcp Cargo.lock has SHA-256 `f6d8c6ae37a259dac0166b92d703b5b005b9c46c6e32d5ab333113f686b2332e`. The adopted source bundle excludes this file because the root and Front Door resolve their independent workspace graphs. Their generated locks remain outside the source bundle. The remaining 133 smoltcp files match the publication exactly.
