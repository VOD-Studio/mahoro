# Local optional Tailscale dependency provenance

- `smoltcp-0.14.0.crate` SHA-256 `b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f`.
- `geiserx_ts_netstack_smoltcp_core-0.63.0.crate` SHA-256 `c2de1d570dfd27cef314bdea518a47d3b2b6986389b104c56fe0e3874224ce3d`.
- `geiserx_tailscale-0.63.0.crate` SHA-256 `e564f47ae3f193f97c50800bae0fc341fd6c1ec37061916601c50f1edbef0c11`.

The pre-exclusion source check matched all 134 published smoltcp files byte for byte, including the 0BSD license. Its source archive records commit `cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3`. Registry extraction metadata was excluded. [Official smoltcp release revision](https://github.com/smoltcp-rs/smoltcp/commit/cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3)

The published GeiserX core archive records commit `eeeac732f7bc470a911c728b009230bbb656c005`. The 33 unchanged files match the core archive. The BSD-3-Clause LICENSE, NOTICE and PATENTS match the corresponding facade archive. The only modified file is Cargo.toml, which points both smoltcp dependency declarations to the unchanged local package. The adapter explicitly pins this optional core version to 0.63.0.

The published smoltcp Cargo.lock has SHA-256 `f6d8c6ae37a259dac0166b92d703b5b005b9c46c6e32d5ab333113f686b2332e`. The adopted source bundle excludes this file because the root and Front Door resolve their independent workspace graphs. Their generated locks remain outside the source bundle. The remaining 133 smoltcp files match the publication exactly.
