# Mahoro Phase 5 Obligations Review Package

> Generated from read-only `.codex/bin/rust-anything obligations . --check --json`, `--write`, and `--evidence --write`.
> **No `waive`, `attest`, or manual binding changes have been executed.** Per `rust-anything` governance rules, every waiver/attestation requires explicit user review and approval.

## 1. Current Standing Summary

- **Uncovered obligations**: **2463** (`export`: 1163, `error-path`: 1300) across **175** Go packages in `reference/mihomo/`
- **Unattested families**: **6**
- **Expected-file `...` wildcards**: **0**
- **Unexplained Front Door fallbacks**: **0**
- **Already waived / attested**: **0** waived, **0** attested
- **Evidence breakdown**: `{}`

### Why these 2,463 items show as uncovered

Per [ADR-003](DECISIONS.md), Mahoro used a hybrid strategy:
- **4 pure-algorithm units** (`common/murmur3/`, `component/wildcard/`, `transport/shadowsocks/core/`, `transport/ssr/tools/`) were cgo-bridged under `rust/units/` and pass `rust-anything gate` (683/683 exact recorded cases).
- **183 async I/O, protocol, DNS, TUN, rule, and controller units** were rewritten natively in `crates/mahoro-*` and verified end-to-end against pinned Go Mihomo via live three-binary parity suites in `rust/app-cases/` and `cargo test --workspace`. Because these 183 units were not cgo-bridged function-by-function, the Go static obligation scanner cannot match their Go top-level exports or Go `return ..., err` statements to bridged recordings.

## 2. Six Families Requiring User Attestation (`obligations attest`)

| Family | Scanner State | Listed Obligations | Unlisted Sites | Scanner Reason |
| --- | --- | ---: | ---: | --- |
| `export` | `partial` | 1172 | 2 | 2 sites could not be enumerated (first at crates/mahoro-cli/android/java/org/mahoro/android/Mahoro.java:1); the Go scan lists exported top-level functions; methods, types, constants and variables are not listed |
| `command` | `unknown` | 3 | 2 | no command detector for Go yet |
| `flag` | `unknown` | 16 | 2 | no flag detector for Go yet |
| `route` | `unknown` | 0 | 2 | no route detector for Go yet |
| `env` | `unknown` | 0 | 2 | no environment variable detector for Go yet |
| `error-path` | `partial` | 1300 | 2 | 2 sites could not be scanned, so error paths may be missing (first at crates/mahoro-cli/android/java/org/mahoro/android/Mahoro.java:1) |

## 3. Uncovered Obligations by Top-Level Go Subsystem

| Go Subsystem (`reference/mihomo/<dir>`) | Exports | Error Paths | Total | Rust Crate(s) |
| --- | ---: | ---: | ---: | --- |
| `transport` | 425 | 497 | 922 | `mahoro-transport`, `mahoro-tls`, `mahoro-outbound`, `rust/units/{ss-core,ssr-tools}-rs` |
| `component` | 276 | 234 | 510 | `mahoro-net`, `mahoro-tls`, `mahoro-rules`, `mahoro-core`, `rust/units/wildcard-rs` |
| `listener` | 104 | 235 | 339 | `mahoro-inbound`, `mahoro-tun`, `mahoro-cli` |
| `adapter` | 91 | 235 | 326 | `mahoro-outbound`, `mahoro-inbound`, `mahoro-core` |
| `common` | 141 | 23 | 164 | `mahoro-common`, `mahoro-crypto`, `rust/units/murmur3-rs` |
| `rules` | 42 | 44 | 86 | `mahoro-rules` |
| `config` | 5 | 23 | 28 | `mahoro-core` |
| `tunnel` | 25 | 0 | 25 | `mahoro-core` |
| `hub` | 19 | 4 | 23 | `mahoro-api`, `mahoro-core`, `mahoro-cli` |
| `constant` | 7 | 3 | 10 | `mahoro-common`, `mahoro-rules` |
| `dns` | 9 | 0 | 9 | `mahoro-dns`, `mahoro-core` |
| `log` | 9 | 0 | 9 | `mahoro-common`, `mahoro-cli` |
| `test` | 3 | 2 | 5 | test-only Go helper (`reference/mihomo/test/util.go`) |
| `ntp` | 4 | 0 | 4 | `mahoro-core` |
| `context` | 3 | 0 | 3 | `mahoro-common`, `mahoro-core` |

## 4. Complete Per-Package Breakdown (All 175 Packages)

<details>
<summary>Expand full 175-package obligation inventory (full per-item IDs are in <code>rust/OBLIGATIONS.json</code> and <code>rust/OBLIGATIONS.evidence.json</code>)</summary>

| Go Package | Exports | Error Paths | Total |
| --- | ---: | ---: | ---: |
| `adapter` | 5 | 5 | 10 |
| `adapter/inbound` | 30 | 2 | 32 |
| `adapter/outbound` | 42 | 187 | 229 |
| `adapter/outboundgroup` | 6 | 20 | 26 |
| `adapter/provider` | 8 | 21 | 29 |
| `common/arc` | 2 | 0 | 2 |
| `common/atomic` | 9 | 0 | 9 |
| `common/batch` | 2 | 0 | 2 |
| `common/buf` | 10 | 1 | 11 |
| `common/callback` | 3 | 0 | 3 |
| `common/cmd` | 2 | 2 | 4 |
| `common/contextutils` | 4 | 0 | 4 |
| `common/convert` | 7 | 3 | 10 |
| `common/httputils` | 3 | 0 | 3 |
| `common/lru` | 6 | 0 | 6 |
| `common/maphash` | 7 | 0 | 7 |
| `common/murmur3` | 2 | 0 | 2 |
| `common/net` | 18 | 4 | 22 |
| `common/net/deadline` | 9 | 0 | 9 |
| `common/net/packet` | 3 | 0 | 3 |
| `common/observable` | 1 | 0 | 1 |
| `common/once` | 7 | 0 | 7 |
| `common/orderedmap` | 3 | 0 | 3 |
| `common/picker` | 2 | 0 | 2 |
| `common/pool` | 5 | 1 | 6 |
| `common/queue` | 1 | 0 | 1 |
| `common/singledo` | 1 | 0 | 1 |
| `common/sockopt` | 3 | 3 | 6 |
| `common/structure` | 1 | 0 | 1 |
| `common/utils` | 24 | 7 | 31 |
| `common/xsync` | 4 | 0 | 4 |
| `common/yaml` | 2 | 2 | 4 |
| `component/age` | 9 | 14 | 23 |
| `component/auth` | 1 | 0 | 1 |
| `component/ca` | 12 | 9 | 21 |
| `component/cidr` | 2 | 6 | 8 |
| `component/dhcp` | 2 | 5 | 7 |
| `component/dialer` | 26 | 6 | 32 |
| `component/easytier` | 11 | 2 | 13 |
| `component/ech` | 3 | 5 | 8 |
| `component/ech/echparser` | 2 | 3 | 5 |
| `component/fakeip` | 1 | 1 | 2 |
| `component/generator` | 3 | 3 | 6 |
| `component/geodata` | 27 | 26 | 53 |
| `component/geodata/memconservative` | 1 | 2 | 3 |
| `component/geodata/router` | 5 | 8 | 13 |
| `component/geodata/standard` | 2 | 2 | 4 |
| `component/geodata/strmatcher` | 3 | 0 | 3 |
| `component/http` | 6 | 3 | 9 |
| `component/iface` | 5 | 4 | 9 |
| `component/iface/anet` | 12 | 16 | 28 |
| `component/keepalive` | 15 | 0 | 15 |
| `component/loopback` | 1 | 0 | 1 |
| `component/memory` | 8 | 13 | 21 |
| `component/mmdb` | 6 | 0 | 6 |
| `component/mptcp` | 8 | 0 | 8 |
| `component/nat` | 2 | 0 | 2 |
| `component/pool` | 4 | 0 | 4 |
| `component/power` | 2 | 0 | 2 |
| `component/process` | 2 | 2 | 4 |
| `component/profile/cachefile` | 1 | 0 | 1 |
| `component/proxydialer` | 5 | 0 | 5 |
| `component/resolver` | 42 | 30 | 72 |
| `component/resolver/hosts` | 2 | 0 | 2 |
| `component/resource` | 5 | 0 | 5 |
| `component/slowdown` | 2 | 1 | 3 |
| `component/sniffer` | 9 | 23 | 32 |
| `component/tls` | 12 | 13 | 25 |
| `component/trie` | 6 | 20 | 26 |
| `component/updater` | 11 | 17 | 28 |
| `config` | 5 | 23 | 28 |
| `constant` | 4 | 1 | 5 |
| `constant/features` | 1 | 0 | 1 |
| `constant/provider` | 2 | 2 | 4 |
| `context` | 3 | 0 | 3 |
| `dns` | 9 | 0 | 9 |
| `hub` | 9 | 1 | 10 |
| `hub/executor` | 6 | 3 | 9 |
| `hub/route` | 4 | 0 | 4 |
| `listener` | 20 | 23 | 43 |
| `listener/anytls` | 1 | 11 | 12 |
| `listener/auth` | 1 | 0 | 1 |
| `listener/http` | 5 | 10 | 15 |
| `listener/hysteria2_realm` | 2 | 5 | 7 |
| `listener/inbound` | 22 | 27 | 49 |
| `listener/inner` | 4 | 5 | 9 |
| `listener/jls` | 2 | 1 | 3 |
| `listener/mieru` | 1 | 0 | 1 |
| `listener/mixed` | 2 | 8 | 10 |
| `listener/redir` | 1 | 1 | 2 |
| `listener/restls` | 1 | 0 | 1 |
| `listener/shadowquic` | 1 | 7 | 8 |
| `listener/shadowsocks` | 4 | 10 | 14 |
| `listener/shadowtls` | 2 | 1 | 3 |
| `listener/sing` | 8 | 1 | 9 |
| `listener/sing_hysteria2` | 1 | 10 | 11 |
| `listener/sing_shadowsocks` | 2 | 9 | 11 |
| `listener/sing_tun` | 2 | 9 | 11 |
| `listener/sing_vless` | 2 | 14 | 16 |
| `listener/sing_vmess` | 3 | 19 | 22 |
| `listener/snell` | 1 | 11 | 12 |
| `listener/socks` | 6 | 10 | 16 |
| `listener/sudoku` | 1 | 4 | 5 |
| `listener/tproxy` | 4 | 8 | 12 |
| `listener/trojan` | 1 | 13 | 14 |
| `listener/trusttunnel` | 1 | 8 | 9 |
| `listener/tuic` | 1 | 6 | 7 |
| `listener/tunnel` | 2 | 4 | 6 |
| `log` | 9 | 0 | 9 |
| `ntp` | 3 | 0 | 3 |
| `ntp/ntp` | 1 | 0 | 1 |
| `rules` | 1 | 2 | 3 |
| `rules/bundle` | 2 | 2 | 4 |
| `rules/common` | 24 | 21 | 45 |
| `rules/logic` | 4 | 6 | 10 |
| `rules/provider` | 10 | 13 | 23 |
| `rules/wrapper` | 1 | 0 | 1 |
| `test` | 3 | 2 | 5 |
| `transport/anytls` | 1 | 0 | 1 |
| `transport/anytls/padding` | 2 | 0 | 2 |
| `transport/anytls/pipe` | 2 | 0 | 2 |
| `transport/anytls/session` | 3 | 0 | 3 |
| `transport/anytls/skiplist` | 6 | 0 | 6 |
| `transport/anytls/util` | 3 | 0 | 3 |
| `transport/gost` | 2 | 4 | 6 |
| `transport/gun` | 8 | 2 | 10 |
| `transport/hysteria/congestion` | 1 | 0 | 1 |
| `transport/hysteria/conns/faketcp` | 5 | 11 | 16 |
| `transport/hysteria/conns/udp` | 2 | 4 | 6 |
| `transport/hysteria/conns/wechat` | 1 | 0 | 1 |
| `transport/hysteria/core` | 9 | 17 | 26 |
| `transport/hysteria/obfs` | 2 | 0 | 2 |
| `transport/hysteria/utils` | 2 | 3 | 5 |
| `transport/jls` | 6 | 20 | 26 |
| `transport/kcptun` | 3 | 0 | 3 |
| `transport/masque` | 5 | 12 | 17 |
| `transport/mekya` | 2 | 2 | 4 |
| `transport/mkcp` | 2 | 2 | 4 |
| `transport/openvpn` | 27 | 54 | 81 |
| `transport/restls` | 4 | 3 | 7 |
| `transport/shadowquic` | 30 | 34 | 64 |
| `transport/shadowsocks/core` | 1 | 2 | 3 |
| `transport/shadowsocks/shadowaead` | 12 | 10 | 22 |
| `transport/shadowsocks/shadowstream` | 13 | 9 | 22 |
| `transport/shadowtls` | 6 | 14 | 20 |
| `transport/simple-obfs` | 4 | 0 | 4 |
| `transport/snell` | 19 | 28 | 47 |
| `transport/socks4` | 2 | 5 | 7 |
| `transport/socks5` | 11 | 26 | 37 |
| `transport/ssr/obfs` | 1 | 1 | 2 |
| `transport/ssr/protocol` | 1 | 1 | 2 |
| `transport/ssr/tools` | 1 | 0 | 1 |
| `transport/sudoku` | 40 | 77 | 117 |
| `transport/sudoku/crypto` | 6 | 13 | 19 |
| `transport/sudoku/multiplex` | 2 | 2 | 4 |
| `transport/sudoku/obfs/httpmask` | 9 | 9 | 18 |
| `transport/sudoku/obfs/sudoku` | 9 | 10 | 19 |
| `transport/tlsmirror` | 10 | 18 | 28 |
| `transport/trojan` | 5 | 8 | 13 |
| `transport/trusttunnel` | 3 | 4 | 7 |
| `transport/tuic` | 5 | 1 | 6 |
| `transport/tuic/common` | 2 | 4 | 6 |
| `transport/tuic/congestion` | 21 | 0 | 21 |
| `transport/tuic/congestion_v2` | 12 | 0 | 12 |
| `transport/tuic/types` | 1 | 0 | 1 |
| `transport/tuic/v4` | 29 | 15 | 44 |
| `transport/tuic/v5` | 24 | 14 | 38 |
| `transport/v2ray-plugin` | 2 | 2 | 4 |
| `transport/vless` | 4 | 8 | 12 |
| `transport/vless/encryption` | 15 | 19 | 34 |
| `transport/vless/vision` | 2 | 2 | 4 |
| `transport/vmess` | 8 | 13 | 21 |
| `transport/xhttp` | 17 | 14 | 31 |
| `tunnel` | 23 | 0 | 23 |
| `tunnel/statistic` | 2 | 0 | 2 |

</details>

## 5. User Decision Required Before `rust-anything app lift`

To unblock `rust-anything app lift`, please review the full ledger (`rust/OBLIGATIONS.json` / `rust/OBLIGATIONS.evidence.json`) and explicitly confirm:
1. **Option 1 (Proceed with `rust-anything app lift`)**: Approve attesting the 6 scanner-limited families (`export`, `command`, `flag`, `route`, `env`, `error-path`) and waiving the reviewed native-Rust-verified Go-internal export/error-path obligations (recording formal ADRs in `rust/DECISIONS.md` and `rust/obligations-decisions.toml`), then run `.codex/bin/rust-anything app lift .` to strip all Go fallback paths and kill switches from `rust/app/`.
2. **Option 2 (Keep `rust/app/` as-is / ship `crates/mahoro-cli` standalone)**: Keep the standalone pure-Rust `mahoro` binary (`crates/mahoro-cli`) as the production delivery without running `obligations waive`/`attest`, keeping `rust/app/` and `rust/units/` solely as reference parity harnesses.
