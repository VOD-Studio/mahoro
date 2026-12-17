# Port map: mahoro

4 of 187 units have a Rust port; no original changed since it was recorded.

## Ports

| Unit | Crate | In Rust | Kept in the original | Cases | Last diff | Original | Last change |
| --- | --- | --- | --- | ---: | ---: | --- | --- |
| `reference/mihomo/common/murmur3/` | `rust/units/murmur3-rs` | `Sum32`, `Sum32WithSeed` | `New32`, `New32WithSeed` | 109 | 109/109 | unchanged | 2026-12-14: wired to convert-ruleset, gate SKIPPED |
| `reference/mihomo/component/wildcard/` | `rust/units/wildcard-rs` | `Match` | - | 272 | 272/272 | unchanged | 2026-12-14: wired to mihomo, age, generate, convert-ruleset, gate SKIPPED |
| `reference/mihomo/transport/shadowsocks/core/` | `rust/units/ss-core-rs` | `ListCipher`, `Kdf` | `PickCipher` | 61 | 61/61 | unchanged | 2026-12-14: wired to generate, gate SKIPPED |
| `reference/mihomo/transport/ssr/tools/` | `rust/units/ssr-tools-rs` | `HmacMD5`, `HmacSHA1`, `MD5Sum`, `SHA1Sum` | `AppendRandBytes` | 241 | 241/241 | unchanged | 2026-12-14: wired to age, gate SKIPPED |

## Whole app

| Glue | Runs |
| --- | --- |
| `rust/app/src/units/wildcard.rs` | Rust only |

## Not ported yet

In the order `analyze` suggests.

| Unit | Status | Lines | Exports | Readiness |
| --- | --- | ---: | ---: | ---: |
| `reference/mihomo/test/util.go` | ready | 42 | 3 | 97 |
| `reference/mihomo/component/age/` | ready | 224 | 9 | 62 |
| `reference/mihomo/constant/features/` | ready | 86 | 1 | 83 |
| `reference/mihomo/component/geodata/standard/` | ready | 74 | 2 | 73 |
| `reference/mihomo/component/generator/` | ready | 134 | 3 | 76 |
| `reference/mihomo/component/http/` | ready | 96 | 6 | 62 |
| `reference/mihomo/transport/hysteria/utils/` | ready | 43 | 2 | 85 |
| `reference/mihomo/common/cmd/` | ready | 58 | 2 | 76 |
| `reference/mihomo/rules/` | caution | 100 | 1 | 100 |
| `reference/mihomo/rules/logic/` | caution | 220 | 4 | 63 |
| `reference/mihomo/transport/anytls/util/` | caution | 77 | 3 | 81 |
| `reference/mihomo/listener/trusttunnel/` | caution | 169 | 1 | 68 |
| `reference/mihomo/constant/sniffer/` | ready | 33 | 0 | 97 |
| `reference/mihomo/common/buf/` | caution | 46 | 10 | 73 |
| `reference/mihomo/listener/shadowtls/` | caution | 69 | 2 | 74 |
| `reference/mihomo/common/maphash/` | caution | 114 | 7 | 76 |
| `reference/mihomo/common/observable/` | caution | 88 | 1 | 64 |
| `reference/mihomo/transport/hysteria/obfs/` | caution | 52 | 2 | 65 |
| `reference/mihomo/transport/restls/` | caution | 68 | 4 | 78 |
| `reference/mihomo/common/batch/` | caution | 88 | 2 | 64 |
| `reference/mihomo/component/ech/echparser/` | caution | 127 | 2 | 63 |
| `reference/mihomo/component/pool/` | caution | 91 | 4 | 66 |
| `reference/mihomo/common/httputils/` | caution | 59 | 3 | 75 |
| `reference/mihomo/hub/` | caution | 88 | 9 | 75 |
| `reference/mihomo/listener/jls/` | caution | 41 | 2 | 76 |
| `reference/mihomo/component/auth/` | caution | 40 | 1 | 73 |
| `reference/mihomo/component/dhcp/` | caution | 100 | 2 | 71 |
| `reference/mihomo/transport/anytls/padding/` | caution | 84 | 2 | 74 |
| `reference/mihomo/transport/hysteria/pmtud_fix/` | ready | 8 | 0 | 100 |
| `reference/mihomo/component/profile/` | ready | 5 | 0 | 100 |
| `reference/mihomo/component/cidr/` | caution | 136 | 2 | 59 |
| `reference/mihomo/listener/tlsmirror/` | ready | 89 | 0 | 78 |
| `reference/mihomo/rules/bundle/` | caution | 39 | 2 | 90 |
| `reference/mihomo/android_tz.go` | ready | 12 | 0 | 93 |
| `reference/mihomo/common/yaml/` | caution | 10 | 2 | 95 |
| `reference/mihomo/rules/wrapper/` | caution | 84 | 1 | 76 |
| `reference/mihomo/component/power/` | caution | 85 | 2 | 75 |
| `reference/mihomo/constant/provider/` | caution | 154 | 2 | 75 |
| `reference/mihomo/context/` | caution | 90 | 3 | 75 |
| `reference/mihomo/common/queue/` | caution | 51 | 1 | 80 |
| `reference/mihomo/component/mptcp/` | caution | 30 | 8 | 86 |
| `reference/mihomo/listener/reality/` | ready | 102 | 0 | 58 |
| `reference/mihomo/common/contextutils/` | caution | 73 | 4 | 73 |
| `reference/mihomo/component/loopback/` | caution | 98 | 1 | 72 |
| `reference/mihomo/transport/hysteria/conns/wechat/` | caution | 84 | 1 | 67 |
| `reference/mihomo/common/callback/` | caution | 93 | 3 | 69 |
| `reference/mihomo/common/singledo/` | caution | 57 | 1 | 74 |
| `reference/mihomo/component/iface/` | caution | 158 | 5 | 49 |
| `reference/mihomo/component/nat/` | caution | 103 | 2 | 70 |
| `reference/mihomo/ntp/` | caution | 19 | 3 | 84 |
| `reference/mihomo/transport/hysteria/transport/` | ready | 77 | 0 | 70 |
| `reference/mihomo/common/picker/` | caution | 66 | 2 | 71 |
| `reference/mihomo/listener/auth/` | caution | 23 | 1 | 81 |
| `reference/mihomo/listener/mixed/` | caution | 143 | 2 | 64 |
| `reference/mihomo/listener/restls/` | caution | 35 | 1 | 79 |
| `reference/mihomo/component/mmdb/` | ready | 159 | 6 | 59 |
| `reference/mihomo/listener/mieru/` | caution | 109 | 1 | 62 |
| `reference/mihomo/listener/shadowquic/` | caution | 219 | 1 | 47 |
| `reference/mihomo/listener/tunnel/` | caution | 156 | 2 | 60 |
| `reference/mihomo/transport/socks4/` | caution | 160 | 2 | 63 |
| `reference/mihomo/component/resolver/hosts/` | caution | 256 | 2 | 49 |
| `reference/mihomo/listener/tuic/` | caution | 206 | 1 | 40 |
| `reference/mihomo/transport/tuic/types/` | caution | 83 | 1 | 62 |
| `reference/mihomo/common/once/` | caution | 117 | 7 | 61 |
| `reference/mihomo/component/slowdown/` | caution | 114 | 2 | 61 |
| `reference/mihomo/ntp/ntp/` | caution | 144 | 1 | 56 |
| `reference/mihomo/transport/anytls/` | caution | 89 | 1 | 61 |
| `reference/mihomo/common/sockopt/` | caution | 68 | 3 | 63 |
| `reference/mihomo/component/keepalive/` | ready | 174 | 15 | 59 |
| `reference/mihomo/listener/shadowsocks/` | caution | 295 | 4 | 43 |
| `reference/mihomo/log/` | caution | 192 | 9 | 60 |
| `reference/mihomo/common/structure/` | caution | 504 | 1 | 25 |
| `reference/mihomo/hub/executor/` | caution | 461 | 6 | 36 |
| `reference/mihomo/listener/sudoku/` | caution | 285 | 1 | 53 |
| `reference/mihomo/transport/hysteria/congestion/` | caution | 190 | 1 | 52 |
| `reference/mihomo/transport/tuic/common/` | caution | 131 | 2 | 57 |
| `reference/mihomo/common/arc/` | caution | 208 | 2 | 51 |
| `reference/mihomo/common/singleflight/` | caution | 142 | 0 | 49 |
| `reference/mihomo/component/ech/` | caution | 194 | 3 | 35 |
| `reference/mihomo/component/fakeip/` | caution | 278 | 1 | 49 |
| `reference/mihomo/component/proxydialer/` | caution | 186 | 5 | 55 |
| `reference/mihomo/adapter/` | caution | 517 | 5 | 33 |
| `reference/mihomo/common/deque/` | caution | 421 | 0 | 37 |
| `reference/mihomo/component/geodata/memconservative/` | caution | 274 | 1 | 41 |
| `reference/mihomo/listener/socks/` | caution | 286 | 6 | 49 |
| `reference/mihomo/transport/anytls/pipe/` | caution | 205 | 2 | 50 |
| `reference/mihomo/transport/trojan/` | caution | 195 | 5 | 48 |
| `reference/mihomo/listener/anytls/` | caution | 234 | 1 | 34 |
| `reference/mihomo/listener/inner/` | caution | 200 | 4 | 46 |
| `reference/mihomo/common/lru/` | caution | 208 | 6 | 39 |
| `reference/mihomo/common/atomic/` | caution | 360 | 9 | 29 |
| `reference/mihomo/listener/trojan/` | caution | 359 | 1 | 32 |
| `reference/mihomo/main.go` | caution | 226 | 0 | 42 |
| `reference/mihomo/component/profile/cachefile/` | caution | 432 | 1 | 21 |
| `reference/mihomo/listener/sing_hysteria2/` | caution | 273 | 1 | 28 |
| `reference/mihomo/listener/snell/` | caution | 402 | 1 | 33 |
| `reference/mihomo/transport/v2ray-plugin/` | caution | 213 | 2 | 35 |
| `reference/mihomo/tunnel/statistic/` | caution | 318 | 2 | 38 |
| `reference/mihomo/component/geodata/strmatcher/` | caution | 570 | 3 | 22 |
| `reference/mihomo/transport/hysteria/conns/udp/` | caution | 352 | 2 | 29 |
| `reference/mihomo/transport/socks5/` | caution | 396 | 11 | 24 |
| `reference/mihomo/common/orderedmap/` | caution | 364 | 3 | 25 |
| `reference/mihomo/component/ca/` | caution | 385 | 12 | 13 |
| `reference/mihomo/component/geodata/` | caution | 448 | 27 | 26 |
| `reference/mihomo/listener/http/` | caution | 452 | 5 | 27 |
| `reference/mihomo/common/utils/` | caution | 445 | 24 | 3 |
| `reference/mihomo/component/iface/anet/` | caution | 475 | 12 | 19 |
| `reference/mihomo/listener/sing_shadowsocks/` | caution | 302 | 2 | 16 |
| `reference/mihomo/listener/sing_vmess/` | caution | 334 | 3 | 24 |
| `reference/mihomo/transport/sudoku/crypto/` | caution | 481 | 6 | 15 |
| `reference/mihomo/component/easytier/` | caution | 651 | 11 | 22 |
| `reference/mihomo/component/resource/` | caution | 386 | 5 | 29 |
| `reference/mihomo/transport/kcptun/` | caution | 408 | 3 | 11 |
| `reference/mihomo/common/pool/` | caution | 156 | 5 | 15 |
| `reference/mihomo/component/resolver/` | caution | 551 | 42 | 5 |
| `reference/mihomo/transport/shadowsocks/shadowstream/` | caution | 351 | 13 | 26 |
| `reference/mihomo/transport/sudoku/obfs/sudoku/` | caution | 1330 | 9 | 0 |
| `reference/mihomo/transport/tuic/` | caution | 372 | 5 | 23 |
| `reference/mihomo/component/trie/` | caution | 1103 | 6 | 0 |
| `reference/mihomo/transport/shadowsocks/shadowaead/` | caution | 431 | 12 | 4 |
| `reference/mihomo/component/tls/` | caution | 436 | 12 | 0 |
| `reference/mihomo/listener/redir/` | caution | 246 | 1 | 22 |
| `reference/mihomo/transport/simple-obfs/` | caution | 466 | 4 | 22 |
| `reference/mihomo/transport/sudoku/multiplex/` | caution | 686 | 2 | 10 |
| `reference/mihomo/listener/config/` | caution | 846 | 0 | 28 |
| `reference/mihomo/listener/inbound/` | caution | 2628 | 22 | 0 |
| `reference/mihomo/transport/gost/` | caution | 483 | 2 | 14 |
| `reference/mihomo/transport/vless/` | caution | 456 | 4 | 17 |
| `reference/mihomo/transport/mkcp/` | caution | 1409 | 2 | 0 |
| `reference/mihomo/transport/vless/encryption/` | caution | 1045 | 15 | 0 |
| `reference/mihomo/adapter/outboundgroup/` | caution | 1237 | 6 | 0 |
| `reference/mihomo/listener/` | caution | 784 | 20 | 18 |
| `reference/mihomo/adapter/inbound/` | caution | 366 | 30 | 9 |
| `reference/mihomo/adapter/provider/` | caution | 3601 | 8 | 0 |
| `reference/mihomo/config/` | caution | 1941 | 5 | 0 |
| `reference/mihomo/transport/hysteria/conns/faketcp/` | caution | 590 | 5 | 0 |
| `reference/mihomo/transport/jls/` | caution | 642 | 6 | 0 |
| `reference/mihomo/transport/vless/vision/` | caution | 554 | 2 | 11 |
| `reference/mihomo/common/net/` | caution | 769 | 18 | 0 |
| `reference/mihomo/component/updater/` | caution | 925 | 11 | 17 |
| `reference/mihomo/rules/provider/` | caution | 780 | 10 | 2 |
| `reference/mihomo/transport/shadowtls/` | caution | 1240 | 6 | 0 |
| `reference/mihomo/transport/sudoku/` | caution | 2314 | 40 | 0 |
| `reference/mihomo/transport/tlsmirror/` | caution | 2099 | 10 | 0 |
| `reference/mihomo/adapter/outbound/` | caution | 10656 | 42 | 0 |
| `reference/mihomo/common/xsync/` | caution | 981 | 4 | 0 |
| `reference/mihomo/component/dialer/` | caution | 1009 | 26 | 0 |
| `reference/mihomo/constant/` | caution | 1196 | 4 | 0 |
| `reference/mihomo/transport/ssr/obfs/` | caution | 702 | 1 | 17 |
| `reference/mihomo/common/convert/` | caution | 1373 | 7 | 0 |
| `reference/mihomo/component/geodata/router/` | caution | 765 | 5 | 14 |
| `reference/mihomo/component/memory/` | caution | 1285 | 8 | 15 |
| `reference/mihomo/listener/sing_vless/` | caution | 571 | 2 | 0 |
| `reference/mihomo/transport/masque/` | caution | 568 | 5 | 0 |
| `reference/mihomo/transport/anytls/skiplist/` | caution | 683 | 6 | 0 |
| `reference/mihomo/component/sniffer/` | caution | 1512 | 9 | 0 |
| `reference/mihomo/listener/sing_tun/` | caution | 1044 | 2 | 0 |
| `reference/mihomo/listener/tproxy/` | caution | 616 | 4 | 7 |
| `reference/mihomo/transport/gun/` | caution | 538 | 8 | 0 |
| `reference/mihomo/common/net/packet/` | caution | 428 | 3 | 0 |
| `reference/mihomo/dns/` | caution | 3048 | 9 | 0 |
| `reference/mihomo/listener/sing/` | caution | 395 | 8 | 0 |
| `reference/mihomo/listener/hysteria2_realm/` | caution | 749 | 2 | 0 |
| `reference/mihomo/rules/common/` | caution | 1155 | 24 | 0 |
| `reference/mihomo/transport/mekya/` | caution | 971 | 2 | 0 |
| `reference/mihomo/transport/openvpn/` | caution | 4589 | 27 | 0 |
| `reference/mihomo/transport/shadowquic/` | caution | 1416 | 30 | 0 |
| `reference/mihomo/transport/snell/` | caution | 2101 | 19 | 0 |
| `reference/mihomo/component/process/` | caution | 949 | 2 | 0 |
| `reference/mihomo/transport/anytls/session/` | caution | 798 | 3 | 0 |
| `reference/mihomo/tunnel/` | caution | 1050 | 23 | 0 |
| `reference/mihomo/transport/sudoku/obfs/httpmask/` | caution | 3832 | 9 | 0 |
| `reference/mihomo/transport/tuic/congestion_v2/` | caution | 1707 | 12 | 0 |
| `reference/mihomo/transport/xhttp/` | caution | 2457 | 17 | 0 |
| `reference/mihomo/common/net/deadline/` | caution | 741 | 9 | 0 |
| `reference/mihomo/hub/route/` | caution | 1922 | 4 | 0 |
| `reference/mihomo/transport/hysteria/core/` | caution | 752 | 9 | 0 |
| `reference/mihomo/transport/ssr/protocol/` | caution | 1005 | 1 | 0 |
| `reference/mihomo/transport/tuic/v5/` | caution | 1372 | 24 | 0 |
| `reference/mihomo/transport/vmess/` | caution | 1452 | 8 | 0 |
| `reference/mihomo/transport/trusttunnel/` | caution | 1177 | 3 | 0 |
| `reference/mihomo/transport/tuic/congestion/` | caution | 1364 | 21 | 0 |
| `reference/mihomo/transport/tuic/v4/` | caution | 1258 | 29 | 0 |

Regenerate with `rust-anything map --write`. Commit this file: when the original changes upstream, the next map marks every port whose recording it outdated.
