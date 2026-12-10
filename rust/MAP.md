# Mahoro Port Map

- **Goal**: 将 `metacubex/mihomo`（`Meta` 分支 @ `0455d0d28c4526937380505153e65a843d8612e8`）全量重写为纯 Rust 代理内核 **Mahoro**（GPL-3.0），100% 兼容 mihomo 配置、CLI、环境变量与 External Controller REST/WS API。
- **Detailed Plan**: [docs/phased-plan.md](../docs/phased-plan.md)
- **Decisions (ADRs)**: [rust/DECISIONS.md](DECISIONS.md)（ADR-001 ~ ADR-010）
- **Glossary**: [rust/GLOSSARY.md](GLOSSARY.md)
- 整单元进度 **81 / 187**。Hysteria 2 Salamander UDP 承载 **2/2**，HTTP/3 鉴权与 TCP 转发 **2/2**，UDP 会话与分片 **2/2**，守护进程单端口出站 **21/21**，端口跳跃 **9/9**，URI 订阅 **6/6**，服务端鉴权与 TCP **2/2**，UDP 关联与超时复用 **2/2**，命名入站实机 **24/24**，证书轮换 **6/6**，默认 TLS 身份 **6/6**，文件 masquerade 的 HTTP/3 响应 **138/138**，HTTP(S) 反代 masquerade **84/84**，Gecko 入出站交叉互通 **36/36**、配置检查 **39/39**，Realm rendezvous 服务由固定版 Mihomo 两端实测 TCP/UDP **3/3**，端点 STUN 与打洞 **5/5**。Hysteria 1 XPlus UDP 承载与固定版 Go 双栈互通 **2/2**，WeChat UDP 承载 **4/4**，v3 TCP 会话 **4/4** 和 UDP 关联 **2/2**，Brutal 轨迹 **12/12**，守护进程单端口出站实机 **21/21**、端口跳跃 **12/12** 与 Hysteria 1 订阅 **6/6**。ShadowsocksR 六种协议的 TCP 和 UDP 已迁移，Auth Chain 实机各 **8/8**，HTTP 混淆实机各 **10/10**，Random Head 实机各 **5/5**，TLS ticket 实机各 **12/12**，公共工具差分 **241/241**。Shadowsocks 内嵌核心差分 **61/61**，加密方法与显式密钥对照 **224/224**，传统流加密线格式 **70/70**。mKCP 数据报线格式对照 **17/17**、可靠流 Go 双向互通 **14/14**、VMess mKCP 入出站实机默认与 ECH 构建各 **136/136**，Mekya 客户端传输与 Go 互通 **2/2**、VMess Mekya 出站 **12/12**、命名入站 **20/20**，TLSMirror 线格式 **168/168**、注册线格式 **28/28**、注册控制连接双向互通 **2/2**、VMess 注册实机 **36/36** 种客户端与服务端配置、内嵌流量生成器 **9/9** 组实机对照、Safari 16、Chrome 120 和 Firefox 120 ClientHello 双版本实机差分、Android OkHttp TLS 1.2 实机差分、真实承载双向互通 **6/6**、普通 TLS 转发 **2/2**、VMess TLSMirror 出站独立二进制和 Front Door 各 **30/30**、命名入站三组实机各通过 7 种 TCP/UDP 配置，VMess UDP 实机 **7/7**，命名 VMess AEAD 与旧版 `alterId` 混合入站实机 **93/93**，VMess gRPC、WebSocket、HTTPUpgrade 入站常规和 ECH 构建各 **93/93**，VMess JLS 双向实机 **36/36**，Restls 双向实机 **42/42**，ShadowTLS 双向实机 **102/102**，Trojan UDP 和 VLESS UDP 实机各 **5/5**，命名 VLESS 入站实机 **27/27**，Shadowsocks 2022 TCP 入站和出站实机各 **11/11**，2022 UDP 入站实机 **10/10**，Shadowsocks UDP 出站实机 **23/23**（含 UDP-over-TCP），传统 AEAD 和 `none` 命名入站实机 **11/11**，内嵌 AEAD 别名实机 **20/20**，传统流加密双向实机各 **10/10**，Shadowsocks simple-obfs 双向实机各 **8/8**，Snell v1/v3 TCP 出站实机 **6/6**、v2 连接复用 **3/3**、v3 UDP 出站 **4/4**、v4/v5 TCP **6/6**、UDP **8/8**、复用 **6/6**，v6 TCP **3/3**、UDP **4/4**、复用 **3/3**。Snell 命名入站 TCP 实机 **15/15**、UDP **16/16**、复用 **12/12**。Snell ShadowTLS 双向实机各 **5/5**，JLS 双向实机各 **3/3**，Restls 实机出站 **5/5**、入站 **4/4**。Shadowsocks ShadowTLS 双向实机 **48/48**，命名入站 sing-mux 实机 **18/18**，出站 H2Mux、SMUX v1 和 YAMux 实机各 **35/35**，出站 TCP Brutal 对照 **27/27**，IPv6 配置实机 **24/24**，Shadowsocks `v2ray-plugin` 实机 **9/9**，出站 ECH 实机 **11/11**。代理 provider 实机 **70/70**，`override-expr` 参考差分 **112/112** 和实机对照 **9/9**，常用 URI/Base64 订阅 **42/42**，TCP `dialer-proxy` **11/11**。规则 provider 回归 **33/33**，工作区 **214/214**，控制面 **123/123**。Front Door 历史回放 **20/20**，Go 回退率 **0.0% (0/20)**。见 [HANDOFF.md](HANDOFF.md)。
- **Handoff**: [rust/HANDOFF.md](HANDOFF.md)
- **Last Replay Report**: [rust/app-cases/replay-report.md](app-cases/replay-report.md)（20/20 passed, fallback 0.0%）

## ADR Index

| ADR | Title | Status |
| --- | --- | --- |
| ADR-001 | 分阶段全量重写路线（Phase 0–5） | accepted (2026-12-08) |
| ADR-002 | 完全兼容性契约（YAML / CLI / REST & WS API / MRS） | accepted (2026-12-08) |
| ADR-003 | 只读参考源码组织（`.gitignore` `reference/mihomo/`）与混合迁移策略 | accepted (2026-12-08) |
| ADR-004 | 全平台分期支持与 Cargo Feature 裁剪矩阵 | accepted (2026-12-08) |
| ADR-005 | 对齐 `Meta` 分支基线与 GPL-3.0 许可证 | accepted (2026-12-08) |
| ADR-006 | 品牌标识与第三方 GUI/面板版本兼容 | accepted (2026-12-08) |
| ADR-007 | TLS（`rustls`）与 uTLS 指纹伪装（`utls-boring`）双后端 | accepted (2026-12-08) |
| ADR-008 | TUN 用户态 TCP/IP 协议栈首期选型（纯 Rust `smoltcp`） | accepted (2026-12-08) |
| ADR-009 | 本地持久化缓存替换（`bbolt` → 纯 Rust `redb`） | accepted (2026-12-08) |
| ADR-010 | 重型 VPN 协议独立 Cargo Feature 隔离路线 | accepted (2026-12-08) |

## Research Backlog (`rust/research/`)

- [x] [rust/research/yaml-and-structure.md](research/yaml-and-structure.md)
- [x] [rust/research/mrs-and-geodata.md](research/mrs-and-geodata.md)
- [x] [rust/research/utls-and-reality.md](research/utls-and-reality.md)
- [x] [rust/research/quic-and-congestion.md](research/quic-and-congestion.md)
- [x] [rust/research/tun-and-smoltcp.md](research/tun-and-smoltcp.md)
- [x] [rust/research/vpn-protocols.md](research/vpn-protocols.md)
- [x] [rust/research/sing-yamux.md](research/sing-yamux.md)
- [x] [rust/research/shadowtls.md](research/shadowtls.md)

## Units by Phase (187 units total, 112,595 LOC)

### Phase 1：基础内核、离线子命令、规则引擎与 YAML 配置（48 units, 16153 LOC）

| Wave | Unit | LOC | Readiness | Exports (Bridgeable) | Mode | State |
| ---: | --- | ---: | ---: | --- | --- | --- |
| 0 | `common/arc/` | 208 | 51 | 2 (0) | native-rust + app-replay | done (native ARC resident and ghost lists, Unix-second expiry and 41-operation DNS eviction replay) |
| 0 | `common/atomic/` | 360 | 29 | 9 (0) | native-rust + app-replay | open |
| 0 | `common/batch/` | 88 | 64 | 2 (0) | native-rust + app-replay | open |
| 0 | `common/buf/` | 46 | 73 | 10 (0) | native-rust + app-replay | open |
| 0 | `common/cmd/` | 58 | 76 | 2 (2) | cgo-unit + wire | open |
| 0 | `common/deque/` | 421 | 37 | 0 (0) | native-rust + app-replay | open |
| 0 | `common/lru/` | 208 | 39 | 6 (0) | native-rust + app-replay | open |
| 0 | `common/maphash/` | 114 | 76 | 7 (0) | native-rust + app-replay | open |
| 0 | `common/murmur3/` | 146 | 55 | 4 (2) | cgo-unit + wire | done (gate pass, 109/109 exact) |
| 0 | `common/observable/` | 88 | 64 | 1 (0) | native-rust + app-replay | open |
| 0 | `common/once/` | 117 | 61 | 7 (0) | native-rust + app-replay | open |
| 0 | `common/orderedmap/` | 364 | 25 | 3 (0) | native-rust + app-replay | open |
| 0 | `common/picker/` | 66 | 71 | 2 (0) | native-rust + app-replay | open |
| 0 | `common/pool/` | 156 | 15 | 5 (2) | cgo-unit + wire | open |
| 0 | `common/queue/` | 51 | 80 | 1 (0) | native-rust + app-replay | open |
| 0 | `common/singledo/` | 57 | 74 | 1 (0) | native-rust + app-replay | open |
| 0 | `common/singleflight/` | 142 | 49 | 0 (0) | native-rust + app-replay | open |
| 0 | `common/structure/` | 504 | 25 | 1 (0) | native-rust + app-replay | done (DynValue + StructureDecoder weak coercion) |
| 0 | `common/utils/` | 445 | 3 | 24 (7) | cgo-unit + wire | open |
| 0 | `common/yaml/` | 10 | 95 | 2 (0) | native-rust + app-replay | done (serde-saphyr YAML v3 compat options) |
| 0 | `component/age/` | 224 | 62 | 9 (2) | cgo-unit + wire | done (wired into front door, 20/20 replay) |
| 0 | `component/cidr/` | 136 | 59 | 2 (0) | native-rust + app-replay | done (verified vs mihomo MRSv1 wire) |
| 0 | `component/geodata/strmatcher/` | 570 | 22 | 3 (1) | cgo-unit + wire | done (Full/Substr/Domain/Regex + MatcherGroup) |
| 0 | `component/wildcard/` | 58 | 100 | 1 (1) | cgo-unit + wire | done (gate pass, 272/272 exact) |
| 0 | `constant/features/` | 86 | 83 | 1 (1) | cgo-unit + wire | done (Cargo feature tags in mahoro-cli/core/tls/outbound) |
| 0 | `test/util.go` | 42 | 97 | 3 (1) | cgo-unit + wire | open |
| 1 | `common/xsync/` | 981 | 0 | 4 (0) | native-rust + app-replay | open |
| 1 | `log/` | 192 | 60 | 9 (0) | native-rust + app-replay | open |
| 2 | `common/convert/` | 1373 | 0 | 7 (5) | cgo-unit + wire | in_progress (Native provider replay covers Base64 and HTTP, SOCKS, SS, SSR, Trojan, AnyTLS, Hysteria 1 and 2, VLESS and VMess share links. Remaining schemes and conversion utilities pending.) |
| 2 | `component/trie/` | 1103 | 0 | 6 (1) | cgo-unit + wire | done (byte-exact MRSv1 verified) |
| 3 | `component/geodata/router/` | 765 | 14 | 5 (0) | native-rust + app-replay | done (prost protobuf + Succinct/Mph/GeoIP matchers) |
| 5 | `constant/` | 1196 | 0 | 4 (0) | native-rust + app-replay | done (Metadata, Network, InboundType, TunnelMode, DnsMode, RuleType) |
| 6 | `common/callback/` | 93 | 69 | 3 (0) | native-rust + app-replay | open |
| 6 | `component/mmdb/` | 159 | 59 | 6 (1) | cgo-unit + wire | done (GeoIP2 + sing-geoip + Meta-geoip0 + ASN multi-schema) |
| 6 | `constant/provider/` | 154 | 75 | 2 (0) | native-rust + app-replay | open |
| 6 | `constant/sniffer/` | 33 | 97 | 0 (0) | native-rust + app-replay | done (SnifferType in mahoro-net::sniffer) |
| 6 | `context/` | 90 | 75 | 3 (0) | native-rust + app-replay | open |
| 6 | `rules/wrapper/` | 84 | 76 | 1 (0) | native-rust + app-replay | done (RuleWrapper disable + atomic hit/miss) |
| 9 | `component/generator/` | 134 | 76 | 3 (2) | cgo-unit + wire | done (uuid/ss/reality/wg + ECH/VLESS ML-KEM-768/VLESS X25519/Sudoku wired) |
| 9 | `component/geodata/` | 448 | 26 | 27 (14) | cgo-unit + wire | done (attrs + negation + succinct/mph dispatcher) |
| 10 | `component/geodata/memconservative/` | 274 | 41 | 1 (1) | cgo-unit + wire | done (streaming seek varint decoder) |
| 10 | `component/geodata/standard/` | 74 | 73 | 2 (2) | cgo-unit + wire | done (standard protobuf loader) |
| 10 | `rules/bundle/` | 39 | 90 | 2 (0) | native-rust + app-replay | done (BundleMRS.7z lookup, native LZMA2/Zstandard archive reads, cache materialization and file/HTTP provider parity) |
| 11 | `rules/common/` | 1155 | 0 | 24 (2) | cgo-unit + wire | done (rule types and standalone matchers; configured GeoSite, GeoIP, ASN and REMATCH-NAME routing verified) |
| 12 | `rules/logic/` | 220 | 63 | 4 (0) | native-rust + app-replay | done (AND/OR/NOT/SUB-RULE + PASS-RULE) |
| 12 | `rules/provider/` | 780 | 2 | 10 (0) | native-rust + app-replay | done (inline/file/HTTP providers, bundle resources, geodata rules, native MRS encoding and decoding, and convert-ruleset argument and diagnostic parity) |
| 13 | `rules/` | 100 | 100 | 1 (0) | native-rust + app-replay | done (ParseRulePayload + ParseRule) |
| 15 | `config/` | 1941 | 0 | 5 (1) | cgo-unit + wire | done (65-key RawConfig, DefaultRawConfig, age, rules validator and host-dependent IPv6 FakeIP/TUN normalization) |

### Phase 2：核心数据平面、DNS、控制面与 12 大主流协议（生产 MVP）（76 units, 55574 LOC）

| Wave | Unit | LOC | Readiness | Exports (Bridgeable) | Mode | State |
| ---: | --- | ---: | ---: | --- | --- | --- |
| 0 | `common/contextutils/` | 73 | 73 | 4 (0) | native-rust + app-replay | open |
| 0 | `common/sockopt/` | 68 | 63 | 3 (0) | native-rust + app-replay | done (socket2 safe reuse/mark/bind_device) |
| 0 | `component/auth/` | 40 | 73 | 1 (0) | native-rust + app-replay | done (AuthStore constant-time verify) |
| 0 | `component/ech/echparser/` | 127 | 63 | 2 (0) | native-rust + app-replay | done (ParseECHConfig/ParseECHConfigList in mahoro-tls::ech) |
| 0 | `component/iface/anet/` | 475 | 19 | 12 (1) | cgo-eligible | open |
| 0 | `component/mptcp/` | 30 | 86 | 8 (0) | native-rust + app-replay | done (Linux listener and outbound dialer negotiation, plain-peer and disabled-kernel fallback, provider overrides and named upstream transport verified) |
| 0 | `component/pool/` | 91 | 66 | 4 (0) | native-rust + app-replay | done (FIFO, idle-age eviction and capacity verified in the Rust implementation used by Snell) |
| 0 | `component/resolver/hosts/` | 256 | 49 | 2 (2) | cgo-eligible | done (HostsTable trie + /etc/hosts mtime cache in mahoro-dns::hosts) |
| 0 | `component/slowdown/` | 114 | 61 | 2 (0) | native-rust + app-replay | done (Jittered TCP and UDP tunnel retries, HTTP provider backoff, and WireGuard association recovery after sustained failures verified.) |
| 0 | `ntp/` | 19 | 84 | 3 (0) | native-rust + app-replay | done (Shared adjustable wall clock wired into TLS, VMess, Shadowsocks 2022 and outbound Simple Obfs. TLS and Simple Obfs clock changes and offset reset verified with the pinned reference.) |
| 0 | `transport/tuic/congestion/` | 1364 | 0 | 21 (2) | cgo-eligible | open |
| 0 | `transport/tuic/congestion_v2/` | 1707 | 0 | 12 (0) | native-rust + app-replay | open |
| 1 | `common/net/packet/` | 428 | 0 | 3 (0) | native-rust + app-replay | open |
| 1 | `component/iface/` | 158 | 49 | 5 (0) | native-rust + app-replay | open |
| 1 | `component/keepalive/` | 174 | 59 | 15 (7) | cgo-eligible | done (socket2 TcpKeepalive in mahoro-net::dialer) |
| 1 | `component/profile/` | 5 | 100 | 0 (0) | native-rust + app-replay | done (store_selected toggle in mahoro-core::cache) |
| 1 | `listener/auth/` | 23 | 81 | 1 (0) | native-rust + app-replay | done (mahoro-net::auth) |
| 1 | `transport/simple-obfs/` | 466 | 22 | 4 (0) | native-rust + app-replay | done (HTTP and TLS client and server verified with classic AEAD, legacy stream and 2022 ciphers, native UDP and both UDP-over-TCP versions) |
| 1 | `transport/socks4/` | 160 | 63 | 2 (0) | native-rust + app-replay | done (SOCKS4/4a async client & server handshake in mahoro-transport::socks4) |
| 1 | `transport/socks5/` | 396 | 24 | 11 (0) | native-rust + app-replay | done (SocksAddr codec, RFC 1928/1929 handshake, UDP packet codec in mahoro-transport::socks5) |
| 1 | `transport/vless/encryption/` | 1045 | 0 | 15 (7) | cgo-eligible | open |
| 2 | `common/net/deadline/` | 741 | 0 | 9 (1) | cgo-eligible | open |
| 2 | `component/tls/` | 436 | 0 | 12 (0) | native-rust + app-replay | done (rustls TlsClient + ALPN/SNI/mTLS in mahoro-tls::client) |
| 3 | `common/net/` | 769 | 0 | 18 (4) | cgo-eligible | open |
| 3 | `component/resolver/` | 551 | 5 | 42 (4) | cgo-eligible | done (async DnsResolver, TTL cache, ordered nameserver policy and implicit system resolver) |
| 4 | `component/dialer/` | 1009 | 0 | 26 (1) | cgo-eligible | done (async TCP/UDP, tcp-concurrent race, Linux MPTCP and outbound Fast Open) |
| 4 | `transport/shadowsocks/shadowaead/` | 431 | 4 | 12 (0) | native-rust + app-replay | done (All ten embedded methods verified on TCP and UDP, including the XChaCha8 alias. Shared Trojan-SS reader and authenticated Snell empty records verified.) |
| 4 | `transport/shadowsocks/shadowstream/` | 351 | 26 | 13 (0) | native-rust + app-replay | done (All ten methods verified in TCP and UDP interoperability and 70 pinned-Go wire vectors. Native TCP covers short I/O, read cancellation, empty first writes and half-close. UDP decrypts into the receive buffer with independent IVs. Trojan-SS and SSR interoperability regressions passed.) |
| 4 | `transport/trojan/` | 195 | 48 | 5 (1) | cgo-eligible | done (SHA-224 hex header + TCP/UDP packet codec in mahoro-transport::trojan) |
| 4 | `transport/vless/vision/` | 554 | 11 | 2 (0) | native-rust + app-replay | open |
| 5 | `component/dhcp/` | 100 | 71 | 2 (0) | native-rust + app-replay | open |
| 5 | `transport/shadowsocks/core/` | 154 | 54 | 3 (2) | cgo gate + native callers | done (Cipher listing and KDF pass 61/61 recorded Go cases. PickCipher matches 224 native selection vectors covering aliases, both key sources, IV/salt sizes and configuration errors. Embedded SSR, Trojan-SS and Shadowsocks listeners share the Rust registry.) |
| 5 | `transport/tuic/common/` | 131 | 57 | 2 (0) | native-rust + app-replay | open |
| 5 | `transport/vless/` | 456 | 17 | 4 (0) | native-rust + app-replay | done (VLESS v0 1-RTT stream, protobuf Addons, UDP framing in mahoro-transport::vless) |
| 6 | `adapter/inbound/` | 366 | 9 | 30 (3) | cgo-eligible | in_progress (named tunnel metadata and proxy and rule overrides verified) |
| 6 | `common/httputils/` | 59 | 75 | 3 (0) | native-rust + app-replay | open |
| 6 | `component/ca/` | 385 | 13 | 12 (2) | cgo-eligible | done (webpki-roots, custom PEM/DER CA, SHA-256 leaf and issuer fingerprint pins and default RSA controller certificate) |
| 6 | `component/ech/` | 194 | 35 | 3 (1) | native-rust + app-replay | in_progress (Outbound ECH with inline configuration and proxy DNS HTTPS records verified on rustls. Linux `controller-ech` verifies key bundles and rotation. Default-backend server integration pending.) |
| 6 | `component/nat/` | 103 | 70 | 2 (0) | native-rust + app-replay | done (NatTable with per-key async lock) |
| 6 | `component/process/` | 949 | 0 | 2 (0) | native-rust + app-replay | in_progress (IPv4/IPv6 TCP and UDP process rules verified on Linux, Windows under Wine and Android shell. Android procfs fallback and the CMFA host package callback verified on an API 37 emulator. Native Windows validation, Android VPN host integration, macOS and FreeBSD backends pending.) |
| 6 | `component/profile/cachefile/` | 432 | 21 | 1 (0) | native-rust + app-replay | done (redb mahoro-cache.redb: selected/fakeip/fakeip6/storage/etag/subscriptioninfo; FakeIP restart and transactional allocation verified) |
| 6 | `transport/tuic/types/` | 83 | 62 | 1 (0) | native-rust + app-replay | open |
| 6 | `tunnel/statistic/` | 318 | 38 | 2 (0) | native-rust + app-replay | in_progress (TCP plus SOCKS5, Shadowsocks, Trojan, VLESS and VMess UDP tracking, nested counters and API close verified) |
| 7 | `component/fakeip/` | 278 | 49 | 1 (0) | native-rust + app-replay | done (IPv4/IPv6 pools, domain/GeoSite/rule-set lists and ordered FakeIP rules, in-memory reload and opt-in restart persistence) |
| 7 | `component/loopback/` | 98 | 72 | 1 (0) | native-rust + app-replay | done (DIRECT and COMPATIBLE TCP/UDP loopback detection, socket release and environment override verified) |
| 7 | `component/proxydialer/` | 186 | 55 | 5 (0) | native-rust + app-replay | in_progress (named TCP dialing, SOCKS5 UDP associations with inner tracking, and WireGuard over a named SOCKS5 UDP association verified, including recovery after control stream EOF.) |
| 7 | `component/sniffer/` | 1512 | 0 | 9 (1) | native-rust + app-replay | done (HTTP/1.1, cleartext HTTP/2 and TLS TCP dispatch, QUIC v1/v2/draft-29 UDP dispatch with coalescing, Retry and multi-datagram CRYPTO reassembly verified) |
| 7 | `listener/inner/` | 200 | 46 | 4 (0) | native-rust + app-replay | open |
| 7 | `listener/tunnel/` | 156 | 60 | 2 (0) | native-rust + app-replay | done (top-level and named TCP/UDP forwards, service names, port ranges, routing overrides, source NAT, reload, config diagnostics, routing marks and Linux inbound TFO and MPTCP) |
| 7 | `transport/tuic/v4/` | 1258 | 0 | 29 (1) | cgo-eligible | open |
| 7 | `transport/tuic/v5/` | 1372 | 0 | 24 (0) | native-rust + app-replay | open |
| 7 | `transport/xhttp/` | 2457 | 0 | 17 (2) | cgo-eligible | open |
| 8 | `component/http/` | 96 | 62 | 6 (1) | cgo-eligible | open |
| 8 | `ntp/ntp/` | 144 | 56 | 1 (0) | native-rust + app-replay | done (Live IPv4, IPv6, hostname and tracked named outbound polling verified, including three attempts, 60-second cadence, reload, disable and denied system clock writes. Successful Unix clock syscall arguments verified with a test shim. Windows and Android cross-checks passed.) |
| 8 | `transport/tuic/` | 372 | 23 | 5 (0) | native-rust + app-replay | open |
| 8 | `transport/vmess/` | 1452 | 0 | 8 (0) | native-rust + app-replay | in_progress (TCP and UDP verified with AES-128-GCM, ChaCha20-Poly1305, AES-128-CFB and none, including length masking, global padding, authenticated length and legacy alterId; cleartext and TLS HTTP/1.1 and HTTP/2, WebSocket and HTTPUpgrade early data, HTTPUpgrade fast open, outbound gRPC, ECH and mKCP verified; uTLS and REALITY pending) |
| 8 | `tunnel/` | 1050 | 0 | 23 (1) | cgo-eligible | in_progress (TCP routing, nested PASS and PASS-RULE, REMATCH, direct and proxied UDP, cross-listener SOCKS/Mixed sessions, FakeIP UDP writeback and redir-host routing verified. Bounded TCP/UDP dial retries and replay after early handshake failure verified.) |
| 9 | `component/resource/` | 386 | 29 | 5 (1) | cgo-eligible | in_progress (shared rule and proxy provider file watching, HTTP fetch, cache, rule bundle fallback and refresh verified. HTTP retries share failure state between manual and scheduled refreshes and reset after success.) |
| 9 | `dns/` | 3048 | 0 | 9 (0) | native-rust + app-replay | in_progress (UDP/TCP listener, Hosts alias routing and multi-address selection, FakeIP, redir-host, LRU/ARC, fallback, outbound DNS, respect-rules, UDP truncation retry, remote TCP resolution, DoT security and connection reuse, DoH with redirects over HTTP/1.1, HTTP/2 and HTTP/3, bootstrap cache, multi-address TCP dialing, per-upstream record type filtering and ECS, service binding ALPN byte forwarding, direct and routed DoQ, system upstream, and Linux DHCP verified; Tailscale and EasyTier upstreams pending) |
| 9 | `listener/config/` | 846 | 28 | 0 (0) | native-rust + app-replay | open |
| 9 | `transport/gun/` | 538 | 0 | 8 (2) | native-rust + app-replay | in_progress (VMess, VLESS and Trojan gRPC outbounds verified with TCP/UDP, connection and stream limits and idle PING. Multiplexed Trojan, VLESS and VMess TCP/UDP inbounds verified over h2c, TLS and Linux ECH. Native browser fingerprints and REALITY integration pending.) |
| 9 | `transport/v2ray-plugin/` | 213 | 35 | 2 (0) | native-rust + app-replay | done (Shadowsocks WebSocket, HTTPUpgrade, early data, single-session Mux, inline and file-backed mTLS with credential rotation, and outbound ECH verified) |
| 10 | `adapter/outbound/` | 10656 | 0 | 42 (0) | native-rust + app-replay | in_progress (Hysteria 2 TCP and UDP outbounds with plain QUIC, Salamander, Gecko and port hopping verified. Hysteria 1 single-port outbounds verified across four UDP carriers. ShadowTLS v1/v2/v3 for Trojan, Snell, Shadowsocks and VMess, JLS for Shadowsocks, Trojan, Snell and VMess, Restls for Shadowsocks, Trojan, Snell and VMess, TLSMirror for VMess, six ShadowsocksR protocol modes over TCP and UDP with plain obfs plus HTTP Simple, HTTP POST, Random Head and TLS ticket coverage, TCP DIRECT/HTTP/SOCKS5/SS-AEAD/SS2022/SS-none/Snell-v1/v2/v3/v4/v5/v6/Trojan/VLESS/VMess, UDP DIRECT/SOCKS5/SS-AEAD/SS2022/SS-none/Snell-v3/v4/v5/v6/Trojan/VLESS/VMess, TCP/UDP WireGuard for single and multiple peers and a named upstream, TCP and UDP reject actions, named reject/direct, SS UDP-over-TCP, VLESS and VMess XUDP/packetaddr, dialer-proxy, REMATCH, Linux outbound Fast Open and sing-mux H2Mux, SMUX v1 and YAMux with TCP Brutal negotiation verified. Remaining WireGuard options are tracked in HANDOFF.md. TCP Brutal rate enforcement on a supporting kernel pending.) |
| 10 | `listener/http/` | 452 | 27 | 5 (0) | native-rust + app-replay | done (CONNECT, Basic auth, framed HTTP forwarding, connection reuse, TLS origins and Upgrade verified) |
| 10 | `listener/socks/` | 286 | 49 | 6 (0) | native-rust + app-replay | in_progress (SOCKS TCP, UDP association and shared sessions verified, including named listeners with local authentication, TLS, route overrides and reload. Password method selection matches mihomo with configured users.) |
| 11 | `adapter/` | 517 | 33 | 5 (0) | native-rust + app-replay | done (ProxyAdapter trait, ProxyInfo JSON, DelayStore, url_test_delay in mahoro-outbound::adapter) |
| 11 | `component/updater/` | 925 | 17 | 11 (7) | native-rust + app-replay | in_progress (External UI updates, manual and scheduled geodata updates, Linux core replacement and restart verified. Windows and macOS core installation pending.) |
| 11 | `listener/mixed/` | 143 | 64 | 2 (0) | native-rust + app-replay | done (default and named HTTP/SOCKS4/SOCKS5 dispatch, same-port SOCKS5 UDP and TLS dispatch verified) |
| 12 | `adapter/provider/` | 3601 | 0 | 8 (1) | native-rust + app-replay | in_progress (verified inline, file and HTTP sources, common share links, override expressions, static and dynamic health checks, provider API, TCP dialer-proxy and SOCKS5 UDP provider snapshots; remaining schemes and outbound transports pending) |
| 13 | `adapter/outboundgroup/` | 1237 | 0 | 6 (0) | native-rust + app-replay | done (Selector, URLTest, Fallback and LoadBalance with TCP/UDP delegation, GLOBAL, provider membership, health and selection, L3 detection and nested rule inspection) |
| 13 | `listener/inbound/` | 2628 | 0 | 22 (0) | native-rust + app-replay | in_progress (named tunnel, HTTP, SOCKS, Mixed and classic Shadowsocks bindings, credentials and route overrides verified. TLS with client authentication, HTTP and Mixed ECH, Shadowsocks simple-obfs and named REDIR verified on Linux. Snell named TCP and UDP, ShadowTLS, JLS, Restls, multi-port binding and reload verified.) |
| 14 | `listener/` | 784 | 18 | 20 (2) | cgo-eligible | in_progress (named tunnel, HTTP, SOCKS, Mixed and Linux REDIR/TPROXY listener lifecycle verified) |
| 16 | `hub/executor/` | 461 | 36 | 6 (0) | native-rust + app-replay | in_progress (RawConfig, TCP inbounds and live reload verified; provider lifecycle and other listeners pending) |
| 17 | `hub/route/` | 1922 | 0 | 4 (0) | native-rust + app-replay | in_progress (Wave 2E REST/WS, WebSocket handshake errors and version negotiation, DNS text and service binding queries including binary ALPN, TLS client authentication, default server certificates, certificate rotation, SIGHUP rebinding, rule and proxy providers, external DoH, restart, core upgrade, UI and geodata routes verified. Android CMFA embedded route restrictions verified. Server ECH verified on Linux with `controller-ech`. Native Windows pipe verification and default-backend ECH pending.) |
| 18 | `hub/` | 88 | 75 | 9 (0) | native-rust + app-replay | in_progress (standalone startup, CLI overrides and SIGHUP controller recreation verified. Full service lifecycle pending.) |
| 19 | `main.go` | 226 | 42 | 0 (0) | native-rust + app-replay | in_progress (Rust daemon, named-pipe flags and subcommands wired. Legacy CLI replay differences remain.) |

### Phase 3：透明代理、跨平台 TUN、协议服务端入站与 BSD/嵌入式（38 units, 16785 LOC）

| Wave | Unit | LOC | Readiness | Exports (Bridgeable) | Mode | State |
| ---: | --- | ---: | ---: | --- | --- | --- |
| 0 | `component/memory/` | 1285 | 15 | 8 (2) | cgo-eligible | open |
| 0 | `component/power/` | 85 | 75 | 2 (0) | native-rust + app-replay | open |
| 0 | `transport/anytls/pipe/` | 205 | 50 | 2 (1) | cgo-eligible | open |
| 0 | `transport/anytls/skiplist/` | 683 | 0 | 6 (0) | native-rust + app-replay | done (BTreeMap backs the only caller, the AnyTLS idle pool; selection by creation sequence and ordered expiry match pinned Go) |
| 0 | `transport/hysteria/congestion/` | 190 | 52 | 1 (0) | native-rust + app-replay | done (Hysteria Brutal matches 12 pinned Go checkpoints for congestion windows, pacing deadlines and loss compensation. Verified negotiated controller activation on authenticated native TCP and UDP loopback sessions.) |
| 0 | `transport/hysteria/obfs/` | 52 | 65 | 2 (0) | native-rust + app-replay | done (Native XPlus and dummy codecs. XPlus carries TLS QUIC streams and datagrams over IPv4 and IPv6 against the pinned Go UDP wrapper.) |
| 0 | `transport/hysteria/pmtud_fix/` | 8 | 100 | 0 (0) | native-rust + app-replay | done (Native outbound honors the explicit disable option and the same OS defaults as the pinned Go build tags. Seven platform mappings matched.) |
| 0 | `transport/hysteria/utils/` | 43 | 85 | 2 (1) | cgo-eligible | open |
| 1 | `transport/hysteria/conns/udp/` | 352 | 29 | 2 (0) | native-rust + app-replay | done (Single-port and hopping UDP verified with the pinned Go QUIC peer. Hopping keeps TCP and UDP associations across source and destination port changes, including IPv6 XPlus and a SOCKS5 UDP relay. Tests cover late replies and skipped binds.) |
| 1 | `transport/ssr/tools/` | 86 | 66 | 5 (4) | cgo gate + native callers | done (MD5/SHA-1 and full HMAC outputs match 241/241 recorded Go cases. XorShift128Plus matches 72 seeded Go vectors, with five additional random append checks. Native SSR uses the shared Rust implementation directly.) |
| 2 | `transport/anytls/util/` | 77 | 81 | 3 (0) | native-rust + app-replay | open |
| 2 | `transport/hysteria/conns/wechat/` | 84 | 67 | 1 (0) | native-rust + app-replay | done (Native 13-byte header and shared wrapping sequence. QUIC streams and datagrams interoperated with the pinned Go packet socket over IPv4 and IPv6, with dummy and XPlus obfuscation.) |
| 2 | `transport/ssr/obfs/` | 702 | 17 | 1 (0) | native-rust + app-replay | done (All six registered modes verified on native SSR outbound. HTTP covers percent-encoded initial bytes and custom hosts and headers. Random Head covers the CRC32 trailer and queued writes. TLS ticket auth and fastauth cover authenticated handshake flights, stable client IDs, SNI and ticket layout, fragmented records, Auth Chain overhead, TCP half-close and native UDP.) |
| 3 | `transport/anytls/padding/` | 84 | 74 | 2 (0) | native-rust + app-replay | done (26 byte-exact Go cases and bidirectional session negotiation; updated scheme applies to subsequent authentication and records) |
| 4 | `transport/anytls/session/` | 798 | 0 | 3 (0) | native-rust + app-replay | done (native authenticated client and server sessions, bidirectional 128 KiB transfers, multiple streams, dial-report errors, heartbeat replies, session-wide SYNACK deadline replacement and cancellation at the ACK header, idle reuse and expiry, and daemon inbound and outbound interoperability with pinned Go) |
| 5 | `transport/hysteria/conns/faketcp/` | 590 | 0 | 5 (0) | native-rust + app-replay | open |
| 5 | `transport/snell/` | 2101 | 0 | 19 (2) | native-rust + app-replay | done (v1–v6 TCP, v2/v4/v5/v6 reuse and v3/v4/v5/v6 UDP verified with live mihomo in both directions. HTTP/TLS obfs verified through v5. All three v6 modes verified, including byte-exact Go profile vectors. Inbound request parsing, Ping/Pong, client ID and UDP reply framing covered.) |
| 6 | `transport/hysteria/transport/` | 77 | 70 | 0 (0) | native-rust + app-replay | in_progress (Native Hysteria outbounds verified over plain UDP, XPlus UDP and both WeChat modes, including port hopping and SOCKS5 UDP routing. FakeTCP pending.) |
| 6 | `transport/ssr/protocol/` | 1005 | 0 | 1 (0) | native-rust + app-replay | done (All six protocol modes verified over TCP and UDP with plain obfuscation. Origin covers all ten stream ciphers and none/dummy. Auth SHA1 v4, Auth AES128 MD5/SHA1 and Auth Chain A/B each passed four live checks against the pinned-Go peer.) |
| 7 | `listener/redir/` | 246 | 22 | 1 (0) | native-rust + app-replay | in_progress (Linux named and top-level TCP REDIR verified with real IPv4 and IPv6 netfilter redirects; top-level UDP uses the native TPROXY listener; BSD platforms pending) |
| 7 | `listener/tproxy/` | 616 | 7 | 4 (1) | native-rust + app-replay | in_progress (Linux named and top-level TCP/UDP verified for both address families; IPv4 automatic iptables, policy routing, DNS redirects, reload and cleanup verified; Android runtime verification pending) |
| 7 | `transport/hysteria/core/` | 752 | 0 | 9 (0) | native-rust + app-replay | done (v3 authentication, TCP requests, UDP associations, Fast Open, fragmentation and Brutal selection verified against the pinned Go peer. Standalone Mahoro and Front Door verify pooled session reuse and reconnect, plus routed TCP and UDP.) |
| 7 | `transport/shadowtls/` | 1240 | 0 | 6 (0) | native-rust + app-replay | in_progress (v1/v2/v3 Trojan, Snell, Shadowsocks and VMess clients and servers verified in both directions. v3 verified with authenticated records, TLS fallback, alerts, mutual TLS and HelloRetryRequest. Native browser fingerprints and integration with other protocols pending.) |
| 8 | `listener/reality/` | 102 | 58 | 0 (0) | native-rust + app-replay | open |
| 8 | `listener/sing/` | 395 | 0 | 8 (0) | native-rust + app-replay | in_progress (Trojan and named Shadowsocks sing-mux SMUX, H2Mux and YAMux, TCP and both UDP framing modes, padding, YAMux keepalive, TCP Brutal negotiation, UDP-over-TCP v1/v2, V2Fly packetaddr and VMess Mux verified.) |
| 9 | `transport/anytls/` | 89 | 61 | 1 (0) | native-rust + app-replay | done (native client authentication, target framing and lifecycle verified over TCP and UDP-over-TCP v2, with TLS, mTLS, ECH, ShadowTLS v1–v3, JLS and Restls TLS 1.2/1.3. Standard TLS, ShadowTLS v2/v3 and JLS cover all 18 pinned fingerprint options. ShadowTLS v3 randomized initial and retried hellos match 32 seeds each, including cookies and rejection of the retried session ID echo. Restls covers all pinned profiles and TLS 1.2 ticket renewal. Daemon interoperability covers reuse, expiry, dialer-proxy and no Front Door fallback.) |
| 10 | `listener/hysteria2_realm/` | 749 | 0 | 2 (1) | native-rust + app-replay | done (Named Realm rendezvous, connection events and replies, limits, expiry, HTTP/TLS/mTLS/ECH, shared ports and reload verified with the pinned Go endpoints and native Front Door) |
| 10 | `listener/shadowtls/` | 69 | 74 | 2 (0) | native-rust + app-replay | in_progress (v1/v2/v3 Trojan, Snell, Shadowsocks and VMess listeners verified, including v3 exact SNI routing, TLS fallback and Snell and Shadowsocks user-based routing. Trojan wildcard SNI verified. Other listener integrations pending.) |
| 10 | `listener/sing_hysteria2/` | 273 | 28 | 1 (0) | native-rust + app-replay | in_progress (Native named TCP and UDP listeners verified with the pinned Go client, including H3 authentication, Salamander, Gecko, TLS client certificates, identity file rotation, routing metadata, user reload and file and HTTP(S) reverse-proxy masquerade. Realm endpoint STUN and UDP punching verified with pinned sing-quic. Server ECH and Realm endpoint integration pending.) |
| 10 | `listener/sing_tun/` | 1044 | 0 | 2 (1) | cgo-eligible | open |
| 10 | `listener/tuic/` | 206 | 40 | 1 (0) | native-rust + app-replay | open |
| 11 | `listener/anytls/` | 234 | 34 | 1 (0) | native-rust + app-replay | done (named users and rule metadata, padding negotiation, TCP and legacy/v2 UDP-over-TCP, credential reload, and eleven carrier/routing cases each for pinned Go, the native daemon and Front Door) |
| 11 | `listener/shadowsocks/` | 295 | 43 | 4 (1) | cgo-eligible | in_progress (Named and global legacy stream, embedded AEAD and DUMMY listeners verified. Source-based UDP routing and reply updates across listener ports verified. Global `ss-config` lifecycle and status verified. Named ShadowTLS, JLS, Restls and sing-mux verified for legacy streams.) |
| 11 | `listener/sing_vless/` | 571 | 0 | 2 (0) | native-rust + app-replay | in_progress (named plaintext and TLS, UUID and mapped credentials, TCP half-close, fixed UDP, packetaddr, Mux.Cool/XUDP, sing-mux and credential reload verified. gRPC over cleartext HTTP/2, TLS and Linux ECH verified. WebSocket and HTTPUpgrade with early data and Linux ECH coexist with gRPC. Vision and additional transports pending.) |
| 11 | `listener/sing_vmess/` | 334 | 24 | 3 (1) | native-rust + app-replay | in_progress (named AEAD and legacy alterId on the same listener over plaintext and TLS, all four payload modes, timestamp and replay checks, fixed UDP, packetaddr, XUDP and credential reload verified. gRPC over h2c, TLS and Linux ECH verified, including multiplexed TCP and UDP and service path reload. WebSocket and HTTPUpgrade coexist with gRPC over plaintext and TLS, including ECH, early data and path reload. HTTP without an upgrade header differs. Top-level vmess-config verified for multiple addresses, both handshakes, exact controller status, PATCH and reload. JLS and Restls verified over TCP, WebSocket, HTTPUpgrade and gRPC, with distinct inner and outer credentials, rate-limited JLS fallback and inbound Restls TLS 1.2 resumption. ShadowTLS v1/v2/v3 verified on the same four carriers, including mTLS and SNI-selected fallback. mKCP verified over UDP with plaintext and TLS, SOCKS5 dialer-proxy and same-port credential reload. Mekya verified over h2c, TLS HTTP/1.1 and HTTP/2, including HTTP diagnostics and same-port credential reload. TLSMirror verified on TCP, WebSocket, HTTPUpgrade, gRPC, mKCP and Mekya, including routed cover forwarding and key reload. Additional transports pending.) |
| 11 | `listener/snell/` | 402 | 33 | 1 (0) | native-rust + app-replay | done (Named TCP, UDP, simple-obfs, ShadowTLS v1/v2/v3, JLS with authenticated user routing, Restls over TLS 1.2 and 1.3, multi-port rollback and configuration reload verified.) |
| 11 | `listener/trojan/` | 359 | 32 | 1 (0) | native-rust + app-replay | in_progress (Named TCP/UDP authentication, TLS/mTLS, routing, UDP renewal and idle expiry, credential reload, WebSocket, HTTPUpgrade, gRPC, smux v1, Trojan-SS, ShadowTLS v1/v2/v3, sing-mux SMUX, H2Mux and YAMux with padding, YAMux keepalive, TCP Brutal negotiation, UDP-over-TCP v1/v2, packetaddr and VMess Mux verified. Named Restls over TCP, WebSocket, HTTPUpgrade and gRPC verified, including TLS 1.2 resumption and fallback. Named JLS over TCP, WebSocket, HTTPUpgrade and gRPC verified, including distinct outer and Trojan credentials and rate-limited TLS fallback. Inactive ShadowTLS and REALITY configurations verified. TCP Brutal on a supporting kernel and enabled REALITY pending.) |
| 12 | `listener/sing_shadowsocks/` | 302 | 16 | 2 (0) | native-rust + app-replay | in_progress (Ten classic AEAD methods, plaintext none and all six Shadowsocks 2022 methods verified over TCP and UDP. AES-GCM and AES-CCM identity headers, replay protection, and UDP session roaming across client and listener ports verified. Legacy stream ciphers, embedded AEAD aliases, simple-obfs HTTP and TLS, and named ShadowTLS, JLS and Restls verified. Named sing-mux TCP/UDP, padding and TCP Brutal negotiation verified. KCP pending.) |

### Phase 4：前沿长尾协议、重型 VPN 生态与 Android / CMFA（25 units, 24083 LOC）

| Wave | Unit | LOC | Readiness | Exports (Bridgeable) | Mode | State |
| ---: | --- | ---: | ---: | --- | --- | --- |
| 0 | `android_tz.go` | 12 | 93 | 0 (0) | native-rust + app-replay | done (Startup Bionic offset, fractional and out-of-range offsets, CLI and age timestamps, and controller REST/WS timestamps verified against pinned Mihomo on Android API 37. Standalone and Front Door each passed 10/10.) |
| 0 | `transport/mkcp/` | 1409 | 0 | 2 (0) | native-rust + app-replay | done (17 pinned Go wire vectors and 14 bidirectional stream cases with 128 KiB full duplex, loss and reordering. VMess inbound and outbound support UDP-only listeners, both network aliases, plaintext and TLS, SOCKS5 dialer-proxy and credential reload. Both default and ECH builds passed 136 live checks with the pinned Go binary, standalone Mahoro and Front Door.) |
| 1 | `transport/openvpn/` | 4589 | 0 | 27 (9) | cgo-eligible | open |
| 1 | `transport/sudoku/crypto/` | 481 | 15 | 6 (0) | native-rust + app-replay | open |
| 1 | `transport/sudoku/multiplex/` | 686 | 10 | 2 (0) | native-rust + app-replay | open |
| 1 | `transport/sudoku/obfs/sudoku/` | 1330 | 0 | 9 (2) | cgo-eligible | open |
| 2 | `transport/kcptun/` | 408 | 11 | 3 (0) | native-rust + app-replay | open |
| 2 | `transport/masque/` | 568 | 0 | 5 (0) | native-rust + app-replay | open |
| 6 | `component/easytier/` | 651 | 22 | 11 (5) | cgo-eligible | open |
| 7 | `listener/mieru/` | 109 | 62 | 1 (0) | native-rust + app-replay | open |
| 7 | `transport/jls/` | 642 | 0 | 6 (0) | native-rust + app-replay | in_progress (TLS 1.3 client and server verified over Snell, Trojan, VMess, VLESS and Shadowsocks with live mihomo. Authenticated user, credential rejection, routed fallback and fallback rate limit verified. AnyTLS browser profiles cover authenticated serialized hellos, explicit ALPN, HTTP/1.1 and HTTP/2 fallback, and the HelloRetryRequest restriction. Browser profiles verified for Snell v3 and v6, Trojan, VMess and VLESS over TCP, WebSocket, HTTPUpgrade and gRPC, VMess and VLESS over HTTP/1.1 and HTTP/2, and Shadowsocks TCP and UDP-over-TCP v1/v2. VLESS XHTTP, Vision and Encryption combinations and QUIC integrations remain pending.) |
| 7 | `transport/mekya/` | 971 | 0 | 2 (0) | native-rust + app-replay | done (client polling, bounded packet bundles and streamed replies carry mKCP over HTTP/1.1 and HTTP/2. VMess outbound verified against pinned Go in 12 live checks, including ALPN, certificate pinning, h2 pooling and dialer-proxy. Named inbound verified in 20 live checks, including HTTP error bodies, rejected transport combinations, TCP/UDP and same-port credential reload.) |
| 7 | `transport/restls/` | 68 | 78 | 4 (0) | native-rust + app-replay | in_progress (TLS 1.2 and 1.3 verified in both directions with live mihomo over Snell, Trojan and Shadowsocks. TLS 1.2 server ticket resumption, TLS 1.2 client full handshakes, authenticated records, scripts and certificate pins verified. AnyTLS outbounds match the four pinned browser profiles and default Chrome selection, with TLS 1.2 ticket resumption and replacement verified. Client ticket resumption and profile integration for other transports remain pending.) |
| 7 | `transport/shadowquic/` | 1416 | 0 | 30 (2) | native-rust + app-replay | in_progress (QUIC v1/v2 JLS carrier verified both ways with pinned mihomo, including address validation Retry, version preference and a fresh JLS handshake after Version Negotiation. TCP, UDP DATAGRAM and UDP packet streams verified on native inbound and outbound, including shared connections and independent UDP associations. Connection statistics, unavailable extension responses, and inbound and outbound 0-RTT have live coverage. QUIC Brutal's window and pacing match pinned Mihomo traces. Named listeners negotiate fixed-rate Brutal on active v1/v2 sessions. QUIC v2 connections with the pinned Go peer and standard v2 peers survive 1-RTT key updates. BBR Meta v1 and v2 verified on named inbound and outbound with pinned controller traces and live QUIC v1/v2 traffic. BBR Meta v2 covers all profiles and the bbr alias. Fixed and automatic bandwidth negotiation verified in both directions, including outbound timeout and recovery. Default stream and connection receive windows grow with RTT, and explicit windows keep their configured size. Flow-control frames match 14 checkpoints from the pinned Go implementation. Concurrent long streams passed 36/36 cases each on direct and SOCKS5 paths. Explicit CUBIC and NewReno match 108 pinned sender checkpoints and pass bidirectional long-stream tests. The default JLS NewReno sender and handshake timing match 18 pinned checkpoints, with initial loss and Retry covered by connection tests. Default long streams pass 36/36 cases each on direct and SOCKS5 paths. Validated client address and port changes retain the selected congestion controller, reset RTT and MTU discovery, and requeue outstanding reliable data. Native authenticated stream migration passed 18/18 live cases, with validation rollback covered in simulation.) |
| 7 | `transport/sudoku/obfs/httpmask/` | 3832 | 0 | 9 (1) | cgo-eligible | open |
| 7 | `transport/tlsmirror/` | 2099 | 0 | 10 (2) | native-rust + app-replay | in_progress (primary-key handling, TLS record framing, directional AEAD, explicit nonces, padding and sequence watermarks verified against 168 pinned Go vectors. Live TLS 1.3 and TLS 1.2 AES-GCM carriers verified in both directions against Go, including ordinary TLS forwarding. VMess outbounds verified with pinned Go listeners. VMess named inbounds verified with Go and Rust clients. Enrollment handshake registration and HTTP/2 confirmations verified against Go. VMess enrollment routing verified end to end, including loopback rejection and key reload. Embedded HTTP/1.1 and HTTP/2 traffic generation verified against Go, including background downloads and connection readiness. Safari 16, Chrome 120 and Firefox 120 ClientHello profiles verified against pinned uTLS on TLS 1.2 and 1.3, including Chrome extension permutation, GREASE ECH, Firefox initial P-256 rejection and embedded HTTP traffic. Real ECH verified with Firefox 120 and Chrome 120, including outer extension order, Chrome padding, TCP/UDP forwarding, stale key rejection and Chrome P-256 retry rejection. Android OkHttp ClientHello and forwarding verified on TLS 1.2 AES-GCM and ChaCha20-Poly1305. The chrome preset matches Chrome 133 on TLS 1.3 with X25519MLKEM768 or X25519 and on TLS 1.2 AES-GCM. Chrome 133 real ECH and embedded HTTP traffic verified. The firefox preset matches Firefox 148 with reused X25519 shares, TLS 1.2 and 1.3, real ECH, retry handling, and embedded HTTP traffic. Zstandard-compressed certificates verified in a TLS 1.3 handshake. The safari preset matches Safari 26.3 on TLS 1.2 and TLS 1.3 X25519MLKEM768 and X25519, including P-384 retry and embedded HTTP traffic. Safari ECH is rejected before ClientHello emission. The ios preset matches iOS 14 on TLS 1.2 AES-GCM and ChaCha20-Poly1305 and on TLS 1.3 with X25519 or P-384 retry. Embedded HTTP traffic and rejection before ClientHello on ECH configurations verified. The random preset uses Mihomo's weighted process-wide selection, verified across proxy changes and TCP/UDP over TLS 1.2 and 1.3. The edge preset matches Edge 85 on TLS 1.2 AES-GCM and ChaCha20-Poly1305, TLS 1.3 X25519 and P-384 retry, and embedded HTTP traffic. Brotli certificate decompression after P-256 retry and rejection before ClientHello on ECH configurations verified. The qq preset matches QQ 11.1 on the same carriers and adds the h2 ALPS advertisement. TLS 1.3 peer ALPS negotiation verified with AWS-LC on both experimental codepoints, with the same empty client settings as pinned Go. TLS 1.2 ECDHE AES-128-CBC and AES-256-CBC with HMAC-SHA1, and AES-128-CBC with HMAC-SHA256, verified with ECDSA and RSA certificates for fingerprinted clients, including embedded HTTP and TCP/UDP against Go. TLS 1.2 ECDSA/SHA-512 handshake signatures support P-256, P-384 and P-521 certificate keys. P-521 key exchange verified with the iOS 14 fingerprint on TLS 1.2 CBC and after TLS 1.3 retry. The 360 preset matches the 360 7.5 ClientHello and its TLS 1.2 ECDHE CBC/HMAC-SHA1 carriers, including P-256, P-384 and P-521, embedded HTTP and TCP/UDP. The chrome_psk_shuffle preset matches Chrome 106 Shuffle, including GREASE, extension permutation and padding. Verified with TLS 1.2 GCM and CBC, TLS 1.3 X25519 and P-384 retry, and embedded HTTP traffic. The chrome_psk, chrome_padding_psk_shuffle and chrome_pq_psk presets match the pinned empty PSK error before any ClientHello, without a Go fallback. The chrome_pq preset matches Chrome 115 PQ, including independent X25519 and draft Kyber shares, with forced draft-group TLS 1.3 TCP/UDP parity. CBC/HMAC-SHA384 suites remain offer-only as in the pinned uTLS defaults. The randomized preset matches the seeded uTLS ClientHello in 64 normalized vectors. Process-scoped reuse verified over TLS 1.2, TLS 1.3 X25519 and P-384 retry. TLS 1.2 static RSA key transport verified on five AES-GCM/CBC suites, including explicit nonces, HTTP cover traffic and 360 without EMS. TLS 1.0 and 1.1 AES-128/256-CBC verified with ECDHE-RSA, ECDHE-ECDSA and static RSA, including embedded cover traffic and TCP/UDP on Android, iOS and 360. TLS 1.0 and 1.1 client authentication verified with RSA and P-256/P-384/P-521, including optional empty certificates and rejection of missing or untrusted credentials. P-521 client authentication verified on TLS 1.2 and 1.3. The 360 fingerprint negotiates RC4/HMAC-SHA1 on TLS 1.0 through 1.2 with static RSA, ECDHE-RSA and ECDHE-ECDSA. 3DES-CBC/HMAC-SHA1 verified on TLS 1.0 through 1.2 with static RSA on 360 and ECDHE-RSA on iOS. The implemented fingerprints have native implementations for all 25 offered suites that the pinned uTLS enables, based on the suite tables. Fingerprinted server certificate failures send bad_certificate on TLS 1.0 through 1.3, with pin, name and trust-chain rejection verified at the cover. Fatal alerts drain even when TLS 1.3 compatibility CCS is queued first.) |
| 8 | `listener/tlsmirror/` | 89 | 78 | 0 (0) | native-rust + app-replay | done (named VMess listeners with authenticated streams, routed cover destination, ordinary TLS fallback, same-port key reload and HTTP/2 enrollment interception verified against pinned Go.) |
| 8 | `transport/sudoku/` | 2314 | 0 | 40 (9) | cgo-eligible | open |
| 9 | `transport/gost/` | 483 | 14 | 2 (0) | native-rust + app-replay | open |
| 9 | `transport/trusttunnel/` | 1177 | 0 | 3 (0) | native-rust + app-replay | open |
| 10 | `listener/jls/` | 41 | 76 | 2 (0) | native-rust + app-replay | in_progress (Named Snell, Trojan and Shadowsocks listeners verified, including authenticated routing and rate-limited fallback. Other listener integrations pending.) |
| 10 | `listener/restls/` | 35 | 79 | 1 (0) | native-rust + app-replay | in_progress (Named Snell, Trojan and Shadowsocks with routed TLS and raw fallback verified. Snell and Shadowsocks fallback rate limiting verified. Other listener integrations pending.) |
| 10 | `listener/shadowquic/` | 219 | 47 | 1 (0) | native-rust + app-replay | in_progress (Named listeners accept v1 and v2 on one endpoint, carrying TCP and both UDP modes with authenticated user metadata. Pinned Go comparisons verify proxy and rule-based JLS upstream forwarding, unsupported-version probes, credential reload and 0-RTT. Fixed-rate Brutal negotiation verified with default settings and configurations that require client bandwidth. ClientHello assembly and original fallback datagram replay verified with ordered, reordered and duplicate Initial datagrams. Upstream path migration verified across two UDP port changes on one live stream, with native QUIC path validation and separate direct or SOCKS5 UDP associations. Explicit BBR Meta v1 and v2 have live coverage, including profile selection and initial window. Fixed and automatic bandwidth negotiation verified across eight listener configurations, including transitioning from Brutal to BBR on an open connection. Default stream and connection receive windows grow with RTT, and explicit windows keep their configured size. Flow-control frames match 14 checkpoints from the pinned Go implementation. Concurrent long streams passed 36/36 cases each on direct and SOCKS5 paths. Explicit CUBIC and NewReno match 108 pinned sender checkpoints and pass bidirectional long-stream tests. The default JLS NewReno sender and handshake timing match 18 pinned checkpoints, with initial loss and Retry covered by connection tests. Default long streams pass 36/36 cases each on direct and SOCKS5 paths. Validated client address and port changes retain the selected congestion controller, reset RTT and MTU discovery, and requeue outstanding reliable data. Native authenticated stream migration passed 18/18 live cases, with validation rollback covered in simulation.) |
| 10 | `listener/sudoku/` | 285 | 53 | 1 (0) | native-rust + app-replay | open |
| 10 | `listener/trusttunnel/` | 169 | 68 | 1 (0) | native-rust + app-replay | open |

## Out of Scope / Deferred Notes

- 无永久剔除功能：全部 187 个单元均已排入 Phase 1–4；重型 VPN 与冷门嵌入式裁剪通过 Cargo Features 开关控制（见 ADR-004、ADR-010）。
- 旧版 Go `bbolt` 二进制 `cache.db` 直接写入不在范围内（见 ADR-009，改用 `redb`）。

## Open Questions

- 无阻塞性未决问题（ADR-001 ~ ADR-010 已冻结）。待 Phase 0 启动后按 `rust/research/` 结论补充各专题细则 ADR。
