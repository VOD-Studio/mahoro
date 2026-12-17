> Historical plan, frozen before the workspace consolidation. See [the archive index](README.md) for the original paths and acceptance records.

# Mahoro — Mihomo Rust 全量重写终版分期实施方案

> **状态**：架构决策已全部冻结（详见 [rust/DECISIONS.md](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/DECISIONS.md)，ADR-001 ~ ADR-010），单元总表见 [rust/MAP.md](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/MAP.md)，领域术语映射见 [rust/GLOSSARY.md](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/GLOSSARY.md)。
> **对齐基线**：`https://github.com/metacubex/mihomo` `Meta` 分支 @ `0455d0d28c4526937380505153e65a843d8612e8`（`v1.19.34`，2026-11-11，857 源码文件 / 112,595 有效行 / 187 单元 / 20 波次）
> **项目定位**：完全兼容 mihomo 配置、CLI、`CLASH_*` 环境变量与 External Controller REST/WS API 的纯 Rust 代理内核，许可证 **GPL-3.0**。

---

## 一、核心决策摘要（ADR-001 ~ ADR-010）

完整 ADR 上下文与推论见 [rust/DECISIONS.md](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/DECISIONS.md)：

| ADR | 决策结论 |
| --- | --- |
| **ADR-001** | 分 6 阶段实施（Phase 0–5），每阶段验收后推进 |
| **ADR-002** | 100% 兼容 mihomo YAML（含历史拼写如 `tls.custom-certifactes`）、CLI、`CLASH_*` 环境变量、`.mrs`/Geo 数据与 External Controller REST/WS API |
| **ADR-003** | 本地 `.gitignore` 的 `reference/mihomo/` + `rust/obligations-source.toml`；纯计算单元走 cgo `bridge → record → diff → gate`，网络 I/O 与控制面在 Rust (`tokio`) 原生重塑并走 `app front-door` + `app replay` |
| **ADR-004** | 全平台分期支持：Batch 1 (Linux/macOS/Windows x64+arm64) → Batch 2 (FreeBSD + 嵌入式 ARMv7/MIPS/RISC-V/LoongArch musl) → Batch 3 (Android/CMFA) |
| **ADR-005** | 对齐 `Meta` 分支基线，许可证采用 **GPL-3.0** |
| **ADR-006** | `/version` 固定返回 `"meta": true` + `mahoro-<ver>`；`-v` 默认输出 Mahoro 标识并提供旧 GUI 兼容开关 |
| **ADR-007** | 默认 `rustls` + 可选 `utls-boring`（BoringSSL）提供真实 uTLS 指纹伪装 |
| **ADR-008** | TUN 用户态 TCP/IP 栈（`gvisor`/`mixed`）首期采用纯 Rust `smoltcp`，压测后按需补 `lwip` 备选 |
| **ADR-009** | 本地缓存采用纯 Rust `redb`（`mahoro-cache.redb`）替代 Go `bbolt` |
| **ADR-010** | 重型 VPN（WireGuard/AmneziaWG、EasyTier 原生 Rust、OpenVPN、Tailscale、ZeroTier）全部以独立可选 Cargo Feature 隔离 |
| **ADR-011** | 版本号与固定基线的 mihomo 发行标签一致（当前 `v1.19.34`），升级基线时同步修改 |

---

## 二、Workspace 分层架构与 Cargo Feature 矩阵

### 2.1 目录与 Crate 拓扑

```text
mahoro/
├── Cargo.toml                      # Workspace 根（edition 2024, resolver = "2"）
├── LICENSE                         # GPL-3.0
├── .gitignore                      # 忽略 reference/、target/
├── docs/
│   └── phased-plan.md              # 本实施方案文档
├── reference/
│   └── mihomo/                     # [不入库] 只读参考 mihomo Meta @ 0455d0d2 + 参考二进制
├── crates/
│   ├── mahoro-common/              # Metadata、常量、缓冲、并发/缓存原语、sockopt、YAML/结构解码
│   ├── mahoro-crypto/              # AEAD/SS2022、age、generator、ML-KEM、混淆基础
│   ├── mahoro-tls/                 # rustls + utls-boring + Reality + ECH + ShadowTLS/TLSMirror/JLS/Restls
│   ├── mahoro-net/                 # Dialer、网卡绑定、Routing Mark、TFO/MPTCP、NAT/Loopback、Process、Sniffer
│   ├── mahoro-dns/                 # UDP/TCP/DoT/DoH/DoQ/DoH3、FakeIP、Hosts、Nameserver 策略
│   ├── mahoro-rules/               # 21 种规则 + 逻辑规则 + Sub-rules、Trie/CIDR/Wildcard、Geo/MMDB、MRS 编解码
│   ├── mahoro-transport/           # WS/gRPC/H2/HTTPUpgrade/XHTTP/SMUX/Yamux/KCP/QUIC/拥塞控制/混淆
│   ├── mahoro-outbound/            # 30+ 出站协议、代理组、Proxy Provider、健康检查
│   ├── mahoro-inbound/             # HTTP/SOCKS/Mixed/Redir/TProxy/TUN/全量协议服务端入站
│   ├── mahoro-tun/                 # 跨平台 TUN 设备、smoltcp 用户态栈、路由/nftables/iptables/WinTun/Android FD
│   ├── mahoro-core/                # Tunnel 核心转发、统计与连接追踪、Config 加载与热重载、NTP、Geo 更新、redb 缓存
│   ├── mahoro-api/                 # External Controller（axum HTTP/TLS/Unix/NamedPipe + WS + DoH + External UI）
│   └── mahoro-cli/                 # 最终二进制（clap CLI、convert-ruleset/generate/age、信号、post-up/down）
└── rust/                           # rust-anything 迁移治理与验证控制面（lift 后收敛为测试套件）
    ├── MAP.md / DECISIONS.md / GLOSSARY.md / RULES.md / HANDOFF.md
    ├── obligations-source.toml
    ├── research/                   # 一手文档调研结论
    ├── app-cases/                  # CLI trycmd + HTTP REST API + E2E 录制用例
    ├── app/                        # Front Door（按阶段接管命令与路由，lift 后转正）
    └── units/                      # cgo 差分桥接 crate（lift 后转为纯库）
```

### 2.2 Cargo Features 与 mihomo Build Tags 映射

| mihomo Build Tag | Mahoro Cargo Feature | 默认状态 | 说明 |
| --- | --- | --- | --- |
| `with_gvisor` | `tun-userspace` | 开 | 启用 `smoltcp` 用户态 TCP/IP 栈（`tun.stack: gvisor/mixed`） |
| `cmfa` | `android-cmfa` | 关（Android 开） | Android 嵌入/回调/TUN FD 兼容层 |
| `low_memory` | `low-memory` | 关（路由器开） | 流式 geodata、压缩缓存上限 |
| `no_fake_tcp` | `proto-faketcp` | 开 | Hysteria FakeTCP |
| `no_easytier` | `proto-easytier` | 开（可裁剪） | 原生 Rust EasyTier |
| `no_tailscale` | `proto-tailscale` | 开（可裁剪） | Tailscale 出站 |
| `no_zerotier` | `proto-zerotier` | 开（可裁剪） | ZeroTier 出站 |
| *(新增)* | `utls-boring` | 桌面/移动开，冷门嵌入式关 | BoringSSL uTLS 指纹伪装 |
| *(新增)* | `proto-wireguard`, `proto-openvpn`, `proto-sudoku`, `proto-mieru` | 标准版全开，嵌入式可按需关 | 按需裁剪二进制体积 |

---

## 三、全量 187 单元分期总览（零遗漏核对）

| 阶段 | 单元数 | 参考 Go LOC | 核心交付物 | 覆盖平台 | 阶段出口指标 |
| --- | ---: | ---: | --- | --- | --- |
| **Phase 0** | 0（地基） | — | 新仓库、`reference/mihomo`、ADRs/MAP、Front Door、全外部契约录制、6 份高风险一手调研 | 本机开发验证 | `app replay` 100%（回退 100%），`obligations` 清单完整 |
| **Phase 1** | **48** | 16,153 | 基础数据结构、离线 CLI 子命令（`convert-ruleset`/`generate`/`age`/`-v`/`-t`）、Geo/MMDB/MRS、全量 21 种规则引擎、YAML 配置模型 | Linux / macOS / Windows (x64, arm64) | 离线子命令与 `-t` 零回退，纯算法单元 `gate` 全绿 |
| **Phase 2** | **76** | 55,574 | 网络底座、DNS/FakeIP、Sniffer、Tunnel、代理组/Provider、完整 External Controller REST/WS API、TLS/uTLS/ECH/Reality、12 主流协议（**生产可用 MVP**） | Linux / macOS / Windows (x64, arm64) | MetaCubeXD/Zashboard 全功能可用；12 协议 TCP/UDP/DNS 对照回归 100% |
| **Phase 3** | **38** | 16,785 | 跨平台 TUN (`smoltcp`)、Redir/TProxy、主流协议服务端入站、WireGuard/AmneziaWG/Hysteria1/SSR/Snell/SSH/ShadowTLS/AnyTLS | + FreeBSD + Linux 嵌入式（ARMv7/MIPS/RISC-V/LoongArch musl） | 全平台透明代理 E2E 通过；路由器 musl + `low-memory` 编通 |
| **Phase 4** | **25** | 24,083 | 前沿混淆协议（Sudoku/TLSMirror/TrustTunnel/ShadowQUIC/JLS/Restls/MASQUE/Mieru/GOST/KCP/mKCP/Mekya）、重型 VPN（EasyTier/OpenVPN/Tailscale/ZeroTier）、Android/CMFA | + Android (`arm64`, `armv7`, JNI/CMFA) | **187/187 单元清空**，Front Door 回退率 **0%** |
| **Phase 5** | 收敛发布 | — | `obligations --check` 清零、`rust-anything app lift` 剥离全部 Go 回退、性能优化与基准对比、`app shadow` 灰度、全平台 Release CI + `rust/cutover.sh` | 全平台 30+ 发行产物 | 纯 Rust 无 Go 依赖，0 blockers，性能 ≥ 基线目标 |
| **合计** | **187** | **112,595** | **100% mihomo 对齐** | **全平台** | — |

---

## 四、各阶段详细执行方案与验收清单

### Phase 0：地基、契约录制与一手调研

1. **建库与参考环境**：
   * `git init` 初始化 Mahoro 仓库，写入 `LICENSE` (GPL-3.0)、`.gitignore`、`Cargo.toml`（13 个 workspace crate 骨架）、`rust-toolchain.toml`、`.github/workflows/ci.yml`。
   * 克隆 `metacubex/mihomo` `Meta` 分支锁定至 `0455d0d28c4526937380505153e65a843d8612e8` 到 `reference/mihomo/`，编译 `reference/mihomo/bin/mihomo`（`CGO_ENABLED=0 go build -tags with_gvisor`）。
2. **治理配置**：
   * 创建 `rust/obligations-source.toml` 指向 `reference/mihomo/`（`lang = "go"`）。
   * 在仓库根目录执行 `.codex/bin/rust-anything obligations . --check --json`。Git 继续忽略参考目录，`.ignore` 让扫描器读取完整的固定版 Go 源码，排除本地构建、审计输出和自指链接。若只扫描 `main.go`，会遗漏其他包的导出函数和错误路径。
   * 用 `.codex/bin/rust-anything map . --check --write` 核对固定源码与桥接录制。桥接清单以仓库根目录为准，`rust/` 下的相对链接指向 `rust/units/`，使 `obligations --evidence` 能直接读取同一份用例。检出时需保留符号链接。[自动报告](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/PORT_MAP.md)只统计生成过桥接清单的单元，原生实现与应用对照见 [迁移地图](https://github.com/VOD-Studio/mahoro/blob/7796711c54f9640e0d4e442a7f6f6d138df33d8f/rust/MAP.md)。
3. **契约录制与 Front Door**：
   * 运行 `rust-anything app record` 录制 CLI（`-v`、`-t`、`-d`、`-f`、`-f -`、`-config`、`-m`、`-age-secret-key`、13 个 `CLASH_*` 环境变量、`convert-ruleset`、`generate`、`age`）与 External Controller HTTP 18 组路由；
   * 排查所有 `order`/`lines` 噪声，确认契约边界；
   * 运行 `rust-anything obligations --evidence` 补齐漏测输入；
   * 运行 `rust-anything app front-door` 生成 `rust/app` 并验证 `app replay` 100% 通过。
4. **并行启动 6 份高风险依赖一手调研（写入 `rust/research/*.md`）**：
   * `rust/research/yaml-and-structure.md`
   * `rust/research/mrs-and-geodata.md`
   * `rust/research/utls-and-reality.md`
   * `rust/research/quic-and-congestion.md`
   * `rust/research/tun-and-smoltcp.md`
   * `rust/research/vpn-protocols.md`

---

### Phase 1：基础内核、离线子命令、规则引擎与 YAML 配置（48 单元 / 16,153 LOC）

* **Wave 1A（叶子纯算法 — cgo `bridge → record → diff → gate`）**：
  `component/wildcard/`、`component/cidr/`、`component/trie/`、`component/geodata/strmatcher/`、`common/murmur3/`、`common/maphash/`、`common/orderedmap/`、`common/lru/`、`common/arc/`、`common/deque/`、`common/queue/`、`constant/features/`、`common/cmd/`、`test/util.go`。
* **Wave 1B（离线工具子命令 — `gate` + `app wire` 接管 CLI）**：
  `component/age/`、`component/generator/`。
* **Wave 1C（Geo / MMDB / MRS 规则集 — 双向字节级互通校验）**：
  `component/mmdb/`、`component/geodata/router/`、`component/geodata/`、`component/geodata/standard/`、`component/geodata/memconservative/`、`rules/provider/`（含 `convert-ruleset` 子命令）。
* **Wave 1D（全量规则引擎与配置解析 — 接管 `-t` 配置校验）**：
  `constant/`、`constant/provider/`、`constant/sniffer/`、`common/yaml/`、`common/structure/`、`common/convert/`、`common/atomic/`、`common/once/`、`common/singleflight/`、`common/singledo/`、`common/picker/`、`common/batch/`、`common/observable/`、`common/pool/`、`common/buf/`、`common/xsync/`、`common/utils/`、`common/callback/`、`context/`、`log/`、`rules/wrapper/`、`rules/bundle/`、`rules/common/`（全部 21 种规则）、`rules/logic/`、`rules/`、`config/`。

**验收门禁**：`convert-ruleset`、`generate`、`age`、`-v`、`-t` 零回退；真实 Geo/MRS 规则集双向转换与匹配 100% 一致；Linux/macOS/Windows CI 全绿。

---

### Phase 2：核心数据平面、DNS、控制面与 12 大主流协议（76 单元 / 55,574 LOC — 生产 MVP）

* **Wave 2A（网络与系统底座）**：
  `common/sockopt/`、`common/contextutils/`、`common/net/`（含 `packet`/`deadline`）、`common/httputils/`、`component/auth/`、`component/iface/`（含 `anet`）、`component/keepalive/`、`component/mptcp/`、`component/pool/`、`component/slowdown/`、`component/dialer/`、`component/proxydialer/`、`component/nat/`、`component/loopback/`、`component/ca/`、`component/http/`、`component/resource/`、`component/updater/`、`component/profile/` + `cachefile/`（`redb`）、`component/dhcp/`、`component/process/`（Linux/macOS/Windows）、`ntp/` + `ntp/ntp/`。
* **Wave 2B（DNS / FakeIP / Sniffer）**：
  `component/resolver/hosts/`、`component/resolver/`、`component/fakeip/`、`dns/`、`component/sniffer/`。
* **Wave 2C（TLS / uTLS / ECH / Reality 与主流传输层）**：
  `component/tls/`、`component/ech/`（含 `echparser`）、`transport/socks4/`、`transport/socks5/`、`transport/simple-obfs/`、`transport/v2ray-plugin/`、`transport/gun/`、`transport/shadowsocks/`（`core`/`shadowaead`/`shadowstream` + SS2022）、`transport/vmess/`、`transport/vless/`（`vision`/`encryption`/`xhttp`）、`transport/trojan/`、`transport/tuic/`（`common`/`types`/`congestion`/`congestion_v2`/`v4`/`v5`）。
* **Wave 2D（Tunnel、代理组、Provider、12 主流出站与基础入站）**：
  `tunnel/`、`tunnel/statistic/`、`adapter/`、`adapter/inbound/`、`adapter/outbound/`（`direct`/`reject`/`dns`/`rematch`/`http`/`socks5`/`shadowsocks`/`vmess`/`vless`/`trojan`/`hysteria2`/`tuic` + `reality`/`ech`/`singmux`）、`adapter/provider/`、`adapter/outboundgroup/`、`listener/auth/`、`listener/config/`、`listener/http/`、`listener/socks/`、`listener/mixed/`、`listener/tunnel/`、`listener/inner/`、`listener/inbound/`、`listener/`。
* **Wave 2E（External Controller 控制面与完整守护进程）**：
  `hub/executor/`、`hub/route/`（全部 18 组 REST/WS 路由 + HTTP/TLS/Unix/NamedPipe + External UI + DoH）、`hub/`、`main.go`。

**验收门禁**：对接 MetaCubeXD / Zashboard 全功能可用；12 个主流出站协议 × TCP/UDP/IPv6 × DNS/FakeIP × Sniffer 对照回归 100% 一致；`app replay` 全绿。

---

### Phase 3：透明代理、跨平台 TUN、协议入站与 BSD/嵌入式（38 单元 / 16,785 LOC）

* **Wave 3A（跨平台 TUN 与透明代理）**：
  `listener/sing_tun/`（`tun-rs`/`wintun` + `smoltcp` + `auto-route`/`auto-redirect`/`dns-hijack`/`nftables`/`iptables`/`strict-route`）、`listener/redir/`、`listener/tproxy/`、`component/memory/`、`component/power/`。
* **Wave 3B（主流协议服务端入站）**：
  `listener/sing/`、`listener/reality/`、`listener/shadowsocks/`、`listener/sing_shadowsocks/`、`listener/sing_vmess/`、`listener/sing_vless/`、`listener/trojan/`、`listener/tuic/`、`listener/sing_hysteria2/`、`listener/hysteria2_realm/`。
* **Wave 3C（补充常见协议 — 出站 + 入站对称）**：
  `wireguard`（含 `amneziawg`）、`transport/hysteria/`（全子包）、`transport/ssr/`（`tools`/`obfs`/`protocol`）、`transport/snell/` + `listener/snell/`、`ssh`、`transport/shadowtls/` + `listener/shadowtls/`、`transport/anytls/` + `listener/anytls/`。
* **Wave 3D（Batch 2 全平台扩展）**：
  FreeBSD (`amd64`/`arm64`) + Linux 嵌入式/OpenWrt（`armv7`/`mips`/`mipsel`/`riscv64`/`loongarch64` musl 静态构建 + `low-memory` 内存压测）。

**验收门禁**：Linux netns / macOS / Windows / FreeBSD 透明代理 E2E 全绿；全嵌入式架构交叉编译流水线绿灯。

---

### Phase 4：前沿长尾协议、重型 VPN 生态与 Android（25 单元 / 24,083 LOC）

* **Wave 4A（前沿混淆与传输协议 — 出站 + 入站对称）**：
  `transport/sudoku/` + `listener/sudoku/`、`transport/tlsmirror/` + `listener/tlsmirror/`、`transport/trusttunnel/` + `listener/trusttunnel/`、`transport/shadowquic/` + `listener/shadowquic/`、`transport/jls/` + `listener/jls/`、`transport/restls/` + `listener/restls/`、`transport/masque/`、`listener/mieru/` + `mieru` 出站、`transport/gost/`、`transport/kcptun/`、`transport/mkcp/`、`transport/mekya/`。
* **Wave 4B（重型 VPN 生态 — 独立 Cargo Feature）**：
  `component/easytier/` + `easytier` 出站（原生 Rust `easytier`）、`transport/openvpn/` + `openvpn` 出站、`tailscale` 出站、`zerotier` 出站。
* **Wave 4C（Batch 3 — Android / CMFA 全量适配）**：
  `android_tz.go`、`interface_android` / `netlink_android`、`patch_android`、`android-cmfa`（C ABI / JNI、`VpnService` TUN fd 注入、`protect` 回调、包名/UID 过滤）。

**验收门禁**：187/187 单元在 `rust/MAP.md` 中标记为 `done`，Front Door 回退率 **0%**，Android 与全平台构建产物冒烟通过。

---

### Phase 5：Lift 脱离回退、性能调优、灰度验证与正式发布

1. **Obligation Registry 清零**：真实流量开启 `RUST_ANYTHING_FALLBACK_JOURNAL`，执行 `rust-anything obligations fallbacks` 补齐用例，确保 `rust-anything obligations --check` 0 blockers。
2. **纯 Rust Lift**：执行 `rust-anything app lift` 剥离全部 Go 回退路径、kill switches 与 cgo 桥接，固化纯 `cargo test` 回归套件。
3. **性能优化与基准对标（Mahoro vs mihomo）**：零拷贝、buffer pool、`sendmmsg`/`recvmmsg`/GSO 优化，输出吞吐量、P99 延迟、RSS 内存、冷启动与二进制体积对比报告。
4. **Live Shadow 与切流交付**：控制面 `rust-anything app shadow` 旁路校验，生成 `rust/cutover.sh` 与全平台 30+ 产物 Release CI。

---

## 五、149 个外部依赖映射与风险矩阵

| 依赖域 | mihomo Go 依赖 | Rust 替代方案 | 风险 |
| --- | --- | --- | --- |
| **异步与网络** | `x/sync`, `net`, `tfo-go`, `automaxprocs` | `tokio`, `socket2`, `rayon` | 低 |
| **HTTP / WS / API** | `metacubex/http`, `metacubex/chi`, `gobwas/ws`, `uritemplate` | `axum`, `hyper` v1, `tower-http`, `tokio-tungstenite`, `reqwest` | 低 |
| **序列化与配置** | `yaml/v3`, `protobuf`, `msgpack/v5`, `jsonv2` | `serde`, `serde_yaml_ng`/`saphyr`, `prost`, `rmp-serde`, `serde_json` | 中 |
| **正则与规则** | `dlclark/regexp2`, `bart`, `netipx`, `maxminddb-golang`, `publicsuffix` | `fancy-regex`, `regex`, `ip_network_table`/`prefix-trie`, `maxminddb`, `psl` | 中 |
| **压缩与归档** | `zstd`, `snappy`, `brotli`, `lz4`, `xz`, `sevenzip`, `go-lzo` | `zstd`, `snap`, `brotli`, `lz4_flex`, `xz2`, `sevenz-rust2`, `lzokay` | 低 |
| **密码学** | `x/crypto/*`, `blake3`, `chacha`, `edwards25519`, `mlkem`, `aes-ccm`, `age` | `ring`/`aws-lc-rs`, `rustcrypto`, `blake3`, `argon2`, `ml-kem`, `age` | 中 |
| **TLS & uTLS** | `metacubex/tls`, `metacubex/utls`, `jls-tls`, `restls-client-go` | `rustls`（默认）+ `boring`（`utls-boring` feature） | **高** |
| **QUIC 与拥塞控制** | `metacubex/quic-go`, `jls-quic-go`, `sing-quic`, `connect-ip-go` | `quinn`（自定义 `Controller`）+ `h3` / `h3-quinn` | **高** |
| **TUN 与用户态栈** | `sing-tun`, `gvisor`, `mipstack`, `go-iptables`, `nftables`, `netlink` | `tun-rs`/`wintun` + `smoltcp` + `rtnetlink`/`nftnl` | **高** |
| **本地 KV 缓存** | `metacubex/bbolt` | `redb`（`mahoro-cache.redb`） | 中 |
| **重型 VPN** | `wireguard-go`/`amneziawg-go`, `easytier`, `tailscale`, `zerotier-go`, `mieru` | `boringtun`/`gotatun`, `easytier` (原生 Rust), 纯 Rust 协议子集（Feature 隔离） | **高** |
| **其他基础设施** | `miekg/dns`, `fswatch`, `ssh`, `dhcp`, `gopacket`, `weightedrand` | `hickory-proto`/`hickory-resolver`, `notify`, `russh`, `dhcproto`, `etherparse`, `rand` | 低-中 |

---

## 六、通用工程纪律（贯穿 Phase 0–5）

1. **逐单元门禁**：每个可桥接单元必须通过 `build → diff (N/N) → bench → gate`；严禁篡改 `cases.jsonl` 或私自放宽判定参数。
2. **Go → Rust 语义防线**：注意 `strings.ToLower` 逐 rune 转换、`wrapping_*` 整数溢出回绕、`nil` slice（JSON `null`）vs 空 slice（`[]`）、map 随机序与正则非 ASCII 类差异。
3. **错误处理与安全**：业务代码禁止未标注的 `unwrap()`/`expect()`/`panic!`（不可达路径须标注 `// INFALLIBLE:`）；`unsafe` 隔离在底层系统调用并标注 `// SAFETY:`。
4. **Checkpoint 机制**：每阶段结束更新 `rust/MAP.md` 与 `rust/HANDOFF.md`，汇报已完成单元、`gate` 结果、`app replay` 通过率、回退率与 `obligations --check` blocker 数量后再进入下一阶段。
