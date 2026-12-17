# Mahoro 迁移与验收记录

整单元进度 **187 / 187（100%）**，全部 187 个迁移单元均已结项并完成实机验收；Phase 5 Obligations（`ADR-015` / `ADR-016`，**0 blockers**）、性能基准与 `rust/app/` 纯 Rust Lift 均已完成（已移除全部 Go 回退路径与开关，双入口 `mahoro` / `rust/app` `mihomo` 均 100% 纯 Rust 运行）。

## 2026-12-17 Phase 5 纯 Rust Lift、工作区收敛与 AnyTLS 单包认证修复

- **Obligations 清零（0 blockers）**：用户审阅 [OBLIGATIONS-REVIEW.md](OBLIGATIONS-REVIEW.md) 并批准后，已在 [DECISIONS.md](DECISIONS.md) 与 [obligations-decisions.toml](obligations-decisions.toml) 落盘 `ADR-015`（签认 6 类扫描受限类别：`export`、`command`、`flag`、`route`、`env`、`error-path`）与 `ADR-016`（豁免 2,463 项 Go 内部义务 = 1,163 导出 + 1,300 错误路径，手工绑定 `0` 项）；`.codex/bin/rust-anything obligations . --check` 返回 **0 blockers**。
- **`rust/app/` 纯 Rust Lift**：在仓库原地完成纯 Rust 切换（移除 `rust/app/src/original.rs` 与全部 Go 回退路径、`RUST_ANYTHING_*` 开关；[rust/app/src/main.rs](app/src/main.rs) 与 [rust/app/src/units/mod.rs](app/src/units/mod.rs) 经 [wildcard.rs](app/src/units/wildcard.rs) 统一路由至 `mahoro-cli`；[rust/app/Cargo.toml](app/Cargo.toml) 清理冗余直连依赖、补齐 `unsafe_code = "deny"` 与 Release profile；[rust/app/rust-anything.json](app/rust-anything.json) 标记 `"lifted": true`；保留 [rust/app/tests/app_cases.rs](app/tests/app_cases.rs) 的 19 条 `trycmd` 用例与 `version_banner_follows_adr_006_and_011` 断言，并在 [cli.rs](app/src/cli.rs) 补充路由单测；同步兼容 9 个实机对照脚本中对旧 Front Door 0 字节回退日志文件的存在性断言）。
  - **记录 `rust-anything 5.2.0 app lift` 的两处工具限制**（本次在用户确认后采用原地等价 Lift，未修改任何录制用例，保持 `crates/` 与 `vendor/` 目录布局）：
    1. `app lift` 仅复制 `rust/{app, app-cases, units}` 至 `/tmp/rust-anything-lift-*`，不复制根目录 `crates/` 与 `vendor/`，导致 `rust/app/Cargo.toml` 的 `../../crates/mahoro-cli` 等相对路径在临时副本内无法解析；
    2. `app lift` 会无条件覆盖 `rust/app/tests/app_cases.rs` 且不跳过依赖自定义 `normalizers` 的 `version.toml`，而 `trycmd` 不执行 `rust-anything.json` 中的正则归一化器（[version.stdout](app-cases/version.stdout) 保留 Go 基线输出以配合 ADR-006/ADR-011 品牌串归一化）。
- **全量验收与门禁**：
  - 4 个桥接单元 `gate` 全部通过（**683/683 精确匹配**：`murmur3-rs` 109/109、`wildcard-rs` 272/272、`ss-core-rs` 61/61、`ssr-tools-rs` 241/241），`rust-anything map . --check` 确认 0 处原始代码漂移，已刷新 [PORT_MAP.md](PORT_MAP.md)（`rust/app/src/units/wildcard.rs` 标记为 `Rust only`）。
  - `rust-anything app replay`：独立 `target/debug/mahoro` **20/20**，纯 Rust `rust/app/target/debug/mihomo` **20/20**（[replay-report.md](app-cases/replay-report.md)）；`rust-anything app drift`：**No drift（20/20）**（[drift-report.md](app-cases/drift-report.md)）。
  - `cargo fmt --all -- --check`、`cargo fmt --manifest-path rust/app/Cargo.toml -- --check`、全工作区与 `rust/app` 严格 `cargo clippy --all-targets -- -D warnings` 全绿；`cargo test --workspace` **662 passed, 0 failed, 43 ignored**；`cargo test --manifest-path rust/app/Cargo.toml` **4 passed, 0 failed**（含 19 条 `trycmd` 用例）。
  - [version-contract.py](app-cases/version-contract.py) 与 [cli-flags-parity.py](app-cases/cli-flags-parity.py) 全绿；`rust/app/src/` 零 `original` / `RUST_ANYTHING_` / `unsafe` 引用。
- **遗留分支与 AnyTLS 收尾**：合入 `mahoro-anytls-auth-read` 改动并改用 `UDP_RECEIVE_BUFFER_SIZE` 兼容标准 16 KiB / `low-memory` 8 KiB 单包认证读取语义（`0a5537c`，`anytls-inbound-parity.py` 三入口与 `anytls-session-parity.py` 全绿），清理全部 6 个本地 worktree 与本地/远端临时分支 `codex/mahoro-native-20261214`。后续按需再补 `rust/cutover.sh` 与全平台 Release CI。

REALITY（`listener/reality/` 及出/入站 `reality-opts` / `reality-config`）已以零 `unsafe` 纯 Rust 实现完成迁移，覆盖客户端 `X25519`/`X25519MLKEM768` 浏览器指纹、主动探测回落、服务端记录长度镜像与合并填充、限速透传回落、VLESS Vision 零拷贝直通以及 VLESS/VMess/Trojan 出入站与命名 HTTP/SOCKS/Mixed 入站。VLESS Encryption（`transport/vless/encryption/`）与 VLESS Vision（`transport/vless/vision/`）已以零 `unsafe` 实现完成迁移，并接入 VLESS 出站、命名入站、`vless://` 订阅与 Linux `controller-ech` ECH。TUIC v4 和 v5 客户端、服务端传输层、出站、URI 订阅、命名入站和顶层 `tuic-server:` 已全部迁移并通过实机对照（含 `controller-ech` QUIC ECH），TUIC 拥塞控制两个单元随 ShadowQUIC 的轨迹验证一并结项。Hysteria 1 单端口、UDP 端口跳跃和 FakeTCP 已接入守护进程出站并通过实机对照。Shadowsocks 内嵌核心和传统流加密已完成，覆盖加密方法注册表、密钥派生和 TCP/UDP 线格式。ShadowsocksR 协议、混淆和公共工具单元已完成，六种协议均验证 TCP 和 UDP。AnyTLS 出站客户端单元已完成。Shadowsocks simple-obfs HTTP 和 TLS 已完成。`transport/v2ray-plugin/` 已完成，支持客户端证书文件与出站 ECH。协议嗅探已迁移，覆盖 HTTP/1.1、明文 HTTP/2、TLS 和 QUIC。代理组、固定目标隧道、规则 provider 和 `convert-ruleset` 已迁移，DoT 支持上游证书选项和连接复用。VLESS XHTTP（`transport/xhttp/`）已完成迁移，HTTP/1.1、HTTP/2 和 HTTP/3 均接入 VLESS 出站，命名入站支持 HTTP/1.1 与 HTTP/2。单元状态和剩余依赖见 [迁移地图](MAP.md)。

## 2026-12-14 原生 macOS / Windows DNS 与 Tailscale 实机结项（187 / 187 = 100%）及 Phase 5 准备

- `dns/` 单元结项，整单元进度达到 **187 / 187（100%）**：
  - 新增跨平台实机对照脚本 [native-dns-parity.py](app-cases/native-dns-parity.py)（并为 [control.go](app-cases/fixtures/tailscale/control.go) 补齐 `-ca` → `tsnet.Server.ExtraRootCAs` 与 WireGuard-only `preferred_endpoint_ip` 过滤，适配 macOS Security.framework / Windows CryptoAPI 与多网卡宿主机）。
  - 在隔离临时分支 `codex/mahoro-dns-native-20261214` 上通过 [原生 macOS ARM64 与 Windows x64 CI 验收（Run 49278235957）](https://github.com/VOD-Studio/mahoro/actions/runs/49278235957)（未触碰远端 `origin/main`，验收完成后已删除远端与本地临时分支）：
    - [macos-latest ARM64 任务（151613955371）](https://github.com/VOD-Studio/mahoro/actions/runs/49278235957/job/151613955371)：固定版 Go Mihomo、独立 Mahoro 与 Front Door 三入口全部通过 `version-contract.py --proto-tailscale`、`tailscale-private-parity.py --validate-only`、实机 `system`/`system://`/`dhcp://system` DNS（`192.168.64.1`）、实机 `dhcp://en0`（三入口均校验 2 帧 300 字节标准 DISCOVER 报文、缺失接口 500 报错与热重载）、4 组离线 Tailscale DNS/路由/WireGuard-only/明文 `http://` 对照（均无 Front Door 回退），以及 `cargo fmt`、严格 `clippy` 与全量工作区 / `proto-tailscale` 单元测试（50/50）。
    - [windows-latest x64 任务（151613955800）](https://github.com/VOD-Studio/mahoro/actions/runs/49278235957/job/151613955800)：三入口全部通过版本契约与校验、实机 `system`/`system://`/`dhcp://system` DNS（`168.63.129.16`）、含空格网卡名 `dhcp://Ethernet 3` 报错一致校验与临时别名 `Ethernet3` 实机 `dhcp://`（校验 DISCOVER 报文、缺失接口报错与重载，并在 `finally` 中完整恢复原网卡别名 `Ethernet 3`）、4 组离线 Tailscale DNS/路由/WireGuard-only/明文 `http://` 对照（均无 Front Door 回退），以及 `cargo fmt`、严格 `clippy` 与全量单元测试。
  - 实机推进中同步定位并修复 3 处真实缺陷（零 `unsafe`）：
    1. `crates/mahoro-outbound/src/outbound/tailscale.rs`：`installed_route_covers` 排除回环地址，修复启用出口节点时本地回环非覆盖网 split DNS 被错误吸入覆盖网的问题。
    2. `vendor/geiserx-ts-magicsock/src/sock.rs`：`WgOnlyPeer` 在首个入站报文确认路径前保留 `active = None` 并向全部候选端点扇出探测，修复多网卡宿主机 WireGuard-only 出口节点锁定不可达端点的问题。
    3. `crates/mahoro-dns/src/server.rs`、`crates/mahoro-dns/src/dhcp.rs`、`crates/mahoro-inbound/src/udp.rs`、`crates/mahoro-outbound/src/outbound/tailscale/underlay.rs`、`vendor/geiserx-ts-magicsock/src/{receive_batch,underlay}.rs`：在无连接 UDP 接收循环中忽略 Windows ICMP Port Unreachable 触发的 `WSAECONNRESET`（`io::ErrorKind::ConnectionReset`，`os error 10054`），修复 Windows 上单个 DNS/UDP 客户端提前关闭导致监听循环退出的真实故障。
- Phase 5 工程准备与门禁核验（未执行任何 `waive` / `attest` / `app lift`）：
  - **4 个桥接单元 gate 全部通过（683/683 精确匹配）**：`murmur3-rs`（109/109）、`wildcard-rs`（272/272）、`ss-core-rs`（61/61）、`ssr-tools-rs`（241/241）；`rust-anything map . --check` 确认 0 处原始代码漂移；`rust/app-cases/` 含 0 条 `...` 模糊通配；带 `RUST_ANYTHING_FALLBACK_JOURNAL` 的 Front Door 回放 **20/20 通过，回退率 0.0%（日志 0 字节）**。
  - **性能基准评测**：新增可复现脚本 [benchmark-vs-mihomo.py](app-cases/benchmark-vs-mihomo.py) 与完整报告 [docs/phase5-benchmark.md](../docs/phase5-benchmark.md)（Linux x86_64 Release vs 固定版 Go Mihomo：`-v` 快 3.0×、`-t` 快 2.1×、空闲 VmRSS 降 43.7%、负载后 VmRSS 降 26.2%、SOCKS5 建连 p50 降 15.9%、DNS Hosts 缓存 +7.8% QPS、未缓存 UDP 转发 +11.1% QPS、VMess AES-128-GCM 达 97.0% 吞吐）。
  - **Obligations 逐项审阅包**：只读生成 [OBLIGATIONS-REVIEW.md](OBLIGATIONS-REVIEW.md)（含全部 6 个扫描受限类别、16 个顶层子系统与全部 175 个 Go 包明细；当前 2,463 项未覆盖 = 1,163 导出 + 1,300 错误路径，0 豁免、0 签认），供用户审阅确认后再决定是否签认/豁免并执行 `rust-anything app lift`。

## 2026-12-14 Tailscale 全量底层承载、WireGuard-only 直连与 `adapter/outbound/` 结项

- `adapter/outbound/` 单元结项（整单元进度升至 **186 / 187 = 99.5%**）：通过补丁化 vendor 8 个 `geiserx-*` Tailscale 子 crate（均附 `MAHORO-PROVENANCE.md` 与 `[patch.crates-io]`），在 `proto-tailscale` 完整打通 Mahoro 底层拨号、套接字与信任库钩子（`TailscaleUnderlay`）：
  - 支持默认 `https://controlplane.tailscale.com` 及任意 `https://` / 明文 `http://` 控制面 URL、默认 `state-dir`（`"tailscale"`，仍受 `SafePath` 保护）、可选 `hostname` 与持久化重启时省略 `auth-key`。
  - Tailscale 控制面、DERP、netcheck、magicsock UDP 以及非覆盖网 split/DoH DNS 全面复用 Mahoro 底层拨号链（`dialer-proxy` TCP+UDP、`routing-mark`、`interface-name`、`tfo`、`mptcp`、`ip-version`、`tun.enable`、`tls.custom-certifactes`、`proxy-server-nameserver`）；热重载保留 Tailscale 实例时同步刷新 `TailscaleUnderlay` 上下文，并在全局 `tls.custom-certifactes`/`routing-mark`/`interface-name` 变化时重建设备。
  - 在 `vendor/geiserx-ts-magicsock` 与 `vendor/geiserx-ts-runtime` 中实现 `IsWireGuardOnly` 无 DISCO / 无 DERP 的纯 WireGuard 直连 UDP 对端传输（4 项 magicsock 单元测试与 2 项 runtime 单元测试全部通过）。
- 自包含离线实机对照：
  - [Tailscale 底层承载对照](app-cases/tailscale-underlay-parity.py) 通过 **17/17**（Front Door 回退日志为空）：覆盖主机名 `control-url` + `tls.custom-certifactes`（清空 `SSL_CERT_FILE` / `TS_RS_EXTRA_CA_PEM`）+ `proxy-server-nameserver`（三入口 3/3）、明文 `http://` 控制面 + 自定义 CA HTTPS DERP（三入口 3/3）、`dialer-proxy: DIRECT` + 非覆盖网 split DNS（三入口 3/3）、`dialer-proxy: SOCKS5` 全量 TCP/UDP + 非覆盖网 split DNS（独立版与 Front Door 2/2；固定版 Go Mihomo 因 `SystemPacketListener` 传入空 `netip.AddrPort{}` 导致 `Socks5.ResolveUDP("")` 报 `Rebind IPv4 failed`）、Linux `routing-mark` + `interface-name` + `tfo` + `mptcp` + `tun.enable`（三入口 3/3）、省略 `state-dir`/`hostname` 首次注册与省略 `auth-key` 的持久化重启（三入口 3/3）。
  - 升级后的 [Tailscale 路由/出口节点对照](app-cases/tailscale-routes-parity.py) 在三入口通过 **24/24**（Front Door 回退日志为空），含 Network 3 `wg-exit` 无 DISCO/无 DERP 纯 WireGuard 出口节点实测 TCP 与 UDP 回显。
  - [Front Door 策略对照](app-cases/tailscale-front-policy.py)（36 项 opt-in 原生拒绝、39 项默认构建惰性回退、3 项原生放行）与 [私有 Tailscale 校验](app-cases/tailscale-private-parity.py) `--validate-only`（双 Rust 入口均接受 19 组有效配置、拒绝 4 组无效配置）全部通过。
- `dns/` 单元测试与 Linux 实机复核：为 `crates/mahoro-dns/src/dhcp.rs` 补充 4 项 Discover/Offer 线格式与选项解析单元测试，为 `crates/mahoro-dns/src/system.rs` 提取 `parse_resolv_conf` 并补充单元测试（`cargo test -p mahoro-dns -- dhcp system` 10/10 通过），并在固定版 Go、独立 Mahoro 与 Front Door 上复核通过 [DHCP 实机对照](app-cases/dns-dhcp-parity.py)；`dns/` 的非 Linux `dhcp://`、非 Linux/Android `system` DNS 及非 Linux Tailscale DNS 实机运行仍如实保留待原生 macOS/Windows 运行器验收。
- 全量检查与 Phase 5 边界：`cargo fmt --all -- --check`、四组严格 `cargo clippy -- -D warnings`（工作区与 `rust/app` 的默认及 `--features proto-tailscale`）、`cargo test --workspace`（**661 passed, 0 failed, 43 ignored**）、`cargo test -p mahoro-outbound --features proto-tailscale`（**50 passed, 0 failed**）、[版本契约](app-cases/version-contract.py)（默认与 `--proto-tailscale`）、[配置诊断对照](app-cases/config-diagnostics-parity.py)（默认与 `--proto-tailscale` 各 430/430）及独立版 / Front Door 应用回放（20/20，回退 0.0%）全部通过。`rust-anything obligations . --check` 仍报 **2,463** 项未覆盖（1,163 导出 + 1,300 错误路径）及 **6** 个待确认类别（0 豁免、0 签认），未进入 Phase 5 `app lift`。

## 2026-12-14 Tailscale 临时节点、子网路由、出口节点与出口 DNS

- 可选 `proto-tailscale` 私有 Headscale 配置项扩展完成（`97202ba`）：接入 `ephemeral`、`accept-routes`（IPv4/IPv6 子网路由与最长前缀匹配）、`exit-node`（支持 IPv4/IPv6、主机名/FQDN 与 `auto:*` 自动选举及 netmap 监听）、`exit-node-allow-lan-access`，以及出口节点与子网 DNS 转发。底层 `vendor/geiserx-ts-control` 保留 DoH 解析器的 `UseWithExitNode` 与 `FallbackResolvers` 标记；`split_dns.rs` 按固定版 Go `ipnlocal` 语义选择 peerAPI DoH、`UseWithExitNode` 覆盖、空分流路由权威 NXDOMAIN、`ExitNodeDNSResolvers` 与 `FallbackResolvers`，并按已安装路由决定经由覆盖网转发子网/出口 DNS。原有非私网 `control-url` 及底层拨号/套接字钩子（`dialer-proxy`、`routing-mark`、`interface-name`、`tfo`、`mptcp`、自定义 CA）的原生拒绝边界保持不变。
- 自包含离线实机对照：新增纯 Go 离线控制面/DERP/STUN/对端测试固件 [control.go](app-cases/fixtures/tailscale/control.go)（直接基于只读 `reference/mihomo` 依赖构建，不依赖外部 `headscale`）与 [实机脚本](app-cases/tailscale-routes-parity.py)，在固定版 Go Mihomo、独立 Mahoro 与 Front Door 上通过 **24/24**（8 组场景 × 3 入口，Front Door 回退日志为空），覆盖 `ephemeral` 注册标记、`accept-routes` 关闭与开启（IPv4/IPv6 子网 TCP/UDP、子网 DNS、域名拨号与外网失败关闭）、`exit-node` 按 IP/FQDN/`auto:any` 选择及 `exit-node-allow-lan-access`、未接受子网时公共网段经出口 `/0` 路由与接受子网时的 LPM 分流、非出口对端失败关闭、peerAPI DoH + `UseWithExitNode` + 空分流 NXDOMAIN、非 peerAPI 出口节点的 `FallbackResolvers` + 出口转发，以及 WireGuard-only 出口节点的 `ExitNodeDNSResolvers` DNS 解析（`geiserx_tailscale` v0.63.0 传输层仍需 DISCO/DERP，不含无 DISCO 纯 WireGuard 数据面）。
- 配置与构建验证：[私有 Tailscale 校验](app-cases/tailscale-private-parity.py) `--validate-only`（双 Rust 入口均接受 6 组私网配置、拒绝 9 组不支持配置）、[配置诊断对照](app-cases/config-diagnostics-parity.py) 430/430、`cargo test -p mahoro-outbound --features proto-tailscale`（48 passed）、`vendor/geiserx-ts-control` `dns` 单元测试（27 passed）、`cargo clippy`（工作区与 `rust/app` 默认与 `--features proto-tailscale` 均零告警）、[版本契约](app-cases/version-contract.py)（默认与 `--proto-tailscale` 均通过）、`cargo test --workspace`（**656 passed, 0 failed, 43 ignored**）以及独立版 / Front Door 应用回放（20/20，回退 0.0%）均通过。

## 2026-12-14 ZeroTier 出站与 FakeIP 回退过滤

- 可选 `proto-zerotier` 出站（`type: zerotier`）已完成纯 Rust 接入（`e3d9428`、`c821ec1`），使用 `zerotier-rs` 节点、传输、TCP fallback、多路径 bonding 与 `mips`/`gvisor` IP 链路，并确保配置重载时等待退出的 ZeroTier worker 完成底层套接字关闭与状态保存后再启动新实例。
- ZeroTier 协议与配置对照：[协议与轨迹对照](app-cases/zerotier-protocol-parity.py)通过 52 项 Rust 测试（27 单元 + 10 参考 + 15 轨迹）与 38 项固定版 Go 轨迹测试；[IP 链路轨迹对照](app-cases/zerotier-iplink-parity.py)通过 183 条轨迹记录；`cargo test -p mahoro-outbound --features proto-zerotier` 通过 44 项（含 13 项 ZeroTier 单元测试）；[配置对照](app-cases/zerotier-config-parity.py)在固定版 Go、独立 Mahoro 与 Front Door 上通过 100/100 组配置且无状态目录写入、无 Front Door 回退；[配置诊断对照](app-cases/config-diagnostics-parity.py) 430/430 通过；[版本契约](app-cases/version-contract.py) `--proto-zerotier` 通过。
- ZeroTier 实机对照：[实机脚本](app-cases/zerotier-parity.py)在固定版 Go、独立 Mahoro 与 Front Door 上通过 **18/18**（6 组场景 × 3 入口，Front Door 回退日志为空），覆盖双栈 IPv4/IPv6、`mips`/`gvisor`、`encrypted-hello`/`low-bandwidth`、`dialer-proxy: DIRECT` 与真实 SOCKS5 UDP 承载、`tcp-fallback-mode: force` 经 SOCKS5 TCP 中继（`-relay-only=true`）、自动生成 PoW `identity.secret` 持久化、越界路由 `198.51.100.9` 拒绝、原生构建固定 `primary-port` 的在线 `PUT /configs` 热重载以及三入口同端口同状态目录重启。
- FakeIP 列表模式回退域名服务器过滤（`4204fbb`）：`dns.fake-ip-filter-mode` 为 `blacklist`/`whitelist` 时，非 IP 的 `dns.fallback` 服务器地址会自动加入 FakeIP 过滤列表（跳过纯 IP 与 `rule` 模式），无效条目按固定版 Go `config.parseDNS` 输出 `skip fallback nameserver in fake-ip filter: ...` 告警。33 组边界 fallback URL 在三入口 `-t` 输出逐字一致，[FakeIP 过滤对照](app-cases/fakeip-filter-parity.py)（三入口无 Front Door 回退）与 [DNS 回退对照](app-cases/dns-fallback-parity.py) 全部通过。
- 默认工作区全量验证：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo clippy --manifest-path rust/app/Cargo.toml --all-targets -- -D warnings`、`cargo test --workspace`（**656 passed, 0 failed, 43 ignored**）、[版本契约](app-cases/version-contract.py) 与独立版 / Front Door 应用回放（20/20，回退 0.0%）均通过。`rust-anything obligations . --check` 仍报 **2,463** 项未覆盖与 **6** 个待确认类别（0 豁免、0 签认），尚未进入 Phase 5 `app lift`。

## 2026-12-14 单独运行的工作区测试

Linux 下从仓库根目录运行 `python3 -B rust/app-cases/workspace-ignored-parity.py`。脚本用固定版只读依赖构建互通对端，在独立网络命名空间配置测试接口，离线列出并串行运行默认工作区的所有忽略测试，检查实际通过数与清单长度一致。需要 Go、Cargo、`unshare`、`ip` 和测试用的防火墙命令。本轮常规测试通过 650 项，另行运行的 43 项全部通过。

## 2026-12-14 监听器和配置重载

- [原生 macOS 和 Windows](https://github.com/VOD-Studio/mahoro/actions/runs/49226043312) 与隔离的 Linux 都验证了固定版、独立版和 Front Door。每个入口通过 [121 项顶层监听检查](app-cases/top-listener-replacement-parity.py)、[17 类命名监听器各 15 项生命周期检查及 16 次端口交接](app-cases/named-listener-replacement-parity.py)，并通过 [全局 Shadowsocks TCP、UDP、PATCH 和重载](app-cases/shadowsocks-global-parity.py)。
- Linux 以套接字表和直接连接两种方式重复上述验证。另用[阻塞订阅源](app-cases/config-reload-forwarding-parity.py)检查重载期间的连接。已建立的 TCP 保持，新 TCP 暂时关闭，UDP 暂停应答，释放订阅后恢复。固定版 `listener/inbound` 通过 94 项测试，包含 V2Ray v5.51.2 互通。
- 新增 [631 项订阅配置](app-cases/provider-options-parity.py)及 [430 项配置诊断](app-cases/config-diagnostics-parity.py)对照。Linux 上比较了配置测试的输出顺序与错误信息，并验证了 483 次订阅配置重载失败后旧规则继续生效。独立版和 Front Door 历史回放分别通过 20/20，四项桥接检查通过，无回退。

## 2026-12-14 真实 TUN 与系统集成

- [原生 Windows Wintun](https://github.com/VOD-Studio/mahoro/actions/runs/49224245275/job/151432724034) 在一次性运行器上校验了压缩包、DLL 和签名。固定版、独立 Rust 与 Front Door 各完成两轮临时网卡创建、TCP 和 UDP 本地通信与清理。[测试](app-cases/tun-windows-parity.py)检查了 GUID、LUID、MTU 和专用地址路由。三次收尾检查均确认原网卡清单、默认路由和系统 DNS 未变。[ADR-014](DECISIONS.md#adr-014-windows-tun-使用旁置的-wintun-库)记录了用户批准的旁置 DLL 方式。仓库不分发驱动。
- [原生 Windows 路由监视](https://github.com/VOD-Studio/mahoro/actions/runs/49218318332/job/151413838914)通过 7 项对照。旧版 Windows 的 DNS 回退在 Wine 私有注册表中验证，共 14 项通过。未在运行器上改写默认路由、系统 DNS 或全局过滤策略。
- [macOS 临时解析器](https://github.com/VOD-Studio/mahoro/actions/runs/49218318332/job/151413838593)用隔离的动态存储键验证注册和释放，未改动系统主解析器。另见下方的原生 utun 测试。FreeBSD 虚拟机验证了 4 项不支持的描述符处理。
- [TUN 与 SOCKS5 共享 UDP 会话](app-cases/tun-udp-associations-parity.py)通过 24 项检查，涵盖 MTU 变化和描述符替换。
- 本轮独立版和 Front Door 分别通过 419 个配置用例和 20 个历史应用回放，未触发回退。四个自动桥接单元都通过 gate。单元表与 `rust-anything obligations` 分开统计，当前检查仍列出 2,463 项待举证及 6 类待确认。

## 2026-12-14 核心更新与电源通知

- 用户已逐项批准 [ADR-012](DECISIONS.md#adr-012-保留四项已经确认的故障处理差异) 中的 macOS 更新、Windows 电源订阅、OpenBSD 内存读数和 Kcptun 无效参数处理。保留这四处 Rust 行为。
- [Windows 原生更新测试](https://github.com/VOD-Studio/mahoro/actions/runs/49206048625/job/151374553831)使用临时本地发布源。固定版、独立 Rust 和 Front Door 均通过 ZIP 安装、强制更新、备份与重启。[macOS 上的两条 Rust 路径](https://github.com/VOD-Studio/mahoro/actions/runs/49211876876/job/151393228653)也验证了安装与备份摘要以及控制器恢复。
- [电源通知对照](app-cases/power-subscription-parity_test.go)记录了固定版将零错误值当作失败的情况。Rust 在原生 Windows 完成真实注册和注销，以模拟回调核对三个通知及释放后的行为，未触发运行器休眠。

## 2026-12-14 TCP 预读与 UDP 会话

- [TCP 预读和关闭](app-cases/tcp-prefetch-lifetime-parity.py)在固定版、独立 Rust 和 Front Door 各验证 39 条回环连接。覆盖 SOCKS4、SOCKS5 和 HTTP CONNECT，在 200 毫秒预读窗口两侧写入，检查 0 至 131,071 字节、双向半关闭、重置、重载与控制器删除连接。
- [TLS 监听器切换](app-cases/tls-listener-lifetime-parity.py)验证 REALITY 拒绝切换后才完成的认证，保留已认证和普通 TLS 连接。TLSMirror 关闭旧连接及其上游。
- [UDP 地址与端口](app-cases/udp-destination-parity.py)验证同一会话换端口时保留解析结果，响应携带实际端口，删除后新会话使用更新的 hosts。[数字地址与 FakeIP](app-cases/fakeip-numeric-parity.py)覆盖 SOCKS 域名字段中的 IPv4、IPv6、映射地址和双栈租约回查。三入口均已实测。

## 2026-12-14 监听器选项与系统路由

- [命名监听器替换](app-cases/named-listener-replacement-parity.py)的 Linux `--transparent` 模式覆盖 19 种配置，每种检查 12 个生命周期状态。固定版、独立版和 Front Door 还通过了 16 组 SOCKS 与固定目标隧道的端口交接。Hysteria 2 Realm 另验证 21 组启动诊断、注册、心跳和 20 组 TCP 与 UDP 互通。
- [UDP 端口复用](app-cases/proxy-udp-reuse-parity.py)验证启动、移除和重绑。命名和全局 Shadowsocks、TrustTunnel、Hysteria 2、TUIC、ShadowQUIC 共 9 个套接字允许复用，Tunnel、mKCP 和 Mieru 保持独占。
- [macOS 原生任务](https://github.com/VOD-Studio/mahoro/actions/runs/49214459271/job/151401541446)的三入口通过了 [utun 手动配置、继承和自动路由](app-cases/tun-darwin-parity.py)，自动路由仅使用测试地址范围。两个 Rust 入口还通过了可选 Tailscale 配置验证，未在 macOS 上加入真实私网。

## 2026-12-14 数据报、超时与配置重载

- [VPN 数据报对照](app-cases/vpn-udp-parity.py)在隔离网络中覆盖 OpenVPN 的 MIP 和 gVisor、TCP 和 UDP 承载，以及私有 Tailscale 的 IPv4 和 IPv6。固定版、独立版和 Front Door 分别在标准和低内存构建上各通过 613 组，共 3,678 组。Tailscale 按需扩容，修复了 IPv4 负载超过 1,472 字节时的分片丢失。IPv6 的 Tailscale 对端仅验证至 1,232 字节。
- 同一脚本的 `--deadline` 模式实测每个入口 10 条路径各 3 次到期，90 次均在 60.02 至 60.17 秒之间。上下行都能独立续期，续期时在途的应答仍能到达，超时后原客户端套接字可重新建联。
- [监听端口替换](app-cases/top-listener-replacement-parity.py)覆盖启动、强制 PUT、PATCH 及 IPv4 和 IPv6 端口状态，每个入口通过 117 项。[配置诊断](app-cases/config-diagnostics-parity.py)按标准输入、文件、Base64 和控制器 PUT 对照 141 组，包含 28 种代理缺失字段的错误、重复键、别名和整数边界。三入口结果一致，Front Door 在这些输入上无回退。

## 2026-12-14 透明代理与虚拟网卡

- [原生 macOS 平台任务](https://github.com/VOD-Studio/mahoro/actions/runs/49209458563/job/151385481997)中，固定版、独立版和 Front Door 各通过 [3 组 PF 转发与旧监听关闭](app-cases/darwin-redir-parity.py)、[新建及继承 utun](app-cases/tun-darwin-parity.py)、80 组 UDP 边界、32 组进程路由。工作区测试、格式和严格 Clippy 通过。先前出现过一次空 UDP 数据报超时，已安排移除临时追踪后的重复验收。核心更新由单独任务验收。
- [透明监听器平台测试](app-cases/transparent-platform-parity_test.go)也已在原生 Windows 验证。Android API 37 的[路由与重定向对照](app-cases/tun-android-parity.py)覆盖 33 项，包括动态系统 VPN、应用包和 UID、仅 OUTPUT 链的重定向及清理。测试运行于临时隔离网络，未触发实际非 root 授权弹窗。

## 2026-12-14 进程、控制面、内存与 OpenVPN

- [原生 Windows 与 macOS 对照](https://github.com/VOD-Studio/mahoro/actions/runs/49206048625)中，固定 Go、独立版和 Front Door 各通过 [Windows 34 组](app-cases/process-routing-windows-parity.py)、[macOS 32 组](app-cases/process-routing-bsd-parity.py)进程路由。FreeBSD 15.1 各通过 30 组。Windows 的[命名管道](app-cases/controller-pipe-parity.py)覆盖 REST、WebSocket、访问控制、命令行覆盖与重载关闭。该轮其他失败项单独跟踪。
- 两个平台的[原生内存采样](app-cases/controller-memory-parity.py)均返回有效值。隔离的 OpenBSD 8.0 amd64 虚拟机上，Rust 的 32 MiB 分配变化测试和 12 项网络测试通过。固定版的 `TestMemoryInfo` 用旧的 `KERN_PROC=14` 查询返回 `not a directory`，Rust 使用该系统当前的选择值 66，保留有效采样。
- [OpenVPN gVisor](app-cases/openvpn-gvisor-parity.py) 用 TCP 和 UDP 两种外层承载，三入口合计通过 66 组 MTU 边界与 18 组双栈测试，含 4,220 字节 UDP 数据的分片重组。MIP 另通过 84 组测试。可选的 Tailscale 适配器平台覆盖继续单列。
- Android API 37 的[系统 DNS 更新与刷新](app-cases/android-dns-parity.py)在独立回环网络中由固定 CMFA、C 接口及 Java JNI 验证，覆盖 IPv4 切至 IPv6、缓存保留与清除、UDP 截断转 TCP 和连接池重建。

## 2026-12-14 共享监听、重载和规则校验

- VMess、VLESS 和 Trojan 命名监听器已结项。固定版、独立版和 Front Door 分别通过 22 个监听器的 [594 项 HTTP/1 请求检查](app-cases/named-http1-request-parity.py)、[880 项 HTTP/1.1 与 HTTP/2 应答检查](app-cases/named-http-fallback-parity.py)、[62 项等待与保活检查](app-cases/named-http-preselection-parity.py)和 [14 组 Gun HTTP/2 帧顺序检查](app-cases/gun-h2-response-parity.py)。[共享 Gun](app-cases/gun-http1-shared-parity.py)在固定版连接固定版时出现过一次 EOF，随后三轮三入口均通过。单个请求头的字段数受 Rust HeaderMap 容量限制，超过 24,576 行的请求未验证。
- [规则检查](app-cases/rule-validation-parity.py)覆盖主规则、子规则、目标和表达式错误优先级，三入口各通过 55 组标准输入及控制器重载、10 条实际 TCP 路由。域名和进程正则默认忽略大小写，表达式内可单独关闭。订阅过滤和重命名保留原有默认值，[30 组对照](app-cases/override-expr-parity.py)通过。
- [低内存版 UDP 窗口](app-cases/udp-receive-window-parity.py)、[订阅并发](app-cases/provider-loading-parity.py)和[版本](app-cases/version-contract.py)在 Linux amd64 和 QEMU 用户态的 ARMv7、MIPS32 大小端、RISC-V 64、LoongArch64 上通过。各架构使用相同目标的固定 Go 与两条 Rust 入口，UDP 窗口为 8,192 字节。代理源和规则源的并发上限依次为 8、5、1、1、5、5。
- Linux 上用独立构建和本地发布源验证了[强制更新、备份与重启](app-cases/controller-core-upgrade-parity.py)。测试构建的更新地址仅指向临时回环服务，不可用作发行程序。

## 2026-12-14 平台、订阅与嵌入式验收

- [架构并发](app-cases/provider-loading-parity.py)使用 8 个代理源和 8 个规则源逐个释放请求，再确认 TCP 经第 8 个节点转发。固定 Go、独立版和 Front Door 在 amd64、ARMv7、MIPS32 小端分别测得 8、5、1 个并发。后两者使用 QEMU 用户态运行真正的 musl 静态程序。MIPS32 用 rust-src 构建标准库并开启扩展 GOT，计数器并发测试通过。amd64 和 MIPS32 的低内存构建各通过三入口 80 项 [UDP 边界](app-cases/udp-receive-window-parity.py)。Front Door 已支持与 CLI 相同的 `--no-default-features --features low-memory` 组合。
- [订阅](app-cases/proxy-subscription-parity.py) 60/60，代理 provider 81/81，覆盖表达式 30/30，来源类型 6/6。两条 Rust 路径均无回退。已核对 URI、V2RayN、XHTTP、重命名顺序、用量数值、重试与缓存。非法间隔不会触发固定版的计时器崩溃。
- [Mieru](app-cases/mieru-profile-parity.py) 的类型、范围和报错顺序对照两条 Rust 路径各 381/381。Linux、Windows 程序在 Wine 上及 Android 模拟器验证了 TCP 配置、UDP、密钥轮换、端口重载与空闲关闭。过期会话的旧数据在固定版上可能收到确认包，Rust 返回关闭。按会话已移除和旧流量不能继续转发验收。
- [Android 透明监听](app-cases/android-transparent-parity.py)在独立模拟器的网络命名空间验证 TPROXY 双栈与 REDIR IPv4。该内核不支持 IPv6 NAT，IPv6 REDIR 在 Linux 单独验证。[Android TUN](app-cases/tun-android-parity.py)实测外部文件描述符、启动、动态开启、双栈 TCP 和 UDP。FreeBSD 15.1 在隔离虚拟机实测 PF 重定向，固定版与 Rust 均接受连接后因无法取回原始目的地址而关闭。
- 仅授权向 `VOD-Studio/mahoro` 的独立测试分支 `codex/mahoro-native-20261214` 推送验收代码并运行 CI。未变更远端主分支，未创建 PR、发版或部署。[首轮原生 CI](https://github.com/VOD-Studio/mahoro/actions/runs/49202422086)中 macOS 的透明监听、工作区测试及 Clippy 通过。原生对照仍在核查。20 条历史回放之外发现的 `-t` 报错与回退正在单独修复，不能由历史回退率推断全部配置已脱离 Go。

## 2026-12-14 传输层与监听器验收

- [迁移地图](MAP.md)按完整单元计数。四个独立桥接单元的 gate 合计 683/683。按仓库根目录重录后 683 条记录逐字节一致，覆盖清单直接匹配 9 个导出项。[自动报告](PORT_MAP.md)仅识别带桥接清单的实现。独立程序及 Front Door [回放](app-cases/replay-report.md)均为 20/20，后者回退 0/20。按 [ADR-003](DECISIONS.md)核对完整的固定版 Go 树，`rust-anything obligations . --check` 仍报 1,163 个导出项、1,300 条错误路径和 6 个待确认类别。历史回放未覆盖这些项目，未做豁免或人工签认。
- 默认 TLS 服务端支持 ECH，控制器、HTTP/SOCKS/Mixed、AnyTLS、VMess、Trojan、VLESS、TUIC、Hysteria 2 和 TrustTunnel 已与固定版互通。默认和 `controller-ech` 构建均验证 QUIC ECH。支持早期数据的 QUIC 监听器使用 rustls。Hysteria 2 有一次固定版对自身的证书更新时序失败，在独立网络命名空间重跑三入口均通过。
- 修复 tokio-rustls 写入背压下的重复提交。VMess mKCP 的 [双栈选择](app-cases/vmess-mkcp-address-parity.py)三入口各 6/6。`vmess-inbound-parity.py --mkcp --legacy` 及增加 `--ech` 两组均 136/136。命名 HTTP 的协议选择和保活超时三入口各 62/62，HTTP/1 Gun 与 WebSocket 共用入口仍在核查。
- [内核速率](app-cases/sing-mux-kernel-brutal-parity.py)在仅回环的 Linux 虚拟机验证，使用 tcp-brutal v2.0.2，宿主未加载模块。三入口各通过 14 项 Trojan、10 项 VLESS，H2Mux、SMUX 和 YAMux 的 21 组实际速率均与协商值一致。
- TrustTunnel 的 [并发与早期数据](app-cases/trusttunnel-quic-streams-parity.py)覆盖同时保持 1,025 条 CONNECT、首包认证、0-RTT、mTLS、ECH 恢复、空闲关闭及移除监听时的连接排空。Kcptun 的 KCP、SMUX、Snappy 共 108 项测试通过。非法参数存在明确差异。若数据分片数加上向上取二次幂的冗余分片数超过 65,536，Go 可能因索引越界退出，Rust 保留原始分片并跳过无法生成的冗余。负的 SMUX 保活值、负连接数和非零但截断为零的连接数在首次使用时报错，避免 Go 的 panic。
- Mieru Linux 验证 30 组 TCP 流量配置、20 组 [UDP 会话](app-cases/mieru-packet-parity.py)、丢包恢复、乱序、重复、换端口、重载及空闲回收。下一步核对 Windows、Android 与 BSD 运行时，继续订阅格式、监听分派、TUN 与 DNS 验收。构建与最终切换条件见 [分期计划](../docs/phased-plan.md)。

## 70% 迁移里程碑

此里程碑记录于 **144/187（77.0%）**。[迁移地图](MAP.md)

- `transport/vmess/` 已结项。VMess、VLESS 和 Trojan 的普通 TLS 承载原生支持浏览器 `client-fingerprint`，TCP、WebSocket、HTTPUpgrade、gRPC 和 ECH 均按 uTLS 预设发送 ClientHello。WebSocket 和 HTTPUpgrade 只通告 HTTP/1.1，ECH 内层只携带 uTLS 标准 Go 握手的字段。VMess 和 VLESS 的 HTTP/2 与 HTTP/1.1 承载另核对 ClientHello。固定版 Mihomo、独立 Mahoro 和 Front Door 各 **286** 组用例，其中 **171** 组完成 TCP 和 UDP 转发，Front Door 回退日志为空。HTTP 和 SOCKS5 出站与参考版一致，使用不带指纹的标准 TLS。[普通 TLS 指纹对照](app-cases/tls-fingerprint-parity.py) · [gRPC 指纹对照](app-cases/gun-fingerprint-parity.py)

- `transport/shadowtls/` 已结项。v2 和 v3 的浏览器 `client-fingerprint` 在 Trojan、VMess、VLESS 的 TCP 和 WebSocket 承载及 Shadowsocks、Snell 插件上与固定版 ClientHello 一致，独立 Mahoro 和 Front Door 各 **96/96**，gRPC 另由 gRPC 指纹对照覆盖，回退日志为空。VLESS ShadowTLS 已支持 gRPC 以外的承载。VLESS 普通 XHTTP 支持 ShadowTLS v1、v2、v3。独立版和 Front Door 各通过 176 项认证 TCP/UDP、64 组握手及 12 项 HTTP/3 拒绝对照。[XHTTP ShadowTLS 回放](app-cases/vless-shadowtls-xhttp-parity.py)VLESS Restls 已接入普通 TCP、HTTP、H2、WebSocket、HTTPUpgrade、gRPC 和 XHTTP。[ShadowTLS 指纹对照](app-cases/shadowtls-fingerprint-parity.py)

- `common/once/` 已结项。进程级 `random` 指纹只选取一次，固定版、独立版和 Front Door 各 **12/12** 个进程在四种承载和强制重载后保持同一预设。[随机指纹对照](app-cases/random-fingerprint-parity.py)

- CLI 启动入口已结项。固定版、独立版与 Front Door 的根参数、Base64 原始字节偏移、空文件和路径错误、起始配置生成、age 密钥校验顺序以及标准输入和 SIGHUP 对照通过。损坏的 Bech32 age 密钥仍有底层错误措辞差异。[CLI 对照](app-cases/cli-flags-parity.py) · [版本契约](app-cases/version-contract.py)

- 缓冲池已结项。TCP/UDP 转发和 DNS 读取使用受限容量的原生缓冲池。固定版分配器的普通与低内存测试通过，三种二进制均通过 132 KB TCP 双向转发、跨缓冲分档的 UDP 报文和 DNS 连续查询对照。[转发对照](app-cases/tunnel-inbound-parity.py) · [DNS 对照](app-cases/dns-listener-parity.py)

- 连接和 DNS 请求上下文已结项。实测分别关闭两条活跃 TCP 连接时的 UUID 隔离、UDP 会话关闭后重新建立，以及同一 TCP 流上 Hosts、FakeIP 和原始 DNS 响应各自的查询 ID。[控制面对照](app-cases/controller-parity.py) · [DNS 监听对照](app-cases/dns-listener-parity.py) · [SOCKS UDP 对照](app-cases/socks-udp-parity.py)

- 入站适配层已结项。HTTP CONNECT、SOCKS5 TCP/UDP 元数据、来源网段鉴权和命名路由覆盖均通过。隔离 Linux 网络中还核对了监听套接字的 `SO_MARK`、TFO、MPTCP 和重绑定。[地址对照](app-cases/inbound-address-parity.py) · [监听选项对照](app-cases/inbound-socket-parity.py)

- Hub 启动和 SIGHUP 分发已结项。三种二进制均通过 TCP、TLS、Unix socket、面板和鉴权覆盖、部分端口绑定失败后恢复，以及启动和退出钩子对照。[控制器重载对照](app-cases/controller-sighup-parity.py) · [生命周期对照](app-cases/lifecycle-command-parity.py)

- Gun 已结项。固定版、独立版和 Front Door 通过帧长度读取、HTTP/2 对端流上限、并发连接、PING、TCP 和 UDP 对照，Front Door 回退日志为空。[Gun 对照](app-cases/proxy-grpc-parity.py)

- DNS 两种策略映射均已接入有序解析。YAML 别名、字面合并键、重复项、JSON 重复项和重载已通过固定版、独立版与 Front Door 对照，回退日志为空。[DNS 策略对照](app-cases/dns-policy-parity.py) · [代理服务器 DNS 对照](app-cases/proxy-server-dns-parity.py)

- DoT 连接队列验证了最近使用连接优先复用、最旧连接淘汰、失效重拨和重载。固定版 Mihomo、独立 Mahoro 和 Front Door 均通过，Front Door 回退日志为空。[DoT 实机对照](app-cases/dns-dot-parity.py)
- HTTP 传输工具保留实际承载地址，并区分 HTTP/1.1 活跃请求的自然结束与 HTTP/2、HTTP/3 的主动关闭。资源请求验证了请求头、重定向、证书选择、握手超时和经隧道的 INNER 路由。Realm 在 IPv6 和双栈场景出现过间歇连接重置，分场景复测通过。[承载对照](app-cases/http-transport-parity.py) · [资源 HTTP 对照](app-cases/resource-http-parity.py) · [INNER 对照](app-cases/inner-http-parity.py)
- 控制面连接统计核对精确的关闭 ID、本地时区以及空闲和活跃连接生命周期。独立 Mahoro 和 Front Door 各通过 **134/134**。TCP 代理拨号 **11/11**，SOCKS5 UDP 的内外层计数和 WireGuard 经命名代理的 IPv4、IPv6 流量也通过。[控制面对照](app-cases/controller-parity.py) · [代理拨号对照](app-cases/dialer-proxy-parity.py)
- HTTP CONNECT 出站发送默认请求头并应用 `headers` 覆盖，按固定版顺序处理代理认证。固定版、独立 Mahoro 和 Front Door 各通过 6 项流量和 27 项配置对照。Rust 在拨号前拒绝非法请求头名称或值。[HTTP 出站对照](app-cases/http-outbound-headers-parity.py)
- HTTP CONNECT 出站完整读取代理应答头后交接隧道流，并保留随应答抵达的首批数据。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过四项双向流量与四项状态诊断对照，覆盖 10 KiB 应答头、分段结束符和 HTTP/1.0。[HTTP 出站应答对照](app-cases/http-outbound-replies-parity.py)
- VLESS 命名入站已通过 Restls 的 5 种承载和 ShadowTLS 的 15 种承载组合，包含 TCP、UDP、TLS 回落、凭据和路由元数据。固定版、独立版和 Front Door 均通过。[Restls 对照](app-cases/trojan-restls-parity.py) · [ShadowTLS 对照](app-cases/vmess-shadowtls-parity.py)
- 资源 provider 的共享缓存、文件监听、归档回落和定时与手动刷新已结项。JLS 命名入站补齐 VLESS 和 Shadowsocks 对照，覆盖认证路由、回落与限速，JLS 监听单元已结项。[资源 provider 对照](app-cases/resource-provider-parity.py) · [Shadowsocks JLS 对照](app-cases/shadowsocks-jls-parity.py)
- FreeBSD 15.1 的 TCP、UDP 进程归属由固定版、独立版和 Front Door 各通过 **30/30**。原生 RSS 采集在 Linux 控制面各通过 **5/5**，FreeBSD 进程探针 **3/3**，Windows 在 Wine 中返回有效采样。macOS 完成交叉 Clippy，原生运行待验。[BSD 对照](app-cases/process-routing-bsd-parity.py) · [RSS 对照](app-cases/controller-memory-parity.py)
- SOCKS 的 TCP 保活、不受支持的命令、ECH/mTLS 和证书轮换实测通过。显式空凭据表允许只声明密码方法的客户端完成 SOCKS5 握手，并保留用户名。顶层和命名 SOCKS、Mixed 共四种 UDP 监听器已在 Linux 核对地址与端口复用。探针分别启用 `SO_REUSEADDR` 和 `SO_REUSEPORT` 均能共享端口，未启用复用的绑定仍会被拒绝。固定版、独立版和 Front Door 均通过，Front Door 回退日志为空。[SOCKS 对照](app-cases/named-socks-parity.py) · [UDP 复用对照](app-cases/socks-udp-reuse-parity.py)
- VMess、VLESS 和 Trojan 命名入站的 WebSocket 路由匹配后，缺少 `Upgrade`、非 WebSocket 协议值及大小写变体仍可返回 `101` 并转接到 WebSocket 分帧。只有小写 `websocket` 搭配空密钥才进入原始 HTTPUpgrade 流。对照覆盖 24 字节密钥字段的填补与截断、头部早期数据和已读取帧的顺序，以及普通 WebSocket、HTTPUpgrade 和同端口 gRPC。[VMess 对照](app-cases/vmess-inbound-parity.py) · [Trojan 和 VLESS 对照](app-cases/trojan-websocket-inbound-parity.py)
- VMess、VLESS 和 Trojan 的 gRPC 连接也会按 WebSocket 路由处理普通 HTTP/2 请求。实测覆盖匹配请求的 `200`、握手响应头和错误正文、HEAD 的空正文、带 `Allow` 的 `405`、未知路径的 `404`、补末尾斜杠和规范化路径的 `307`，包含查询串的 HTML 转义。[同端口对照](app-cases/trojan-websocket-inbound-parity.py)
- 命名 VMess 只配置 `client-auth-cert` 时会自动要求并验证客户端证书。TLS 1.2 和 1.3 各测试了受信证书、未受信证书和未提供证书，固定版、独立版和 Front Door 各通过 **6/6**。[VMess 对照](app-cases/vmess-inbound-parity.py)
- `component/power` 已接入 Rust 的 Windows 电源事件订阅，释放订阅时注销 Win32 注册。参考版在 Wine 中把成功注册报告为 `Success.` 错误，Rust 按 Win32 返回码判断成功。Linux 返回参考版的“不支持”诊断。Windows MSVC 严格 Clippy 通过，GNU 构建在 Wine 中验证了注册、三个模拟回调和注销后通知丢弃。Windows 原生 CI 已验证注册、模拟回调和注销，真实睡眠唤醒待验。[Windows CI](https://github.com/VOD-Studio/mahoro/actions/runs/48771591064/job/149936822486)
- `common/batch` 已完成 Rust 迁移，保留可选并发上限、首个错误、键控结果、父级取消和排队任务完成。固定版 Go 的三组测试与 Rust 的三组场景均通过，Rust 另外核对了重复键与结果快照。

## 60% 迁移里程碑

本轮完成 **16** 个整单元，从 **98/187** 增至 **114/187（61.0%）**。工作区严格 Clippy 通过，测试 **327 通过、35 忽略**。控制面实机对照 **123/123**，Front Door 历史回放 **20/20**，Go 回退 **0/20**。全量切换仍有六类义务待人工签核。[迁移地图](MAP.md) · [回放报告](app-cases/replay-report.md)。

- AnyTLS 的设置与填充解析共用字节映射，SYNACK 超时和空闲清理沿用参考定时行为。固定版 Go 的映射向量 **10/10**，原生 AnyTLS 单元测试 **7/7**，Go 与 Rust 会话双向互通。见 [AnyTLS 实机对照](app-cases/anytls-session-parity.py)。
- 代理 provider 的健康检查合并并发请求，复用一秒内完成的结果。固定版 Go 生命周期对照 **6/6**，Front Door 的 provider 实机对照 **70/70**。见 [并发对照](app-cases/singledo-parity.py)。
- 原生命令执行按顺序捕获标准输出和标准错误。启动前脚本失败会终止守护进程，退出后脚本失败会记录错误。固定版 Go 命令对照 **12/12**，三个二进制的生命周期用例各 **3/3**，Front Door 无回退。见 [命令与钩子对照](app-cases/lifecycle-command-parity.py)。
- DHCPv4 查询通过网络命名空间实机对照，覆盖 Discover 字节、共用客户端端口、异常与分割选项、备用接口路由、无硬件地址和重载。固定版 Mihomo 与 Front Door 均通过扩展矩阵，Front Door 无回退。见 [DHCP 实机对照](app-cases/dns-dhcp-parity.py)。
- DNS 上游并行请求选取第一个有效应答，取消其余请求。全部失败时报告第一个错误。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **6/6**。见 [DNS 上游选择对照](app-cases/dns-picker-parity.py)。
- 代理延迟历史支持并发写入、独立的探测 URL 和按顺序淘汰。固定版 Mihomo 与独立 Mahoro 通过 **5/5** 实机用例，原生并发快照测试通过。见 [延迟历史对照](app-cases/delay-history-parity.py)。
- AnyTLS DATA 帧在接收端读完或关闭读侧后才释放承载连接。固定版 Go 和 Rust 实测部分读取阻塞、超时后恢复读取以及关闭读侧释放承载。原生会话集成测试 **6/6** 并含 Go 双向互通。见 [AnyTLS 实机对照](app-cases/anytls-session-parity.py)。
- ShadowTLS v2 的组合测试在覆盖站启用 TLS 1.3 票据时偶发首包超时，固定版 Mihomo 客户端和服务端之间也复现。AnyTLS 对照使用单独的 v2 覆盖站并关闭票据，待控制面应用配置后再发首包。三种二进制各通过两轮完整入站对照，以及 19 种 v2 浏览器配置对照。[AnyTLS 入站对照](app-cases/anytls-inbound-parity.py) · [AnyTLS 出站对照](app-cases/anytls-outbound-parity.py)
- 网卡查询复用快照，支持按名称、精确地址和最长前缀查找，并在配置重载后刷新。Linux 私有网络命名空间对照固定版 Go **32/32**。独立 Mahoro 和 Front Door 的 DHCP 与回环检查通过，Windows GNU 和 Android x86_64 严格 Clippy 通过。见 [网卡对照](app-cases/interface-parity.py)。
- 共用的 LRU 按参考实现使用秒级过期，接入粘性会话、嗅探失败记录和 TUIC 分片。FakeIP 正查与反查均刷新两个索引。固定版 Go 的 LRU 和 FakeIP 包测试通过，三种二进制各通过 **22/22** TCP 嗅探用例。见 [负载均衡对照](app-cases/load-balance-parity.py)。
- TUIC v5 分片和重组的固定版线格式用例通过。完整 TUIC 出站对照中，独立 Mahoro 通过，Front Door 有连接数差异，另一次运行在固定版 Mihomo 的 TCP 用例中遇到 EOF。见 [TUIC 出站对照](app-cases/tuic-outbound-parity.py)。
- 代理和规则 provider 共用类型名称，规则行为、格式和来源的诊断与固定版一致。配置检查和失败重载对照 **6/6**，Front Door 无回退。代理 provider **70/70**、规则 provider **33/33**、MRS **78/78**。见 [provider 类型对照](app-cases/provider-type-parity.py)。
- DNS 复用同一问题的在途查询，清空缓存后启动新一轮查询。GeoSite 和 GeoIP 在各自键内合并加载并保留成功或失败结果，数据库更新后失效。固定版 Go 并发对照 **6/6**，控制面 Geo 数据更新和 DNS 缓存实机对照通过。见 [并发对照](app-cases/fixtures/singleflight-probe.go)。
- Android 的网卡枚举支持 FORCE_ANET，并核对无地址接口和硬件地址的处理。API 37 x86_64 模拟器中默认与强制路径各通过 **33/33** 固定版 Go 对照，Linux 对照 **33/33**。见 [网卡对照](app-cases/interface-parity.py)。
- XHTTP 的每次请求在拿到自己的承载连接前保留取消信号。DoQ 查询超时时，关闭该请求使用的 QUIC 连接，后续查询重连。XHTTP 原生测试 **17/17**，固定版 Go 与独立 Mahoro 均通过 DoQ 超时重连实机对照。见 [XHTTP 对照](app-cases/xhttp-context-parity.py) 和 [DoQ 对照](app-cases/dns-quic-parity.py)。
- 控制面日志为各订阅保留独立有界队列。慢订阅保留已经排队的消息，断开时移除订阅。固定版 Go 的 observable 测试通过，Front Door 控制面对照 **123/123**。见 [控制面对照](app-cases/controller-parity.py)。
- 首次写入回调保留分散写入能力，TCP 与 UDP 在关闭底层传输前释放回环注册。固定版 Go 回调对照、Linux TCP Fast Open 实机对照及独立二进制的 **4** 组回环用例通过。见 [连接回调对照](app-cases/connection-callback-parity.py)。
- 守护进程和 Front Door 共用日志格式，输出纳秒时间戳并按环境变量控制颜色。独立二进制和 Front Door 各通过 **9/9** 固定版输出对照，EasyTier 日志等级过滤和生命周期回放通过。见 [日志输出对照](app-cases/log-output-parity.py)。

## NTP 时间同步

- 支持 `ntp:` 即时查询、分钟级轮询、三次重试、命名出站和配置重载。停用服务或替换配置会清除旧偏移。TLS 证书验证、VMess、Shadowsocks 2022 和 Simple Obfs 出站使用同步后的协议时间。系统校时由 `write-to-system` 开启，写入失败后本轮服务继续更新进程内偏移。[NTPv4 时间戳](https://www.rfc-editor.org/rfc/rfc5905#section-8)
- 固定版 Mihomo、独立 Mahoro 和 Front Door 均通过 IPv4、IPv6、主机名、命名出站跟踪、60 秒轮询及 TLS 和 Simple Obfs 时间差分。另在回环 SOCKS5 转发中观察到固定版 Mihomo 和 Mahoro 的三次尝试均以同步失败结束。Linux 系统校时覆盖权限拒绝，并通过模拟系统调用验证成功分支的参数和日志。Android x86_64、ARM64 与 Windows GNU 通过严格 Clippy。[NTP 实机对照](app-cases/ntp-parity.py)

## DNS 监听

- `dns.listen` 同时提供 UDP 和带长度帧的 TCP DNS。重载支持原地址换解析器、换端口和停用监听。
- [实机对照](app-cases/dns-listener-parity.py) 覆盖 Hosts 本地地址及域名别名、NXDOMAIN、UDP 截断、EDNS、同一 TCP 连接的连续查询、IPv4/IPv6 FakeIP 和自定义 TTL。
- [Hosts 选址实机对照](app-cases/hosts-routing-parity.py) 验证配置的域名别名在规则匹配前生效，TCP 和 UDP 会从多地址条目随机选择目标。DNS A 应答保留完整地址列表及其顺序，TCP 控制面记录实际选中的地址及 `hosts` 模式。
- `DISABLE_SYSTEM_HOSTS` 为真时，DNS 应答和出站解析跳过系统 hosts，配置中的 Hosts 仍可用。三套实现各通过 13 组私有网络和挂载命名空间对照，核对 Go 布尔值拼写、配置重载、实际 DNS 包和 SOCKS 拨号地址。[系统 Hosts 对照](app-cases/system-hosts-override-parity.py)
- `dns.listen`、`/dns/query` 和内部域名解析共享完整的上游应答缓存。[实机对照](app-cases/dns-cache-parity.py) 验证 `cache-max-size`、LRU 淘汰、TTL 递减、NXDOMAIN、ACME TXT 绕过缓存、并发查询合并、过期应答后台刷新和控制面清空。缓存命中时按本次请求生成 EDNS 应答。
- `cache-algorithm: arc` 按近期访问与重复访问动态调整缓存分配。实机对照核对了 41 步访问序列、清空缓存和过期应答后台刷新。
- [反查选路实机对照](app-cases/redir-host-parity.py) 验证 DNS 答复中的 IPv4/IPv6 地址参与后续 TCP/UDP 域名规则匹配。控制面查询与上游返回的回环地址保持参考行为。配置重载和清空应答缓存时保留反查映射，Hosts 覆盖可将报文送到实际目标并恢复原始 UDP 回包地址。
- `nameserver` 和 `nameserver-policy` 支持六种 `rcode://` 本地应答。实机核对 DNS 监听、控制面状态、策略优先级、普通上游回归和无效配置重载。
- [DNS 策略实机对照](app-cases/dns-policy-parity.py) 覆盖多域名键、连续域名匹配的优先级、按配置顺序匹配 GeoSite 与规则集、GeoSite 属性、规则 provider 热更新、错误重载与 `-t`。GeoSite 策略可在启用 DNS 回退以外的场景独立下载数据。独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。
- [`direct-nameserver` 实机对照](app-cases/direct-dns-parity.py) 覆盖 `DIRECT` 及通过选择组直连的 TCP/UDP，核对独立缓存、缓存清理、`direct-nameserver-follow-policy`、FakeIP 反查、配置重载和 `-t`。UDP 由实际选定的出站解析目的地，同一会话可继续访问不同域名。
- [`proxy-server-nameserver` 实机对照](app-cases/proxy-server-dns-parity.py) 覆盖 SOCKS5 TCP/UDP 和 Shadowsocks UDP 的代理地址解析。专用策略支持多域名、GeoSite 和动态规则集。实机验证独立缓存、控制面清空、GeoSite 下载、配置重载和 `-t`，Front Door 实机回退日志为空。
- [`respect-rules` 实机对照](app-cases/dns-routing-parity.py) 覆盖主上游及 fallback 的 UDP 选路、`nameserver-policy` 的 TCP 选路、显式 `#DIRECT` 和 `#relay` 覆盖、配置重载。代理服务器仍通过专用 DNS 解析。DoT 和 DoH 通过共用的上游拨号路径完成 TLS 握手及查询，已有回环单元用例覆盖。
- DNS 的主解析器、引导解析器、直连解析器和代理服务器解析器共用隧道的出站套接字设置。Linux 隔离网络实测普通 UDP 和截断后的 TCP 重试在私有单播上使用当前全局 `routing-mark`，回环连接使用零标记，回环 DoQ 和 DoH3 的新连接使用全局标记。普通 DNS 的 `#接口名` 使用连接式 UDP，DoQ 的 `#接口名` 使用包套接字，`#代理名` 的 UDP 沿用该节点的标记。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **22/22** 项，覆盖启动时的有符号标记、完整重载后切换标记、热态 QUIC 复用和重载后重连。[DNS 路由标记对照](app-cases/dns-routing-mark-parity.py)
- [上游截断实机对照](app-cases/dns-truncated-upstream-parity.py) 验证收到带 TC 标记的 UDP 应答后，对同一上游发起 TCP 查询。TCP 拨号重新按网络类型选路，完整答复进入缓存。覆盖引导解析、记录中途截断和 TCP 不可用时的控制面错误响应。
- [TCP 上游远端解析实机对照](app-cases/dns-remote-bootstrap-parity.py) 验证显式选择远端代理时保留原始 DNS 上游域名，由代理解析。选择组切换到 `DIRECT` 后使用 `default-nameserver` 引导。DoT 和 DoH 回环用例也验证了连接时保留域名及 TLS 校验。
- TCP DNS 上游通过最终节点的 L3 属性确定解析位置。选择组、URLTest、Fallback 和 LoadBalance 都委托到当前成员，识别过程不会推进轮询。L3 路由使用引导解析得到的 IP 再拨号，一致性哈希组会据此重新选节点。[实机对照](app-cases/dns-group-l3-parity.py) 验证嵌套组、命名直连 provider、空组回退、SOCKS5 收到域名或 IP、多地址引导和接口路由。
- [DNS 上游配置实机对照](app-cases/dns-nameserver-config-parity.py) 核对 `-t` 与重载对空 `nameserver`、空 `default-nameserver`、非 IP 引导地址、IPv4/IPv6 和系统 DNS 别名的处理。
- [DNS TLS 实机对照](app-cases/dns-tls-parity.py) 验证 DoT、DoH 通过 `tls.custom-certifactes` 信任本地证书，无效条目和有效条目并存时仍能完成握手，重载移除证书后重新拒绝连接。DoH 按 HTTP 正文边界返回，覆盖定长正文、保持连接的分块正文，以及正文不完整的错误。
- [DoT 证书选项实机对照](app-cases/dns-dot-parity.py) 覆盖单个上游的 `skip-cert-verify` 和 `name-cert-verify`。证书名称覆盖保留原 SNI，仍校验证书信任链。两项同时启用时按指定名称校验。
- DoT 每个上游最多保留 8 条空闲连接。实机核对并发借用、连接失效后的重试、DNS 交易 ID 校验、引导 DNS 不可用时继续使用现有连接，以及重载启用 `disable-reuse`。
- [加密引导实机对照](app-cases/dns-bootstrap-parity.py) 验证 `default-nameserver` 可使用 DoT 和 DoH，多个上游并行查询。主解析和直连专用解析复用引导缓存，并发查询同一引导域名时合并请求。清理主应答缓存保留引导缓存，配置重载重新建立缓存。用例同时核对 IPv6 回退、内置 `localhost` 映射和查无引导地址时的错误。
- [引导地址实机对照](app-cases/dns-bootstrap-addresses-parity.py) 核对多个 A 记录中第一个地址拒绝连接、同时返回 A 和 AAAA、UDP 截断后改走 TCP 和 TLS 校验原始域名。双栈拨号并行尝试 IPv4 和 IPv6。`tcp-concurrent` 关闭时在各地址族内顺序拨号，打开时并行尝试全部地址。实机通过占满首地址的监听队列验证了 `tcp-concurrent` 热更新。
- [上游记录类型过滤实机对照](app-cases/dns-upstream-types-parity.py) 覆盖 `disable-ipv4`、`disable-ipv6` 和 `disable-qtype-N`。禁用的查询直接返回空答复。其他查询的应答、权威和附加区段都会移除禁用类型。用例核对原始 DNS 报文、引导查询、策略路由和配置重载。
- [EDNS Client Subnet 实机对照](app-cases/dns-upstream-ecs-parity.py) 验证 `ecs` 和 `ecs-override`，包括 IPv4、IPv6 的非整字节前缀、单个 IP、保留已有子网、覆盖子网时保留其他 EDNS 选项、引导查询及配置重载。新建 OPT 记录时 Mahoro 使用 512 字节，参考进程发送 0。按 EDNS 规则两者的有效载荷上限均为 512 字节。
- [DoQ 实机对照](app-cases/dns-quic-parity.py) 验证 `quic://` 直接拨号和加密引导查询。客户端在双向 QUIC 流中发送长度帧，将 DNS ID 置零并结束写入，返回应答时恢复原 ID。回环用例还覆盖连接复用、并发流、重连、截断帧、IPv6 开关、自定义 CA、`skip-cert-verify` 和独立于 SNI 的 `name-cert-verify`。
- [DoQ 出站实机对照](app-cases/dns-quic-routing-parity.py) 通过 SOCKS5 UDP 中继验证命名代理和 `respect-rules`。同一上游地址的直连和代理连接各自维护，连续查询复用已配置的出站，拒绝规则不会建立代理会话或把查询送到上游。
- [DoH3 实机对照](app-cases/dns-http3-parity.py) 验证 `https://…#h3=true` 强制使用 HTTP/3。用例覆盖自定义路径、GET 的 DNS 查询编码、并发流复用、加密引导查询、证书校验、SOCKS5 UDP 出站、错误状态、错误交易 ID 和不完整 DNS 应答。HTTP/3-only 上游在 QUIC 协商失败时不会发出 TCP 查询。
- [`prefer-h3` 实机对照](app-cases/dns-http3-preference-parity.py) 验证并行探测 QUIC 与 TCP TLS、按上游缓存选择，以及配置重载后的重新选择。按参考进程的行为，TCP 探测不带 SNI，未配置 `skip-cert-verify` 或 `name-cert-verify` 时无法通过常规证书验证。实际查询仍按上游配置验证证书。用例覆盖引导解析、HTTP/3 专用服务器和回退到 HTTP/1.1。
- [DoH HTTP/2 实机对照](app-cases/dns-http2-parity.py) 验证 ALPN 协商、并发复用同一 TLS 连接、证书名称覆盖、引导查询和 `prefer-h3` 回退。HTTP/1.1、HTTP/2 与 HTTP/3 共用 DNS GET 编码和交易 ID 校验。
- [明文 HTTP DNS 实机对照](app-cases/dns-http-parity.py) 验证 `http://` 上游和引导解析、无路径 URL 使用 `/`、百分号编码路径、Basic 鉴权和客户端交易 ID 恢复。明文上游使用 HTTP/1.1，`prefer-h3` 与 `#h3=true` 不改变该传输。
- [DoH 重定向实机对照](app-cases/dns-http-redirect-parity.py) 覆盖 HTTP/1.1、HTTP/2 和 HTTP/3 的相对与绝对地址、Basic 鉴权继承、引导服务器重定向、缺失 Location 或 DNS 参数，以及十次请求上限。HTTP/2 可用引导解析建立到新主机的连接，HTTP/3 的新连接沿用原上游地址与 TLS 名称。
- [DHCP DNS 实机对照](app-cases/dns-dhcp-parity.py) 在两个隔离的 Linux 网络命名空间验证 `dhcp://<接口名>`。解析器从匹配的 Offer 提取 DNS 地址，并发查询多个服务器。用例覆盖忽略无关 Offer、复用发现结果、接口地址变化、UDP 截断后的 TCP 重试、无 DNS 选项、接口不存在和配置重载。其他平台的 DHCP 收发仍待实机验证。
- [系统 DNS 实机对照](app-cases/dns-system-parity.py) 在独立网络及挂载命名空间验证 `system`、`system://`、`dhcp://system`、引导解析、A/TXT/NXDOMAIN、TCP 重试和系统上游列表重载。POSIX 读取 `/etc/resolv.conf`，Windows 通过 `ipconfig` 读取启用且有网关的网卡。清空应答缓存保留当前系统上游列表，配置重载重新发现上游。
- 设置 `dns.enable: false` 后，出站通过进程共享的系统解析器查询。隔离实机用例覆盖配置重载期间的系统服务器地址复用，以及无可用系统地址时采用 mihomo 的备用服务器。Windows 系统上游发现模块通过了 Windows GNU 目标的编译检查，完整 Windows 构建仍需 MinGW C 工具链，运行时实机验证待完成。
- [DNS 回退实机对照](app-cases/dns-fallback-parity.py) 验证策略优先级、按域名直接使用回退上游、CIDR/LAN/GeoIP/GeoSite 过滤、主上游出错与空应答，以及按需和并行查询。GeoIP 和 GeoSite 可读取数据目录中已有的 `.dat` 和 MMDB 文件。
- 启动、配置重载和 `-t` 会通过 `geox-url` 补齐 DNS 回退需要的 GeoIP、GeoSite 和 MMDB。实机验证了 HTTP 重定向、损坏文件恢复、缓存复用和失败重载。Rust 校验下载内容后原子替换本地文件，下载失败时保留已有文件与运行配置。
- [FakeIP 重载实机对照](app-cases/fakeip-udp-parity.py) 验证同网段重载保留 IPv4/IPv6 租约和分配位置。切换网段后，已经查询过的域名保留原租约，新域名从新网段分配。新建和已建立的 UDP 会话均可继续使用已有租约，存量会话也可使用重载后首次分配的目标。
- [`fake-ip-filter-mode: rule` 实机对照](app-cases/fakeip-filter-parity.py) 验证首条匹配决定使用真实或合成地址，未匹配时使用 FakeIP。覆盖 IPv4/IPv6、域名规则、GeoSite 下载和属性过滤、规则 provider 更新、配置重载与 `-t` 校验。独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。
- FakeIP 黑白名单也支持 `geosite:` 和 `rule-set:`，包括一个条目中的多个列表、GeoSite 属性及动态 provider。实机覆盖切换黑白名单、空白名单、无效域名或 provider 的错误响应、GeoSite 下载与热更新。
- `profile.store-fake-ip: true` 将 IPv4/IPv6 租约的双向记录和分配位置在同一事务中写入 `mahoro-cache.redb`。实机验证重启后的反查转发、关闭存储时使用内存池、并发分配、网段更换、地址回绕及清空后重启。切换配置时，缓存拒绝旧网段的迟到写入。

## 协议嗅探

- [TCP 嗅探实机对照](app-cases/sniffer-tcp-parity.py) **22/22**，覆盖 HTTP/1.1 和 TLS 拆包、规则与实际拨号地址、端口与协议限制、源和目的地址过滤、GeoSite、GeoIP、规则 provider、redir-host、服务端先发、失败缓存和控制面开关。分段读取最多缓冲 64 KiB，已读字节交给原转发路径。独立二进制和 Front Door 均通过，Front Door 回退日志为空。
- [HTTP/2 嗅探实机对照](app-cases/sniffer-http2-parity.py) **17/17**，覆盖连接前言拆分、HEADERS 和 CONTINUATION、HPACK 索引与 Huffman 编码、填充和优先级字段、`:authority` 和 `host` 的选择，以及错误帧序列。完整的目标域名到达即可选路，已读字节原样转发。
- [QUIC 嗅探实机对照](app-cases/sniffer-quic-parity.py) **18/18**，覆盖 v1、v2、draft-29、合并数据报、乱序与重传的 CRYPTO 分片、Retry 前后的包号重建、无法认证的数据报、嗅探超时和规则匹配。UDP 出站在嗅探得出结果后建立，排队数据报按顺序转发，回包保留客户端的原始目标地址。独立二进制和 Front Door 均通过，Front Door 回退日志为空。

## Geo 数据选路

- `GEOSITE` 已接入真实流量选路，覆盖顶层规则、逻辑规则和 `sub-rules`。启动和 `-t` 会补齐所需数据库。控制面报告列表记录数，无法加载列表的配置热重载保留当前路由及禁用状态。[GeoSite 选路实机对照](app-cases/geosite-routing-parity.py) 验证了 `succinct` 和 `mph` 两种匹配器。
- [GeoIP 选路实机对照](app-cases/geoip-routing-parity.py) 验证 `GEOIP` 和 `SRC-GEOIP` 使用 `GeoIP.dat` 或 MMDB，覆盖数据下载、源地址匹配、`no-resolve`、反向 CIDR 匹配、热重载及控制面的记录数。伪国家 `lan` 和 DNS 回退共用地址分类。
- [ASN 选路实机对照](app-cases/asn-routing-parity.py) 验证 `IP-ASN` 和 `SRC-IP-ASN` 从 `geox-url.asn` 补齐数据库。用例覆盖 GeoLite2-ASN、ipinfo MMDB、`no-resolve`、精确规则值、热重载和 `/connections` 的 ASN 编号及组织名。
- [Geo 更新实机对照](app-cases/controller-geo-parity.py) 验证 `POST /configs/geo` 和 `POST /upgrade/geo` 按已启用的类别下载 GeoSite、GeoIP.dat 或 MMDB，以及 ASN。用例覆盖两个入口的鉴权和共用并发更新锁、ETag、保留未变化文件的修改时间、单个数据库校验失败时保留原文件，以及新数据立即用于选路、DNS 策略和回退。
- `geo-auto-update` 和以小时为单位的 `geo-update-interval` 已接入。启动时检查首个现存数据库的修改时间，达到周期后使用当前运行配置执行更新。[自动更新实机对照](app-cases/geo-auto-update-parity.py) 覆盖过期、未过期、停用、无效周期、缺失文件和更新失败。另有加速的定时测试验证周期请求及一次失败后的恢复。
- [Classical provider 实机对照](app-cases/geodata-provider-parity.py) 验证 inline、文件与 HTTP 首次引用 GeoSite、GeoIP 和 ASN 时补齐数据库。无效列表只跳过对应规则，多个 provider 共用同一次下载。用例覆盖 `-t`、文件监听、HTTP 刷新、DNS 策略以及数据库更新后继续使用新匹配结果。

## 进程规则

- Linux 上已接入源套接字的 UID 和可执行文件查询。IPv4 和 IPv6 的 TCP、UDP 连接可使用 `PROCESS-NAME`、`PROCESS-PATH` 和 `UID` 选路，查询结果显示在 `/connections`。`strict` 在规则实际请求时查询，`always` 在选路前查询，`off` 关闭查询。控制面可热切换，进程查询在阻塞任务中运行，也会跳过扫描期间退出的进程。
- Linux 上，固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **28/28**，覆盖逻辑规则短路、UID 零值、直连模式和控制面热切换。[Linux 进程规则实机对照](app-cases/process-routing-parity.py)
- Windows 使用系统 TCP、UDP 连接表查询所属进程，再读取可执行文件路径。支持 IPv4/IPv6、UDP 通配地址、`PROCESS-NAME` 和 `PROCESS-PATH`。顶层规则和子规则使用 `UID` 时，`-t` 返回与参考版一致的配置诊断。[Windows TCP 连接表](https://learn.microsoft.com/windows/win32/api/tcpmib/ns-tcpmib-mib_tcp6row_owner_pid) · [Windows UDP 连接表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable)
- Windows x86_64 GNU 目标通过严格 Clippy。固定版 Mihomo、独立 Mahoro 和 Front Door 在 Wine 11.23 中各通过 **34/34**，Front Door 回退日志为空。原生 Windows 实机验证待完成。[Windows 进程规则对照](app-cases/process-routing-windows-parity.py)
- Android 命令行构建支持 IPv4/IPv6 的 TCP 和 UDP 进程归属。套接字诊断失败或返回 UID 0 时尝试 `/proc/net`，按端口匹配并优先使用同地址的记录。进程名从 `/proc/PID/cmdline` 读取，按套接字 inode 查找失败且 UID 已知时按 UID 查找。Android 的 `process` 和 `processPath` 均返回进程名。
- 固定版 Mihomo、独立 Mahoro 和 Front Door 在 Android API 37 x86_64 模拟器的 ADB shell 中各通过 **40/40**，Front Door 回退日志为空。独立测试模拟诊断失败和 UID 0 返回，用真实 IPv4/IPv6 套接字验证 `/proc/net` 回退及仅按端口匹配。Android x86_64 和 ARM64 目标通过严格 Clippy。普通 Android 应用沙箱的 `/proc/net` 访问受系统限制。[Android 进程规则对照](app-cases/process-routing-android-parity.py) · [Android 应用沙箱的 `/proc/net` 限制](https://developer.android.com/about/versions/10/privacy/changes#proc-net-filesystem)
- 宿主可通过 `mahoro_core::process::set_package_name_resolver` 安装或替换包名回调，也可清除注册。CMFA 直接调用回调，普通构建在系统进程归属成功后调用。回调可同时写入 UID，收到入站提供的原始端点。原始端点不出现在控制面连接 JSON 中。[回调探针](../crates/mahoro-cli/examples/package-resolver-probe.rs) · [Android VPN 连接 UID 查询](https://developer.android.com/reference/android/net/ConnectivityManager#getConnectionOwnerUid(int,%20java.net.InetSocketAddress,%20java.net.InetSocketAddress))
- Linux 默认构建和 CMFA 构建的 Go/Rust 对照共通过 **120/120**，覆盖回调错误、空包名、缺省回调、规则短路以及配置热切换。Android 模拟器中，Go 和 Rust 的 CMFA 构建各通过 **6/6**。`VpnService` 宿主与 TUN fd/protect 集成及 macOS 和 FreeBSD 进程后端待迁移。[包名回调对照](app-cases/package-resolver-parity.py)

## VMess

- [VMess 握手与分帧实机对照](app-cases/vmess-framing-parity.py) **28/28**，读取实际请求头区分 AEAD 和旧版 `alterId` 握手，通过 mihomo 中继验证双向 TCP 和 UDP。覆盖 AES-GCM、ChaCha20-Poly1305 的长度掩码、`global-padding` 和 `authenticated-length`，以及 AES-128-CFB 的流加密和分块校验、`none` 的 TCP 透明字节流和 UDP 分帧。
- 命名 VMess 入站在同一监听器接受 AEAD 和旧版 `alterId` 握手，支持 UUID 与字符串凭据映射。参考 mihomo、独立 Mahoro 和 Front Door 的 **93/93** 实机矩阵覆盖明文和 TLS、四种载荷模式、认证长度、全局填充、固定目标 UDP、packetaddr、XUDP、用户路由和凭据热重载。Front Door 回退日志为空。Rust 额外校验旧版请求头的 FNV-1a 校验和，并在 240 秒内拒绝同一监听器重复使用的请求密钥与 IV 组合。[VMess 入站实机对照](app-cases/vmess-inbound-parity.py) · [参考 VMess 服务端](https://github.com/MetaCubeX/sing-vmess/blob/v0.2.5/service.go)
- 命名 VMess 支持 `grpc-service-name`，默认构建与 Linux `controller-ech` 构建各通过 **93/93** 实机对照，Front Door 回退日志均为空。明文 HTTP/2 和 TLS 上验证了 AEAD 与旧版握手、同一 HTTP/2 连接中的 TCP 和独立 UDP 会话、packetaddr 和 XUDP、用户路由及错误身份拒绝。自定义服务路径支持查询参数，错误方法、路径和内容类型均返回 404。服务路径与凭据热重载保留现有流，新连接使用更新后的配置。[VMess gRPC 实机对照](app-cases/vmess-inbound-parity.py) · [参考 gRPC 接入](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/listener/sing_vmess/server.go)
- 命名 VMess 的 `ws-path` 支持 WebSocket 和 HTTPUpgrade，两种载体在默认构建和 Linux `controller-ech` 构建各通过 **93/93** 实机对照。覆盖 Xray 早期数据、HTTPUpgrade 首包预发送、AEAD 和旧版握手、TCP/UDP、单独监听及与 gRPC 共用端口、Host 和方法匹配、重定向、路径和凭据热重载。Front Door 回退日志为空。普通 HTTP GET 命中升级路径但缺少 `Upgrade` 头时，Rust 返回 400，参考版返回 101。[VMess 实机对照](app-cases/vmess-inbound-parity.py) · [参考 HTTP 升级](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/vmess/websocket.go)
- 顶层 `vmess-config` 支持 IPv4 和 IPv6 多地址监听、AEAD 与旧版握手、TCP/UDP 和 `DEFAULT-VMESS` 用户路由。百分号解码后按原始字节派生凭据，`GET /configs` 返回与参考版逐字节一致的 JSON 字符串。实测显式 PATCH 和强制重载更新监听，非强制重载保留监听，省略字段或传 `null` 的 PATCH 关闭监听。Rust 在多地址绑定中途失败时释放本次已绑定的套接字。独立 Mahoro 和 Front Door 均通过，Front Door 回退日志为空。[顶层 VMess 实机对照](app-cases/vmess-global-parity.py)
- VMess 出站通过 `jls-opts` 启用 JLS，命名入站通过 `jls-config` 接入。双向互通和纯 Rust 两端共通过 **36/36**，覆盖 TCP、WebSocket、HTTPUpgrade 和 gRPC 上的 TCP/UDP、AEAD 与旧版握手、早期数据和 HTTPUpgrade 首包预发送。实测内外层凭据独立，普通 TLS 回落限速生效。配置校验覆盖 TLS 要求、缺少凭据字段和互斥安全选项。原生用例的 Front Door 回退日志为空。参考版的 gRPC 客户端使用 `chrome120` 获取 ALPN，Rust 根据实际协商结果校验 `h2`。[VMess JLS 双向实机对照](app-cases/trojan-jls-parity.py)
- VMess JLS 出站原生支持浏览器 `client-fingerprint`。启用指纹的 TCP、WebSocket、HTTPUpgrade 和 gRPC 双向实机对照通过 **36/36**。HTTP/1.1 和 HTTP/2 另通过 **6/6** 组 TCP/UDP 用例，分别覆盖显式 `http/1.1` 与强制 `h2`，并用真实 HTTP 请求及归一化 ClientHello 与固定版 mihomo 核对。Front Door 回退日志为空。[VMess JLS 浏览器指纹实机对照](app-cases/trojan-jls-parity.py)
- VMess 出站接入 `restls-opts`，命名入站通过 `res-tls` 接入。双向互通和纯 Rust 两端的 **42/42** 实机覆盖 TLS 1.2 和 TLS 1.3、TCP、WebSocket、HTTPUpgrade、gRPC、独立的证书验证名和证书固定。命名入站验证了 Go 客户端的 TLS 1.2 票据恢复、普通 TLS 与非 TLS 回落，并拒绝无证书的客户端证书认证配置。原生 TLS 1.2 出站使用完整握手。连接参考版入站时，Restls 与 HTTPUpgrade Fast Open 的组合偶发断流。互通矩阵使用 Go 的常规升级和 Rust 的 Fast Open，Rust 到 Go 方向偶发连接重置后重跑通过。显式 Chrome 指纹通过 Front Door 的参考配置检查。原生用例的 Front Door 回退日志为空。[VMess Restls 实机对照](app-cases/trojan-restls-parity.py)
- VMess 的 `shadow-tls-opts` 与命名入站的 `shadow-tls` 已通过 v1、v2、v3 实机互通。参考 mihomo、独立 Mahoro 和 Front Door 双向及纯 Rust 两端共 **102/102**，覆盖四种载体上的 TCP/UDP、AEAD 与旧版握手、TLS 1.2/1.3、ALPN、早期数据、证书固定及文件和内联 PEM 客户端证书。v3 验证了精确 SNI、独立内外层认证和普通 TLS 回落。原生用例的 Front Door 回退日志为空。[VMess ShadowTLS 实机对照](app-cases/vmess-shadowtls-parity.py)
- mKCP 数据报编解码通过 **17/17** Go 线格式对照，覆盖数据、ACK、控制段、组合段、截断、五种可选前缀、无种子的 FNV-1a 校验及带种子的 AES-GCM。Rust 逐字节匹配参考数据报，并拒绝错误种子和篡改后的数据报。[Go 向量生成器](app-cases/fixtures/mkcp-wire-probe.go) · [参考向量](app-cases/fixtures/mkcp-wire-vectors.txt)
- mKCP 可靠流和 UDP 监听通过 **14/14** Go 双向互通，每个方向同时发送和接收 128 KiB。对照包含所有前缀、带种子的 AES-GCM 和丢包乱序。原生测试验证了有限读写缓冲、并发会话、监听关闭和 EOF 前交付剩余数据。Rust 拒绝超出 UDP 数据报上限的 MTU 与超过 1 秒的 TTI。[Go 互通对端](app-cases/fixtures/mkcp-stream-probe.go)
- VMess 出站通过 `network: mkcp` 或 `network: kcp` 使用 `mkcp-opts`，命名入站通过 `mkcp-config` 启用 UDP 监听。参考 mihomo、独立 Mahoro 和 Front Door 的默认与 Linux `controller-ech` 构建各通过 **136/136** 项实机对照，覆盖明文、TLS 和 ECH、AEAD 和旧版 `alterId`、TCP 和三种 UDP 模式、独立 SOCKS5 `dialer-proxy`、拒绝未知 UUID 以及同端口改凭据后关闭旧会话。Front Door 回退日志为空。[VMess mKCP 实机对照](app-cases/vmess-inbound-parity.py)
- Mekya 客户端传输已接通 mKCP。分包使用两字节大端长度，单个会话使用稳定的 `X-Session-ID`，按轮询间隔和首包后的写入延迟聚合请求，并按配置上限拆分请求。Rust 客户端与参考 Go 服务端在 HTTP/1.1 和 h2c 上均通过 128 KiB 双向同时传输，共 **2/2**。单个数据报无法装入请求时，Rust 结束该会话。[Go 互通对端](app-cases/fixtures/mekya-client-probe.go)
- VMess 出站支持 `network: mekya` 和 `mekya-opts`。对照固定版本的 Go 命名入站，参考 mihomo、独立 Mahoro 和 Front Door 共通过 **12/12** 组实机用例，覆盖 h2c、TLS 协商的 HTTP/2 和 HTTP/1.1、证书固定、TCP 与三种 UDP 模式。通过 SOCKS5 `dialer-proxy` 实测两个 HTTP/2 连接服务同一出站的并发会话。各客户端通过 8 项配置校验，Front Door 实机回退日志为空。参考 Go 的 HTTP/1.1 首轮出现一次连接重置，重跑通过。[VMess Mekya 出站实机对照](app-cases/vmess-mekya-outbound-parity.py)
- 命名 `vmess` 入站通过 `mekya-config` 启用。参考 mihomo、独立 Mahoro 和 Front Door 共通过 **20/20** 组实机对照，覆盖 h2c、TLS HTTP/2 和 HTTP/1.1、TCP 与三种 UDP 模式、并发会话及 SOCKS5 链路。核对错误响应体、缺省会话 ID、TLS 默认选择 HTTP/2、拒绝与 mKCP 或 WebSocket/gRPC 同时启用，以及同端口重载后清理旧 TCP 连接和拒绝旧凭据。原生会话表在收到后续请求时回收闲置超过 240 秒且已无活跃流的条目。Front Door 实机回退日志为空。[VMess Mekya 实机对照](app-cases/vmess-mekya-outbound-parity.py)
- TLSMirror 已迁移主密钥生成与解码、TLS 记录读写、双向 AEAD、显式 nonce、填充及序列水印，通过 **168/168** 项固定版本 Go 线格式对照。真实承载连接通过 Rust↔Go **6/6** 种组合和普通 TLS 转发 **2/2** 种组合。覆盖 TLS 1.3、TLS 1.2 AES-GCM、证书校验、填充、序列水印和首次写入延时配置，每个方向发送 128 KiB。TLS 1.2 显式 nonce 模式使用记录序号作为 AES-GCM nonce 的显式部分。原生测试验证分段握手和回退字节各转发一次。[参考向量](app-cases/fixtures/tlsmirror-wire-vectors.txt) · [Go 互通探针](app-cases/fixtures/tlsmirror-stream-probe.go)

- TLSMirror 指纹出站支持 TLS 1.2 ECDHE AES-128-CBC 和 AES-256-CBC 的 HMAC-SHA1 套件，以及 AES-128-CBC 的 HMAC-SHA256 套件，均兼容 ECDSA 与 RSA 服务端证书。iOS 14 和 360 7.5 分别在六种强制套件上通过固定版 Mihomo、独立 Mahoro 和 Front Door 的实机对照，共 **36/36**。对照核对 ClientHello、内嵌 HTTP/1.1 就绪和 TCP、UDP 转发，Front Door 回退日志为空。两种 MAC 均与独立 HMAC 实现逐一核对填充边界，并测试 256 字节填充和统一的解密失败结果。固定版 uTLS 默认禁用的 ECDHE CBC/HMAC-SHA384 套件仍按指纹通告。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [RFC 5246](https://datatracker.ietf.org/doc/html/rfc5246) · [RFC 5289](https://www.rfc-editor.org/rfc/rfc5289.html)

- TLSMirror 指纹出站支持 TLS 1.2 静态 RSA 密钥交换。客户端先验证服务端证书，再用证书公钥加密预主密钥，通过服务端 Finished 验证握手。iOS 14 和 360 7.5 与固定版 Mihomo、独立 Mahoro 和 Front Door 的实机对照共 **21/21**。覆盖两种 AES-GCM、三种 AES-CBC、TLSMirror 配置的显式 nonce、内嵌 HTTP/1.1、无 EMS 握手和 TCP、UDP 转发。Front Door 回退日志为空。三种客户端均在发送 ClientKeyExchange 前以 `bad_certificate` 拒绝错误的证书指纹。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.7.1)

- TLSMirror 指纹出站在 TLS 1.0 到 1.3 对服务端证书校验失败发送 `bad_certificate`。错误的叶证书指纹、固定 CA 后的名称不匹配、指定验证名后的不受信证书及默认信任链失败，通过固定版 Mihomo、独立 Mahoro 和 Front Door 的 **21/21** 项对照。各客户端使用对应实现的入站中继，覆盖服务端读取实际告警。原生驱动在返回握手错误前清空待发记录，确定性回归覆盖 CCS 和 TLS 1.3 加密告警同时排队。参考中继的个别 TLS 1.3 尝试在告警送达前关闭，覆盖服务端在其余尝试收到 `bad_certificate`。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- TLSMirror 指纹出站支持 TLS 1.0 和 TLS 1.1 的 AES-CBC/HMAC-SHA1，覆盖 ECDHE-RSA、ECDHE-ECDSA 和静态 RSA。Android、iOS 14 和 360 7.5 在固定版 Mihomo、独立 Mahoro 和 Front Door 共通过 **42/42**。对照覆盖 AES-128/256、P-256/P-384/P-521 服务端证书、ClientHello、内嵌 HTTP/1.1 和 TCP、UDP 转发。Front Door 回退日志为空。TLS 1.0 使用链式 IV 并对应用数据拆分首字节，TLS 1.1 使用每条记录的显式 IV。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [RFC 4346](https://www.rfc-editor.org/rfc/rfc4346.html)

- TLSMirror 指纹出站在 TLS 1.0 和 1.1 上支持 RSA、P-256、P-384 和 P-521 客户端证书。固定版 Mihomo、独立 Mahoro 和 Front Door 共通过 **42/42** 项旧版 mTLS 对照，覆盖 ClientHello、内嵌 HTTP/1.1、TCP/UDP、可选空证书、缺少必需证书及不受信证书的拒绝。P-521 客户端证书在 TLS 1.2 和 1.3 上另通过 **6/6**。原生客户端与原生命名监听的 P-521 用例通过 **4/4**。固定版 Mihomo 在 TLS 1.0 P-521 对照中出现一次连接重置，完整重跑通过。Front Door 回退日志为空。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [RFC 4346](https://www.rfc-editor.org/rfc/rfc4346.html#section-7.4.8)

- TLSMirror 的 360 7.5 指纹可在 TLS 1.0、1.1 和 1.2 上协商 RC4/HMAC-SHA1，覆盖静态 RSA、ECDHE-RSA 和 ECDHE-ECDSA。固定版 Mihomo、独立 Mahoro 和 Front Door 实机对照 **27/27**，包括 ClientHello、内嵌 HTTP/1.1 及 TCP/UDP。Front Door 回退日志为空。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- TLSMirror 指纹出站在 TLS 1.0、1.1 和 1.2 上支持 3DES-CBC/HMAC-SHA1。360 7.5 使用静态 RSA，iOS 14 使用 ECDHE-RSA。固定版 Mihomo、独立 Mahoro 和 Front Door 共通过 **18/18**，含 ClientHello、内嵌 HTTP/1.1 和 TCP/UDP，Front Door 回退日志为空。已迁移指纹的套件清单与固定版 uTLS 静态核对一致，两端实现了其中 25 个可协商套件。DHE、RC4-MD5、ECDHE-ECDSA 3DES 等其余 10 个套件保留原通告并拒绝协商。并行验证时参考 Mihomo 在 3DES 和 TLS 1.2 AES-CBC 用例各发生一次断流，两组串行重跑均通过。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- TLSMirror 指纹出站可以验证 ECDSA/SHA-512 握手签名。TLS 1.2 下根据证书公钥选择 P-256、P-384 或 P-521 验证算法。Go 实机对照在三种证书上强制服务端选用该签名，覆盖 Firefox 120 的握手和 TCP、UDP 转发。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422.html)

- TLSMirror 在通告 `secp521r1` 的指纹上可实际协商 P-521。iOS 14 对照使用强制 P-521 的 Go 服务端，覆盖 TLS 1.2 CBC 和 TLS 1.3 握手重试，以及独立 Mahoro 与 Front Door 的 TCP、UDP 转发。单元测试确认非压缩点的编码、66 字节共享密钥，以及对无效对端点的拒绝。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422)
- VMess 出站支持 `tlsmirror-opts`。独立二进制和 Front Door 各通过 **30/30** 项对照，涵盖 TCP、WebSocket、HTTPUpgrade、gRPC、mKCP、Mekya 和经 SOCKS5 拨号代理的 TCP 与 UDP 转发，以及证书指纹、证书名称覆盖和无效主密钥。Front Door 回退日志为空。[出站实机对照](app-cases/vmess-tlsmirror-outbound-parity.py)
- 命名 VMess 入站支持 `tlsmirror-config`。Go 到独立 Rust、Go 到 Front Door、Rust 到 Rust 均通过七种配置的 TCP 与 UDP 实机对照。普通 TLS 1.2 和 1.3 通过 `dest` 转发，目标由规则或显式 SOCKS5 `proxy` 选择。重载主密钥会关闭就绪会话及普通 TLS 转发，同端口随后接受新密钥。与 ShadowTLS 同时启用时拒绝绑定。
- TLSMirror 连接注册的承载层通过 **28/28** 项固定版本 Go 对照，覆盖服务器标识、请求密钥、Protobuf 编解码及错误输入。HTTP/2 确认通过 Rust↔Go **2/2** 种组合，并验证错误握手随机数、重复登记和连接关闭后的登记清理。VMess 入出站已接入 `connection-enrolment`。确认请求经同一 VMess 出站发往该监听器的注册目标，支持 SOCKS5 拨号代理。实机覆盖自拨保护、服务端未启用注册、普通 TLS 转发和同端口换密钥。固定版 Go 客户端在 gRPC 和 Mekya 注册用例中等待转发超时。Rust 客户端经独立控制连接对接 Go 服务端和 Rust 服务端均通过。[线格式向量](app-cases/fixtures/tlsmirror-wire-vectors.txt) · [Go 互通探针](app-cases/fixtures/tlsmirror-stream-probe.go)
- VMess 出站支持 `embedded-traffic-generator`。固定版 Go、独立 Rust 和 Front Door 各通过 HTTP/1.1、HTTP/2 和 HTTP/2 后台下载三组实机用例。对照覆盖同一 TLS 连接复用、Host 与路径转义、重复请求头、加权跳转、等待时间、就绪前失败、就绪后停止及同时转发 TCP/UDP。Front Door 回退日志为空。[流量生成器实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)

- VMess TLSMirror 出站支持 `client-fingerprint: safari16`。独立 Mahoro 和 Front Door 在 TLS 1.2 AES-GCM 与 TLS 1.3 上均通过固定版 Mihomo 的 ClientHello 实机对照。对照归一化随机值与临时密钥，对比密码套件及扩展的顺序与内容。TCP、UDP 转发和三种内嵌 HTTP 流量用例均通过，Front Door 回退日志为空。[Safari 16 握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- VMess TLSMirror 的 `client-fingerprint: safari` 对应 Safari 26.3。独立 Mahoro 和 Front Door 均与固定版 Mihomo 完成 ClientHello 和 TCP、UDP 对照，覆盖 TLS 1.2 AES-GCM、TLS 1.3 的 X25519MLKEM768 与独立 X25519 份额、P-384 握手重试，以及三组内嵌 HTTP 流量。Front Door 回退日志为空。固定版 Safari 26.3 预设缺少外层 ECH 扩展槽。配置 ECH 时，Mahoro 在发送 ClientHello 前拒绝该组合，独立二进制和 Front Door 均通过有效 ECH 配置的实机拒绝检查。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [流量生成器实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)

- VMess TLSMirror 的 `client-fingerprint: ios` 使用固定版 Mihomo 的 iOS 14 ClientHello，保留密码套件、GREASE、签名算法、填充及扩展顺序。独立 Mahoro 和 Front Door 均通过 TLS 1.2 AES-GCM、ChaCha20-Poly1305、TLS 1.3 X25519 和 P-384 重试的实机对照，覆盖 TCP、UDP 和三组内嵌 HTTP 流量。Front Door 回退日志为空。预设没有外层 ECH 扩展，单元测试验证配置 ECH 时在发送 ClientHello 前拒绝。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [流量生成器实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)

- VMess TLSMirror 的 `client-fingerprint: random` 按固定版 Mihomo 的权重 6∶3∶2∶1，从 Chrome 133、Safari 26.3、iOS 14、Firefox 148 中选取一个预设，并在进程内复用。TLS 1.2 和 TLS 1.3 的实机对照将抓包与固定版 Go 的四个显式预设对比，同时验证切换到同一进程内的另一代理后，TCP 和 UDP 仍使用同一个预设。Front Door 回退日志为空。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- VMess TLSMirror 的 `client-fingerprint: randomized` 按固定版 Mihomo 的权重和种子算法生成套件、扩展顺序、签名算法、密钥份额及填充。同一进程复用生成结果，每次握手生成新的随机值和临时密钥。固定种子的完整 ClientHello 对照 **64/64**，只归一化随机值、会话 ID 字节和临时公钥。固定版 Mihomo、独立 Mahoro 和 Front Door 的 TLS 1.2、TLS 1.3 X25519、P-384 重试及代理切换实测共 **9/9**，回退日志为空。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [固定种子对照摘要](app-cases/fixtures/tlsmirror-randomized-hellos.txt)

- VMess TLSMirror 的 `client-fingerprint: edge` 对应 Edge 85，保留固定的 ClientHello 扩展顺序、GREASE 和填充。独立 Mahoro 和 Front Door 均与固定版 Mihomo 完成 TLS 1.2 AES-GCM、ChaCha20-Poly1305、TLS 1.3 X25519 与 P-384 重试的握手及 TCP、UDP 对照，三组内嵌 HTTP 流量同样通过。Rust 握手测试验证 P-256 重试后可解码 Brotli 压缩证书。该预设缺少外层 ECH 扩展，配置 ECH 时在发送 ClientHello 前拒绝。Front Door 回退日志为空。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [流量生成器实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)

- VMess TLSMirror 的 `client-fingerprint: qq` 对应 QQ 11.1。实机抓包核对了固定顺序的 ClientHello，以及旧编号 `0x4469` 的 `h2` ALPS 通告。独立 Mahoro 和 Front Door 均通过 TLS 1.2 AES-GCM 与 ChaCha20-Poly1305、TLS 1.3 X25519 与 P-384 重试、TCP、UDP 和三组内嵌 HTTP 流量对照。握手测试验证 P-256 重试后的 Brotli 证书解码，以及配置 ECH 时在发送 ClientHello 前拒绝。Front Door 回退日志为空。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [流量生成器实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)

- VMess TLSMirror 的 `client-fingerprint: 360` 对应固定版 Mihomo 的 360 7.5。ClientHello 保留参考版的套件、签名算法、NPN、旧 Channel ID 和 SPDY/HTTP 1.1 ALPN 列表。独立 Mahoro 和 Front Door 与参考 Mihomo 完成四种 TLS 1.2 ECDHE AES-CBC/HMAC-SHA1 套件的抓包及转发对照，另强制 P-256、P-384、P-521 分别验证。实机覆盖内嵌 HTTP/1.1、TCP 和 UDP，Front Door 回退日志为空。该预设配置 ECH 时在发送 ClientHello 前拒绝。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- VMess TLSMirror 的 `client-fingerprint: chrome_psk_shuffle` 对应固定版 Mihomo 的 Chrome 106 Shuffle。实机抓包核对 GREASE 位置、扩展乱序、BoringSSL 填充、旧编号的 ALPS 与 Brotli 证书压缩通告。固定版 Mihomo、独立 Mahoro 和 Front Door 在 TLS 1.2 AES-GCM 与 CBC、TLS 1.3 X25519 与 P-384 重试下完成 TCP、UDP 转发，共 **12/12**。内嵌 HTTP/1.1、HTTP/2 和 HTTP/2 后台下载用例 **9/9** 通过，Front Door 回退日志为空。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [内嵌流量实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)

- VMess TLSMirror 复现 `chrome_psk`、`chrome_padding_psk_shuffle`、`chrome_pq_psk` 的空 PSK 失败。固定版 Mihomo 的 TLSMirror 不配置客户端会话缓存，uTLS 在发送 ClientHello 前以空 PSK 拒绝连接。固定版 Mihomo、独立 Mahoro 和 Front Door 的 TCP、UDP 拒绝实测共 **9/9**，上游未收到 ClientHello，Front Door 回退日志为空。[实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- VMess TLSMirror 的 `client-fingerprint: chrome_pq` 对应 Chrome 115 PQ，通告 X25519Kyber768Draft00 和独立的 X25519 份额。Rust 复用 ML-KEM-768 原语，按草案调整份额顺序和共享密钥派生。固定版 Mihomo、独立 Mahoro 和 Front Door 通过强制选择旧组的实机对照。强制用例使用隔离的 uTLS 测试服务端，仅将旧组加入允许的组列表。Rust 握手测试也强制协商该组并读取 Brotli 压缩证书。TLS 1.2 GCM/CBC、TLS 1.3 X25519/P-384 重试实测 **12/12**，内嵌 HTTP 流量 **9/9**，Front Door 回退日志为空。[常规承载实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [Kyber v3 密钥派生](https://words.filippo.io/mlkem768/#bonus-track-using-a-ml-kem-implementation-as-kyber-v3)

- TLSMirror 支持服务端参与的 TLS 1.3 ALPS 协商。服务端在 EncryptedExtensions 中回送 ALPS 时，Mahoro 检查 ALPN 是否在通告列表内，并在客户端 Finished 前以同一编号提交空设置，与固定版 Mihomo 一致。AWS-LC 服务端实测覆盖 Chrome 120 与 QQ 11.1 的 `0x4469` 和 Chrome 133 的 `0x44cd`，固定版 Go、独立 Mahoro 和 Front Door 均完成 ALPS 握手及 TCP、UDP 转发，回退日志为空。[ALPS 实机对照](app-cases/vmess-tlsmirror-alps-parity.py) · [TLS ALPS 草案](https://vasilvv.github.io/tls-alps/draft-vvv-tls-alps.html)

- VMess TLSMirror 出站支持 `client-fingerprint: chrome120`。TLS 1.2 AES-GCM 与 TLS 1.3 实机对照覆盖扩展乱序、GREASE 位置与占位 ECH 长度、ALPS 通告、填充和 Brotli 证书压缩算法通告。独立 Mahoro 与 Front Door 均通过 TCP/UDP 和三组内嵌 HTTP 流量用例，回退日志为空。独立 TLS 握手测试验证 P-256 重试后能解压 Brotli 证书。[Chrome 120 握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- VMess TLSMirror 出站支持 `client-fingerprint: firefox120`。TLS 1.2 AES-GCM 和 TLS 1.3 实机对照覆盖 ClientHello 扩展顺序、委托凭据通告、记录大小限制、双密钥份额，以及占位 ECH 的 AEAD 选项和 239 字节密文。参考 Mihomo 只保留首个 X25519 份额的私钥，服务端选择首包中的 P-256 时，独立 Mahoro 和 Front Door 均发送相同的 `illegal_parameter` 告警。TCP、UDP 和三组内嵌 HTTP 流量用例均通过，回退日志为空。[Firefox 120 握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py)

- Firefox 120 指纹可以和 VMess TLSMirror 的真实 ECH 一起使用。TCP 和 UDP 客户端均通过固定版 Mihomo 的 ECH 服务端校验，测试检查公开与私有 SNI、外层 ClientHello 扩展顺序和 ECH 密文长度，以及客户端拒绝失效密钥。TLS 后端保留压缩扩展的准确字节，使内层握手记录与服务端重建一致。uTLS 的内层加密套件过滤和填充仅在指纹连接启用。[真实 ECH 实机对照](app-cases/vmess-tlsmirror-ech-parity.py) · [本地后端改动](../vendor/shaped-rustls/MAHORO.md)

- VMess TLSMirror 的 `client-fingerprint: firefox` 对应固定版 Mihomo 的 Firefox 148 预设。混合份额和经典 X25519 份额复用同一把临时密钥，证书压缩按 Zlib、Brotli、Zstandard 顺序通告。独立 Mahoro 与 Front Door 实测通过 TLS 1.2、TLS 1.3 混合及经典组、真实 ECH、TCP/UDP 和三组内嵌 HTTP 流量。初始 P-256 份额被选中时的拒绝与 Go 一致。强制 P-384 重试在普通握手中成功，在真实 ECH 下因第二个 ClientHello 沿用初始密钥份额而被拒绝，与 Go 一致。握手测试验证 Zstandard 压缩证书能正常解码，解码器将窗口限制为 8 MiB。Front Door 回退日志为空。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [真实 ECH 实机对照](app-cases/vmess-tlsmirror-ech-parity.py) · [RFC 8879](https://www.rfc-editor.org/rfc/rfc8879.html)

- Chrome 120 指纹也支持 VMess TLSMirror 的真实 ECH。实机对照验证 ECH 扩展参与乱序，外层 ClientHello 的 GREASE 位置及填充与固定版 Mihomo 一致，TCP、UDP 转发和失效密钥拒绝均通过。强制 P-256 握手重试时，固定版 uTLS 在第二个外层 ClientHello 沿用首包的密钥份额。Rust 在该预设下复现此行为，服务端在两端均以 `illegal_parameter` 拒绝。[Chrome 120 真实 ECH 实机对照](app-cases/vmess-tlsmirror-ech-parity.py)

- VMess TLSMirror 的 `client-fingerprint: chrome` 对应固定版 Mihomo 的 Chrome 133 预设。ClientHello 提供独立生成的 X25519MLKEM768 混合份额和 X25519 份额，使用新的 ALPS 扩展编号。独立 Mahoro 和 Front Door 在 Go 服务端分别强制选择混合组、经典 X25519 或 TLS 1.2 AES-GCM 时，均通过抓包及 TCP、UDP 转发对照。真实 ECH 的接受、失效密钥拒绝和 P-256 重试拒绝均一致，三组内嵌 HTTP 流量用例也通过。Front Door 回退日志为空。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [真实 ECH 实机对照](app-cases/vmess-tlsmirror-ech-parity.py) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)

- VMess TLSMirror 的 `client-fingerprint: android` 在 TLS 1.2 AES-GCM 和 ChaCha20-Poly1305 承载上与固定版 Mihomo 完成抓包和 TCP/UDP 对照。ClientHello 包含 32 字节会话 ID，省略 `supported_versions` 和 ALPN。ChaCha20-Poly1305 用例先通过内嵌 HTTP/1.1 产生双向应用数据。单元测试确认 TLS 1.3 握手仍要求 `supported_versions`。TLS 1.0 和 1.1 的 ECDHE-RSA AES-CBC 承载也已通过实机对照。[握手实机对照](app-cases/vmess-tlsmirror-fingerprint-parity.py) · [流量生成器实机对照](app-cases/vmess-tlsmirror-traffic-parity.py)
- [VMess 和 VLESS HTTP/2 实机验证](app-cases/proxy-http2-parity.py) 覆盖明文和 TLS、`h2-opts` 的默认 Host 与路径转义、独立的 TLS SNI、通过 SOCKS5 上游连接，以及大包双向 TCP 和 UDP。参考版、Rust 原生内核和 Front Door 共同验证 8 项。参考版的 VLESS UDP 并发读写可能各自发起 HTTP/2 请求，Rust 原生内核和 Front Door 另有 2 项 VLESS UDP 用例，均通过 mihomo 入站中继收发数据。
- VMess、VLESS 和 Trojan 出站支持 `network: grpc`，复用 HTTP/2 连接并保留各自的 TCP 和 UDP 协议。实机对照覆盖明文 HTTP/2、TLS ALPN、SOCKS5 `dialer-proxy`、请求路径与 User-Agent、连接和流数配置、空闲 PING 及拒绝响应。独立 Mahoro、Front Door 和参考 mihomo 均通过，Front Door 回退日志为空。[出站 gRPC 实机对照](app-cases/proxy-grpc-parity.py)
- 出站代理支持 `smux.enabled` 的默认 H2Mux，支持 TCP 和带目标地址的 UDP 子流、填充、TCP 半关闭、连接数和流数配置及 `only-tcp`。实机矩阵 **35/35** 覆盖 Shadowsocks、Trojan、inline provider、`statistic` 底层连接和 provider 链展示，以及关闭底层连接后的重连。Front Door 回退日志为空。共享 HTTP/2 连接池的 gRPC 实机回归通过。[出站 H2Mux 实机对照](app-cases/sing-mux-outbound-parity.py) · [mihomo 出站配置](https://wiki.metacubex.one/en/config/proxies/#smux)
- 出站 `smux.protocol: smux` 复用 Rust 的 SMUX v1 帧处理。实机对照 **35/35** 覆盖 Shadowsocks、Trojan 和 inline provider、同一会话内的 TCP/UDP、填充、流数限制、跨帧大包传输及底层连接断开后的重连。本地关闭写端会结束该子流，其余子流继续传输。线协议测试核对奇数流 ID、两端 FIN 及缓冲数据的读取。Front Door 回退日志为空。[出站 SMUX 实机对照](app-cases/sing-mux-outbound-parity.py) · [参考 SMUX 实现](https://github.com/MetaCubeX/smux/tree/d0c8756d3141)
- 出站 `smux.protocol: yamux` 支持 TCP 半关闭、UDP、填充、连接池及统计。独立 Mahoro 和 Front Door 与参考 mihomo 的互通矩阵 **35/35**，覆盖 1 MiB 双向传输及关闭底层连接后的重连。独立协议端实测初始探测、应答对端 PING、约 30 秒空闲探测、忽略错误应答、约 10 秒超时和恢复连接，三种客户端均通过。单元测试同时打开 **513** 个子流。客户端沿用 Rust yamux 每连接 **1 GiB** 总接收窗口预算，本地单个载体的子流容量为 **4096**。Front Door 回退日志为空。[出站 YAMux 实机对照](app-cases/sing-mux-outbound-parity.py) · [出站空闲探测对照](app-cases/yamux-outbound-keepalive-parity.py) · [参考 YAMux 实现](https://github.com/MetaCubeX/yamux/tree/dd5f17c0be49)
- 出站 `smux.brutal-opts` 支持 H2Mux、SMUX v1 和 YAMux。在首个业务子流前交换带宽，TCP 和 UDP 共用一条底层连接。对端拒绝时关闭并重试连接。对端接受后，本地 socket 选项失败仍可继续转发。参考 mihomo、独立 Mahoro 和 Front Door 对照 **27/27**，覆盖服务端禁用、内核拒绝、带填充的协商成功、限速参数及重连。协商成功和 socket 参数通过测试替身验证。本机缺少 `brutal` 内核模块，实际拥塞控制和限速待实机验证。Front Door 回退日志为空。[出站 TCP Brutal 对照](app-cases/sing-mux-outbound-brutal-parity.py) · [参考出站协商实现](https://github.com/MetaCubeX/sing-mux/blob/v0.3.12/client.go)
- [VMess 和 VLESS HTTP/1.1 实机对照](app-cases/proxy-http1-parity.py) **11/11**。明文和 TLS 均验证实际 TCP、UDP 与首包的 HTTP 封装。覆盖默认 GET、`http-opts` 自定义方法、路径转义、Host 列表与国际化域名、请求头和 `dialer-proxy`，以及分片响应头和无效配置。读取响应头后原样转发后续字节。
- [WebSocket 出站早期数据实机对照](app-cases/proxy-ws-early-data-parity.py) **24/24**。VMess、VLESS 和 Trojan 验证路径后缀、自定义请求头、旧版 `ed` 查询参数、关闭早期数据及无效配置。明文、TLS 和 HTTPUpgrade 均通过实际 TCP、UDP 转发验证，剩余首包字节在同一连接继续发送。无效配置由原生 CLI 拒绝，Front Door 的 `-t` 使用 Go 输出兼容诊断。
- VLESS 的 WebSocket 和 HTTPUpgrade 请求在配置明文 Host 或使用 TLS 时，省略 `User-Agent` 配置会发送 `Go-http-client/1.1`，显式留空会省略请求头，自定义值会传给对端。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **36/36** 项请求头和实际 TCP 转发对照，包含普通 YAML 与订阅节点。Front Door 回退日志为空。[请求头实机对照](app-cases/proxy-ws-early-data-parity.py)
- 同一脚本的 HTTPUpgrade 快速开启实机对照 **11/11**。中继收到请求头外的代理字节后才返回 `101`，覆盖 VMess、VLESS、Trojan 及来自 `ed` 订阅链接的 VLESS 节点。已验证快速开启可与早期数据共用，状态码或升级响应头错误时读取失败。
- [实机对照](app-cases/vmess-udp-parity.py) **7/7**，覆盖 AES-GCM、ChaCha20-Poly1305、`none`、WebSocket、SOCKS5 `dialer-proxy` 和 `packet` 别名。独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。
- 普通 UDP 模式沿用会话首个数据报的目标，XUDP 和 `packetaddr` 则逐包携带目标。用例还核对连续数据报边界、IPv6、Hosts、空数据报、连接计数和关闭。普通模式下，空数据报在 AEAD 加密时被忽略，在 `none` 模式下结束当前会话。

## Trojan UDP

- [实机对照](app-cases/trojan-udp-parity.py) **5/5**，覆盖三种传输、SOCKS5 `dialer-proxy`、错误密码拒绝、IPv6、空数据报、8192 字节分片、连接计数和关闭。Trojan 与 Shadowsocks UDP-over-TCP 共用可保留半帧的流读取器。
- 命名 Trojan 入站支持按监听器鉴权、TCP/UDP 转发、显式明文、TLS 和双向 TLS。在参考 mihomo、独立 Mahoro 与 Front Door 上验证了用户路由、监听端口、连接计数、控制面关闭 UDP 会话后的重建，以及凭据热重载。配置中停用 ShadowTLS、ResTLS、JLS 和 REALITY 时，明文和双向 TLS 用例均由 Rust 执行。Front Door 回退日志为空。[Trojan 入站实机对照](app-cases/trojan-inbound-parity.py)
- 命名 Trojan 入站支持 ShadowTLS v1，通过隧道路由中继 TLS 1.2 握手。参考 mihomo 客户端对照覆盖 TCP、WebSocket、HTTPUpgrade 和 gRPC 上的 TCP/UDP 转发，握手末帧后的流水线首包，以及拒绝缺少握手目标或同时配置证书的监听器。Front Door 回退日志为空。[ShadowTLS v1 实机对照](app-cases/trojan-shadowtls-v1-parity.py) · [ShadowTLS 研究](research/shadowtls.md)
- Trojan 出站支持 `shadow-tls-opts.version: 1`。独立 Mahoro 和 Front Door 都与参考 mihomo 通过 TCP、WebSocket、HTTPUpgrade 和 gRPC 的双向对照，覆盖 TCP/UDP 转发、证书指纹及文件和内联 PEM 客户端证书。客户端限制握手使用 TLS 1.2，并为 Trojan 保留后续流数据。[ShadowTLS v1 双向实机对照](app-cases/trojan-shadowtls-v1-parity.py)
- Trojan 的 ShadowTLS v2 入站支持 TLS 1.2 和 1.3、按 SNI 选择握手上游，以及认证成功后切换为 Trojan。实机对照覆盖 TCP、WebSocket、HTTPUpgrade、gRPC、TCP/UDP 转发、当前及上一次握手校验值，以及三条记录未匹配后透传普通 TLS。[ShadowTLS v2 实机对照](app-cases/trojan-shadowtls-v2-parity.py)
- Trojan 出站支持 ShadowTLS v2。实机对照覆盖省略版本时默认使用 v2、TLS 1.2 和 1.3、TCP/UDP 转发和 TLS 1.3 会话票据。显式选择浏览器 `client-fingerprint` 时，Front Door 调用参考 mihomo。[ShadowTLS v2 双向实机对照](app-cases/trojan-shadowtls-v2-parity.py)
- Trojan 的 ShadowTLS v3 入站用参考 mihomo 客户端验证了 TCP、WebSocket、HTTPUpgrade 和 gRPC 上的 TCP/UDP 转发。对照覆盖外层握手认证、内层 Trojan 用户、SNI 精确和通配路由、连续记录校验、校验失败告警，以及外层认证失败或严格模式下游仅支持 TLS 1.2 时的普通 TLS 回落。[ShadowTLS v3 实机对照](app-cases/trojan-shadowtls-v3-parity.py)
- Trojan 出站支持 ShadowTLS v3，使用固定版本的 `shaped-rustls` 完成带认证 Session ID 的 TLS 握手。双向实机对照覆盖四种承载方式、TLS 1.2 双向认证、TLS 1.3 HelloRetryRequest 前后相同的 Session ID，以及纯 Rust 进程间的 TCP/UDP 转发。浏览器 `client-fingerprint` 已原生支持，Chrome 用例在独立 Mahoro 和 Front Door 上均通过。[ShadowTLS v3 双向实机对照](app-cases/trojan-shadowtls-v3-parity.py) · [TLS 依赖与握手状态](research/shadowtls.md)
- 替换命名 Trojan 的 ShadowTLS 监听器时，v3 上的普通 TLS 1.3 回落在客户端和上游同时结束，v2 上的旧 TLS 1.2 回落仍可转发。固定版 Mihomo、独立 Mahoro 和 Front Door 均验证了旧认证流继续回显、同端口接受轮换后的外层凭据，以及普通 TLS 仍可新建。Front Door 回退日志为空。[ShadowTLS 监听器重载对照](app-cases/shadowtls-listener-reload-parity.py)
- 命名 Trojan 入站支持 `res-tls`。参考 mihomo 客户端对照独立 Mahoro 和 Front Door 各通过 **7/7**，覆盖 TLS 1.2 票据恢复、TLS 1.3、TCP/WebSocket/HTTPUpgrade/gRPC 上的 TCP 和 UDP、内层用户路由、普通 TLS 与非 TLS 回落，以及证书配置冲突。Front Door 回退日志为空。[Trojan Restls 入站实机对照](app-cases/trojan-restls-parity.py)
- Trojan 出站支持 `restls-opts`。独立 Mahoro 和 Front Door 与固定版 Mihomo 的双向实机覆盖 TLS 1.2 和 1.3、TCP/WebSocket/HTTPUpgrade/gRPC 上的 TCP 和 UDP、证书指纹及内外层错误凭据，纯 Rust 两端也通过。TCP 承载支持 Chrome、Firefox、Safari 和 iOS 的原生握手配置。TLS 1.2 的 20 组跨端用例核对了每组五次握手、TCP/UDP、票据恢复和票据失效后的完整握手。Front Door 回退日志为空。[Trojan Restls 双向实机对照](app-cases/trojan-restls-parity.py) · [握手与票据对照](app-cases/anytls-restls-resumption-parity.py)
- 命名 Trojan 入站支持 `jls-config`。参考 mihomo 对照独立 Mahoro 和 Front Door 各通过 **6/6**，覆盖 TCP、WebSocket、HTTPUpgrade 和 gRPC 的 TCP 与 UDP，按内层 Trojan 用户选路、内外层错误密码、证书配置冲突，以及普通 TLS 回落限速。固定版本 mihomo 的 gRPC 客户端使用 `chrome120` 取得 ALPN，Front Door 回退日志为空。[Trojan JLS 入站实机对照](app-cases/trojan-jls-parity.py)
- Trojan 出站支持 `jls-opts`。双向实机和纯 Rust 两端共 **36/36**，覆盖 TCP、WebSocket、HTTPUpgrade、gRPC 的 TCP/UDP，以及内外层认证。启用 `client-fingerprint` 的实机对照同样通过 **36/36**，验证 Firefox、Chrome 120、Safari 16 和 Chrome 的归一化 ClientHello。TCP 默认提供 `h2` 和 `http/1.1`，WebSocket 与 HTTPUpgrade 使用 `http/1.1`，gRPC 使用并校验 `h2`。Front Door 回退日志为空。[Trojan JLS 双向实机对照](app-cases/trojan-jls-parity.py)
- 替换命名 Trojan JLS 监听器时会关闭旧的普通 TLS 回落连接。固定版 Mihomo、独立 Mahoro 和 Front Door 连续三轮核对客户端和上游均收到 EOF，已认证的 TCP 流持续回显，同端口的新认证流和普通 TLS 也能继续转发。Front Door 回退日志为空。[JLS 监听器重载对照](app-cases/jls-listener-reload-parity.py)
- 替换命名 Trojan 的 Restls 监听器时，旧认证 TCP 流及其上游 TLS 连接都关闭，控制面的旧连接记录随之移除。固定版 Mihomo、独立 Mahoro 和 Front Door 连续三轮核对了普通 TLS 1.3 在同一旧连接上继续回显、新普通 TLS 仍可建立，以及轮换后的外层凭据可认证并转发。Front Door 回退日志为空。[Restls 监听器重载对照](app-cases/restls-listener-reload-parity.py)
- 命名 Trojan 支持 `grpc-service-name`，覆盖明文 HTTP/2、TLS ALPN 和 Linux `controller-ech`。在参考 mihomo、独立 Mahoro 与 Front Door 上验证了同一 HTTP/2 连接中的 TCP 与独立 UDP 会话、自定义服务路径、鉴权拒绝及错误请求的 404 响应。Front Door 回退日志为空。[Trojan gRPC 入站实机对照](app-cases/trojan-grpc-inbound-parity.py)
- 命名 Trojan 的 `ws-path` 支持 WebSocket 和原始 HTTPUpgrade，可与 gRPC 共用监听端口。实机对照覆盖请求路径、Xray 早期数据、流水线首包、Ping、分片、大帧增量转发和 TCP/UDP。默认构建及 Linux `controller-ech` 构建的 Front Door 回退日志均为空。[Trojan WebSocket 入站实机对照](app-cases/trojan-websocket-inbound-parity.py)
- 命名 Trojan 支持 smux v1 的独立 TCP 和 UDP 子流。在原始连接、WebSocket 和 gRPC 上，对照验证了交错转发、连接元数据、分帧、拒绝嵌套复用和 TCP 子流关闭。Front Door 回退日志为空。[Trojan smux 入站实机对照](app-cases/trojan-smux-inbound-parity.py)
- Trojan 的 sing-mux 入站支持 smux v1、两种会话版本、TCP、固定目的地和逐包目的地 UDP，以及 `mux-option.padding`。实机对照覆盖连接元数据、并发子流、填充结束后切换到无填充帧和拒绝未填充连接。[Trojan sing-mux 实机对照](app-cases/trojan-sing-mux-parity.py)
- sing-mux 入站支持 H2Mux。参考 mihomo 客户端在 TLS 和带填充的 WebSocket 上验证了同一会话并发转发、TCP 大流量、UDP、TCP 半关闭和控制面元数据。[Trojan sing-mux 客户端实机对照](app-cases/trojan-sing-mux-client-parity.py)
- sing-mux 入站支持 YAMux。上述客户端用例同时覆盖 YAMux，并验证第 1,001 条子流被单独重置后原有子流仍可用。[YAMux 依赖研究](research/sing-yamux.md)
- YAMux 启动时发送 RTT 探测，空闲约 30 秒时发送保活请求，并在 10 秒内收不到匹配应答时关闭会话。参考 mihomo、独立 Mahoro 和 Front Door 的四种 TLS 场景全部通过，涵盖错误应答、首个探测超时后关闭或恢复，以及活跃会话在 RTT 探测超时后继续通信。Front Door 回退日志为空。[Trojan YAMux 保活实机对照](app-cases/trojan-yamux-keepalive-parity.py)
- Trojan 入站接受 sing UDP-over-TCP v1 和 v2 的特殊目的地。实机对照覆盖 v2 固定目的地、逐包寻址、IPv4、IPv6、域名、空数据报、关闭控制面会话后继续转发，以及 WebSocket、原生 smux 和 sing-mux 子流。[Trojan UDP-over-TCP 实机对照](app-cases/trojan-uot-inbound-parity.py)
- UDP-over-TCP v2 和 sing-mux 的固定目的地数据报可承载 V2Fly packetaddr。实机使用同一子流访问多个 IPv4 和 IPv6 目标，并验证逐包寻址外层缺少回包地址时，上行仍能到达 packetaddr 指定的目标。[Trojan packetaddr 实机对照](app-cases/trojan-uot-inbound-parity.py)
- Trojan 入站识别 VMess Mux 的 `v1.mux.cool`，处理独立 TCP 子流和逐包寻址 UDP。实机覆盖原始连接、WebSocket、原生 smux 和 sing-mux 子流，以及域名、IPv4/IPv6、TCP 半关闭、服务端主动结束、保活、未知子流错误和控制面元数据。[Trojan VMess Mux 实机对照](app-cases/trojan-vmess-mux-inbound-parity.py)
- Trojan sing-mux 支持 `mux-option.brutal` 的带宽解析、协商和 Linux socket 参数。14 种载体与参考 mihomo 的实机响应一致，失败后同一会话仍可转发。本机内核缺少 `brutal` 算法，成功响应、速率上限和 socket 选项字节已通过临时系统调用替身验证。[Trojan TCP Brutal 实机对照](app-cases/trojan-brutal-parity.py)
- Trojan WebSocket 在认证失败或 sing-mux 填充要求未满足时，发送状态码为 1000 的 Close 帧后关闭连接。参考 mihomo、独立 Mahoro 和 Front Door 均通过帧级对照。[WebSocket 拒绝实机对照](app-cases/trojan-sing-mux-parity.py)
- Trojan-SS 的入站 `ss-option` 和出站 `ss-opts` 支持参考 mihomo 的 10 种 AEAD、10 种旧版流加密及 `DUMMY`。独立 Mahoro、Front Door 与参考 mihomo 的各方向均通过 23 项 TCP/UDP 用例，另外验证了无证书入站、错误凭据及不支持的算法。Front Door 回退日志为空。[Trojan-SS 实机对照](app-cases/trojan-ss-parity.py)
- Trojan 传输断开后，空闲 UDP 会话保留到 60 秒超时，控制面可以提前关闭该会话。实机脚本的 `--verify-expiry` 会等待会话自然过期。[Trojan UDP 生命周期实机对照](app-cases/trojan-inbound-parity.py)

## Hysteria 1

- 原生 XPlus 支持任意字节密钥、16 字节独立随机盐及 SHA-256 循环掩码。Dummy 保留参考实现的缓冲区边界行为。使用固定版 Mihomo 的 XPlus UDP 包装器作为 Go 对端，IPv4 和 IPv6 回环各完成 TLS 1.3、`hysteria` ALPN、128 KiB 双向 QUIC 流和 1 KiB 数据报回显。[Go 互通对端](app-cases/fixtures/hysteria-udp-peer.go) · [固定版 XPlus](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/obfs/xplus.go)
- `wechat-video` 承载使用 13 字节前缀，同一套接字的发送端共用递增序列号，到达 32 位上限后回绕。启用和省略 XPlus 密钥时，IPv4 和 IPv6 各通过固定版 Go 的 QUIC 流与数据报回显，共 **4/4**。Go 对端同时检查收到的头部固定字段，Rust 单元测试校验序列号的字节序和回绕。[固定版 WeChat UDP](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/conns/wechat/obfs.go)
- v3 客户端完成控制流鉴权与 TCP 请求。同一 QUIC 会话并发处理常规确认和 Fast Open，固定版 Go 对端核对二进制凭据、两个方向的带宽、域名和 IPv6 目标、目标拒绝以及半关闭后的 128 KiB 回显。普通 UDP、XPlus UDP、WeChat 和 WeChat XPlus 共 **4/4** 组通过，另实测错误凭据触发 QUIC 应用关闭码 2。Rust 对超过 65,535 字节的凭据和目标名返回输入错误。[Go 互通对端](app-cases/fixtures/hysteria-udp-peer.go) · [固定版协议](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/core/protocol.go)
- v3 客户端使用双向控制流维持 UDP 关联，并根据 QUIC DATAGRAM 上限拆分大报文。IPv4 普通 UDP 和 IPv6 WeChat XPlus 两组实机均通过空报文、24 KiB 报文、乱序和重复分片、域名与 IP、两条关联使用相同消息 ID、双向关闭与关联 ID 重用。Rust 独立维护每条关联的重组状态，报文上限为 65,535 字节。[Go 互通对端](app-cases/fixtures/hysteria-udp-peer.go)
- 鉴权成功后，服务端通告正数接收速率时切换到 Hysteria Brutal，速率为零时沿用握手的拥塞控制器。拥塞窗口、发送间隔、低 RTT、小于窗口边界的放行、ACK 样本阈值及丢包补偿，与固定版 Go 的 **12/12** 组取样一致。TCP 实机核对切换前后的控制器和补偿后的发送速率，UDP 重跑也通过。[Go 轨迹探针](app-cases/fixtures/hysteria-brutal-trace.go) · [固定版控制器](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/congestion/brutal.go)
- `type: hysteria` 已接入出站。固定版 Mihomo、独立 Mahoro、Front Door 各通过 **7/7**，覆盖普通 UDP、XPlus UDP、两种 WeChat 模式、IPv4/IPv6、SOCKS5 `dialer-proxy`、并发 TCP 与 UDP 共用连接、服务端关闭后的重连，以及 12 KiB UDP 报文。核对 `auth` 覆盖 `auth-str`、速率别名、控制面类型和 TFO、CA、独立证书验证名、证书固定、ECH 与文件式双向 TLS，拒绝错误指纹或鉴权。Go 基准通过进程 CA 文件信任夹具证书，Rust 使用配置内的 CA。Front Door 回退日志为空。[出站实机对照](app-cases/hysteria-outbound-parity.py)
- UDP 出站支持 `ports` 列表及区间，支持省略 `port`，`hop-interval` 默认为 10 秒。每次成功切换后保留上一套接字接收迟到回包，绑定失败时继续使用当前路径。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **4/4**，覆盖单目标端口换源口、IPv4 多目标端口、IPv6 XPlus 以及 SOCKS5 上游的 XPlus。每组在同一条 QUIC 会话上观察到至少三个源端口的回包，TCP 流与 UDP 关联持续转发。Front Door 回退日志为空。单元测试另核对倒序区间、重复端口、旧路径回包及失效套接字回收。Rust 在配置加载时拒绝非法端口列表和无效跳跃间隔。[实机对照](app-cases/hysteria-outbound-parity.py) · [固定版端口跳跃](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/conns/udp/hop.go)
- 路径 MTU 探测在 Linux、Android、Windows、macOS 和 iOS 上默认允许，在其他平台默认关闭。`disable-mtu-discovery: true` 在所有平台关闭探测。通过固定版 Go 的选中文件和 Rust 目标配置核对 7 种平台，包括 FreeBSD 与 OpenBSD 的关闭分支。Windows GNU 和 Android ARM64 出站通过交叉检查。[固定版平台开关](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/pmtud_fix)
- FakeTCP 承载用原始 IP 套接字收发 PSH|ACK 伪造段，同时建立真实的内核 TCP 连接，再以 TTL 1 和 iptables `filter OUTPUT` DROP 规则静默；`iptables` 与 `ip6tables` 两组规则都会尝试。序号和确认号沿用参考实现的流跟踪规则，60 秒后一次性清理过期流，quic-go 的 7 MiB 收发缓冲及首个句柄的强制设置一并移植。段头、伪首部校验和、IPv4 头剥离和 gopacket 惰性解码的边界行为（空输入、短头部、错误数据偏移、选项错误）与固定版 Go 的 **18/18** 组向量一致。独立网络命名空间内的特权测试通过 **3/3**：Rust 双端、Rust 客户端对固定版 Go 监听端（普通和 XPlus）、固定版 Go 客户端对 Rust 监听端，覆盖 IPv4 和 IPv6，并核对关闭后规则被删除。[线格式探针](app-cases/fixtures/faketcp-wire-probe.go) · [固定版 FakeTCP](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8/transport/hysteria/conns/faketcp)
- `protocol: faketcp` 和 `obfs-protocol: faketcp` 已接入出站，设置 `obfs` 时叠加 XPlus。与参考实现相同，FakeTCP 不走端口跳跃和 `dialer-proxy`，忽略单代理的 `interface-name` 与 `routing-mark`，只按全局 `interface-name` 绑定该接口的地址，并以服务端端口作为源端口；接口不存在或地址端口已被占用（如 `lo`）时连接失败。固定版 Mihomo、独立 Mahoro 和 Front Door 在 user/net 命名空间中各通过 **6/6**：IPv4 普通承载与重连、IPv6 XPlus、被忽略的单代理选项、全局接口 `mahoro0`，以及全局接口缺失和端口冲突。旁路原始套接字核对 SYN 次数、源地址、伪造段的标志、数据偏移、窗口、校验和与 TTL 64，以及序号和确认号的来源；静默后没有 TTL 1 的内核段，流量期间 iptables 规则一致。命名空间外的无特权运行与 `-t` 检查，三个二进制结果相同。Front Door 回退日志为空。[FakeTCP 实机对照](app-cases/hysteria-faketcp-parity.py)
- FakeTCP 的已知差异：监听端为新连接设置 TTL 失败时跳过该连接，固定版 Go 会 panic；建连中途失败时 Rust 释放已打开的套接字和规则，Go 会泄漏。QUIC 连接结束后立即关闭 FakeTCP 流，本端主动关闭时 CONNECTION_CLOSE 可能来不及发出。进程收到 SIGTERM 后 Mahoro 总会删除客户端规则，固定版 Mihomo 是否删除取决于退出竞态，对照脚本因此只记录退出后的状态，不做比较。未建模 TUN 设置的默认接口查找（DefaultInterfaceFinder）。关闭 `proto-faketcp` 特性的 clippy 通过，Windows GNU（zig cc 提供 C 工具链）与 Android ARM64 出站通过交叉检查。
- `transport/hysteria/utils/` 中的 `SplitHostPort` 只用于拆分 UDP 发送目标。参考隧道传入的地址已还原 IPv4 映射且不带 zone，Rust 写出的主机串与固定版 Go 的 **28/28** 组向量一致；此前 Rust 会原样写出 `::ffff:192.0.2.1`。`ParseIPZone` 在固定版中没有调用方，`PacketDialer` 对应出站的拨号上下文。修改后出站实机对照仍通过 **7/7**。[Go 地址探针](app-cases/fixtures/hysteria-udp-host-probe.go)

## Hysteria 2

- Salamander UDP 承载按报文生成 8 字节随机盐，以 BLAKE2b-256 循环掩码处理 QUIC 载荷。Rust 和固定版 Mihomo 所用 `sing-quic` 包装器在 IPv4 和 IPv6 回环均完成 TLS 1.3、`h3` ALPN、双向 128 KiB QUIC 流及 1 KiB QUIC 数据报回显，共 **2/2**。另用固定 Go 向量核对二进制口令、跨掩码边界和短包行为。[Go 互通对端](app-cases/fixtures/hysteria-udp-peer.go) · [固定版 Salamander](https://github.com/MetaCubeX/sing-quic/blob/1c242664697a/hysteria2/salamander.go)

- Hysteria 2 客户端通过 HTTP/3 `POST /auth` 校验状态码 233，读取 UDP 开关及定速或自动模式。通过鉴权后，同一 QUIC 连接可以并发打开 TCP 流。固定版 `sing-quic` 服务实测 IPv4 普通 UDP 和 IPv6 Salamander **2/2**，覆盖域名和 IPv6 目标、每流 128 KiB 双向传输、半关闭、错误口令返回 404，以及单个目标拒绝后连接继续服务。TCP 应答的长度检查和首段数据保留另有单元测试。[Go 互通对端](app-cases/fixtures/hysteria-udp-peer.go) · [协议规范](https://v2.hysteria.network/docs/developers/Protocol/)

- Hysteria 2 UDP 业务使用客户端分配的会话 ID，通过同一条 QUIC 连接收发。固定版 `sing-quic` 服务实测 IPv4 普通 UDP 和 IPv6 Salamander **2/2**，覆盖两条并发关联、空数据报、4 KiB 分片与重组、域名和 IPv6 目标、服务端停用 UDP、超限拒绝及连接关闭。单元测试核对两组交错 ID、乱序和重复分片。Rust 每条关联最多缓存 64 组未完成的分片，十秒未活动的分片状态失效。[Go 互通对端](app-cases/fixtures/hysteria-udp-peer.go)

- `type: hysteria2` 已接入守护进程的单端口 TCP 和 UDP 出站。固定版 Mihomo、独立 Mahoro 和 Front Door 对固定版命名入站各通过 **7/7** 组，覆盖 IPv4、IPv6 Salamander、SOCKS5 `dialer-proxy`、定速和自动拥塞协商、接收窗口和 UDP MTU 配置、中文口令、ALPN、证书固定、ECH、文件式客户端证书，以及错误口令或指纹。两条 TCP 流经同一 QUIC 源端口，并发 UDP 关联保留独立的回包来源。TCP 可以先于目标确认发送首段数据，与固定版 Mihomo 的延迟确认兼容。Front Door 回退日志为空。[守护进程出站实机对照](app-cases/hysteria2-outbound-parity.py)

- Hysteria 2 出站支持 `ports` 列表和区间，可省略 `port`。`hop-interval` 默认 30 秒，最小 5 秒，支持以区间随机取样。鉴权完成后切换远端端口，继续使用同一个本地 UDP 套接字或 SOCKS5 UDP 关联。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **3/3** 组，覆盖 IPv4、IPv6 Salamander 和经 SOCKS5 转发。实机观察到至少两个目标端口和同一个源端口，切换后的原有 TCP 流及两条 UDP 关联均继续转发。Front Door 回退日志为空。[端口跳跃实机对照](app-cases/hysteria2-outbound-parity.py)

- 文件和 HTTP provider 可导入 `hy2://` 和 `hysteria2://`，支持明文和 Base64、默认端口、IPv6、端口列表、带宽、ALPN、Salamander 和 Go 用户信息转义。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **2/2** 组，验证两个同名节点的重命名、选择、真实 TCP/UDP 转发及订阅更新失败后保留节点。[URI 订阅实机对照](app-cases/hysteria2-outbound-parity.py)
- `hysteria2+realm://` 和 `hy2+realm://` 通过文件 provider 导入并分别选中后，固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **2/2** 组。对照覆盖 Realm 令牌和 ID 的百分号转义、HTTPS 证书验证、重复 `stun` 参数、独立 Hysteria 2 鉴权、128 KiB TCP 和真实 UDP 回显，并核对已选节点与 STUN 记录的 QUIC 源端口。Front Door 回退日志为空。[Realm 订阅实机对照](app-cases/hysteria2-realm-parity.py)

- 原生服务端在同一 QUIC 连接上接收 HTTP/3 请求及鉴权后的 TCP 流。固定版 `sing-quic` 客户端实测 IPv4 普通 UDP 和 IPv6 Salamander **2/2**，验证中文口令、默认 HTTP 404、错误口令、域名与 IPv6 目标、两条并发 TCP 流、单个目标拒绝及每流 128 KiB 回显。[Go 客户端对照探针](app-cases/fixtures/hysteria-udp-peer.go)

- 服务端支持客户端分配的 UDP 会话 ID，复用客户端同一套数据报编码与分片重组。固定版 Go 客户端在 IPv4 普通 UDP 和 IPv6 Salamander 各通过一组，验证同一 QUIC 连接上的并发 TCP 与 UDP、指向相同 IPv6 目标的两条独立关联、4 KiB 报文与空数据报、UDP 禁用通告，以及空闲到期后复用原 ID。[Go 客户端对照探针](app-cases/fixtures/hysteria-udp-peer.go)

- `listeners:` 支持 `type: hysteria2`，接入命名 TCP 和 UDP 路由、`IN-USER`、内联或文件证书、客户端证书验证、端口绑定及用户重载。固定版 Mihomo 客户端对固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **8/8** 组，覆盖 IPv4、IPv6 Salamander、SOCKS5 上游、自定义 ALPN、mTLS、缺证或错误凭据拒绝，以及重载后拒绝旧口令并接受新口令。Rust 双端另通过定速、IPv6 Salamander、mTLS 和用户重载四组。Front Door 回退日志为空。[命名入站实机对照](app-cases/hysteria2-outbound-parity.py)

- Hysteria 2 命名入站自动轮换证书和私钥文件。新的 QUIC 握手读取最近一次校验通过的配对，遇到文件暂时不匹配或私钥损坏时保留原身份。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 IPv4 普通 UDP 及 IPv6 Salamander **2/2** 组。覆盖原子替换、恢复原证书、新握手继续要求客户端证书，以及原有 TCP 流和 UDP 关联继续转发。Front Door 回退日志为空。[证书轮换实机对照](app-cases/hysteria2-outbound-parity.py)

- Hysteria 2 命名入站的 `certificate` 和 `private-key` 显式留空时，为每次启动生成一组内存中的 RSA-2048 自签名证书。固定版 Mihomo、独立 Mahoro 和 Front Door 的 IPv4 普通 UDP 与 IPv6 Salamander 各通过 **2/2** 组，核对证书类型、同次启动身份复用、重启后新身份、TCP 和 UDP 转发，以及 Salamander 监听中的客户端证书要求。Front Door 回退日志为空。[默认 TLS 身份实机对照](app-cases/hysteria2-outbound-parity.py)

- Hysteria 2 命名入站支持 `masquerade: file://`。在同一 HTTP/3 监听端口上，普通请求和鉴权失败请求可访问目录、索引和静态文件，鉴权成功后继续代理 TCP 和 UDP。固定版 Mihomo、独立 Mahoro 和 Front Door 在 IPv4 普通 UDP 和 IPv6 Salamander 下各通过 **23/23** 个 HTTP/3 响应检查，覆盖相对跳转、目录列表、条件请求、单段及多段字节范围和 128 KiB 文件传输。随后每组通过 TCP 和 UDP 转发，Front Door 回退日志为空。[HTTP/3 文件实机对照](app-cases/hysteria2-outbound-parity.py)

- Hysteria 2 命名入站支持 `masquerade: http://` 和 `https://`。HTTP/3 请求通过 `INNER` 路由到配置的上游，保留原始 Host 和路径转义，拼接上游与请求的查询参数，并流式转发请求体、响应体和尾部字段。HTTPS 上游沿用固定版 Mihomo 的证书校验和 HTTP/2 协商行为。固定版 Mihomo、独立 Mahoro 和 Front Door 在 IPv4 普通 UDP 和 IPv6 Salamander 下共通过 **84/84** 项检查，覆盖 128 KiB 上传、转发头清理、重定向、代理鉴权和路由拒绝后的 `502`。尾部字段对照忽略固定版 Mihomo 重复发送的相同值。Front Door 回退日志为空，原有 HTTP 正向代理对照通过。[HTTP(S) 反代实机对照](app-cases/hysteria2-outbound-parity.py)

- 命名入站和出站支持 `obfs: gecko`。长首部报文分成 2 到 8 段并填充，短首部报文沿用 Salamander。端口跳跃把同一报文的所有分片发往同一目标端口，接收端按实际来源隔离重组。固定版 Mihomo、独立 Mahoro 和 Front Door 交叉通过 **36/36** 组，覆盖 IPv4 默认包长、IPv6 固定包长、SOCKS5 转发和端口跳跃，每组都验证 128 KiB TCP 和两条独立 UDP 关联。另通过 **39/39** 项配置检查，固定版与 Rust 均在 `-t` 检查出站包长，在启动时拒绝非法包长的命名监听器。回环 QUIC 承载及乱序、重复分片、来源隔离和超时清理测试通过。SOCKS5 发送队列受阻后不会把上一条报文的剩余分片误发给新报文。Front Door 回退日志为空。[Gecko 实机对照](app-cases/hysteria2-outbound-parity.py) · [固定版 Gecko](https://github.com/MetaCubeX/sing-quic/blob/1c242664697a/hysteria2/gecko.go)

- Linux 的 `controller-ech` 构建通过 OpenSSL 4 为 Hysteria 2 命名入站启用 QUIC `ech-key`，QUIC 传输继续使用 Quinn。固定版 Mihomo、独立 Mahoro 和 Front Door 共通过 **20/20** 组，覆盖内联 ECH、IPv6 Salamander、自定义 ALPN、双向 TLS、无 ECH 客户端、过期 ECH 密钥和缺少客户端证书。三套构建均通过同一 config ID 下的多密钥、密钥与证书独立轮换以及坏文件保留上一组配置。轮换前建立的 TCP 流和 UDP 关联继续转发，Front Door 回退日志为空。另用 RFC 9001 和 RFC 9369 向量核对 QUIC v1/v2 短包和密钥更新。[QUIC ECH 实机对照](app-cases/hysteria2-outbound-parity.py)

## Hysteria 2 Realm rendezvous

- `listeners:` 支持 `type: hysteria2-realm`。同名监听器的多个端口共享注册、心跳、SSE、连接请求及应答。实测覆盖令牌与会话权限、全局与每个来源 IP 的注册上限、可信代理请求头、会话 60 秒过期及断开请求后重用 nonce。连接请求在 10 秒内收不到新地址时返回发出请求时服务端记录的地址。重载后已有 HTTP 连接保留原会话，新的连接使用新配置。
- 固定版 Mihomo、独立 Mahoro 和 Front Door 均通过 HTTP、IPv6 HTTPS、客户端证书和 ECH 对照，并沿用固定版 Realm 的 HTTP/1.1 协商行为。固定版 Mihomo 的 Hysteria 2 客户端与服务端通过这三个 rendezvous 实例和本地 STUN 完成协商，随后均通过 128 KiB TCP 和真实 UDP 回显。Front Door 回退日志为空。[Realm 实机对照](app-cases/hysteria2-realm-parity.py)

- Realm 端点的 STUN 发现与 UDP 打洞底层已迁移。**5/5** 项验证覆盖 IPv4 和 IPv6、STUN 事务 ID 校验和重传、重复映射去重、匹配 nonce 的 HELLO/ACK 双向互通，以及 IPv4 相邻映射端口的扩展边界。打洞前后沿用同一个 UDP 套接字，实际地址由收到的握手报文确定。[Go 对照探针](app-cases/fixtures/hysteria-realm-peer.go) · [固定版 STUN](https://github.com/MetaCubeX/sing-quic/blob/1c242664697a/hysteria2/realm/stun.go) · [固定版打洞](https://github.com/MetaCubeX/sing-quic/blob/1c242664697a/hysteria2/realm/punch_engine.go)

- Hysteria 2 出站支持 `realm-opts`。固定版 Mihomo、独立 Mahoro 和 Front Door 对固定版 Mihomo 入站各通过 **6/6** 组，覆盖 IPv4、IPv6 Salamander、双栈 STUN、SOCKS5 拨号代理、307 重定向和启用双向 TLS、证书固定及独立证书验证名的 HTTPS。每组均通过 128 KiB TCP 和真实 UDP 回显，并核对 QUIC 沿用 STUN 观测到的源端口。三种二进制的 `-t` 校验共 **12/12**，覆盖启用、禁用、缺少控制服务器 URL 和端口跳跃冲突。Front Door 回退日志为空。[Realm 出站实机对照](app-cases/hysteria2-realm-parity.py)

- Hysteria 2 命名入站在重载时等待 QUIC 驱动释放 UDP 句柄。固定版 Mihomo、独立 Mahoro 和 Front Door 分别通过普通和 Salamander 监听器各 **7/7** 项同端口重载，含原配置复用及变更后重新绑定。释放单测覆盖普通、Salamander 与 Realm 套接字，固定版客户端的 TCP、UDP 和 Realm 互通也通过。
- Hysteria 2 命名入站按 Go 整数规则读取 `max-idle-time` 并用于判断监听器是否需要重建。QUIC 空闲超时沿用参考实现的传输层默认值。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **33/33** 项文件、标准输入和 Base64 校验，以及 **7/7** 次重载检查。
- Hysteria 2 命名入站在配置检查时校验混淆字段类型，在启动监听器时校验密码和混淆方式。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **42/42** 项文件、标准输入和 Base64 用例，另验证 6 种启动错误、重载后恢复及普通、Salamander、Gecko 的真实 TCP/UDP 流量。Front Door 回退日志为空。
- Hysteria 2 入站传输层已支持 Realm 与 QUIC 共用 UDP 套接字。固定版 Go 对端在 IPv4、IPv6 Salamander 和双栈监听各通过一组测试。每组在同一端口上并行运行 STUN 发现及重传、两个独立 nonce 的 UDP 打洞和 Hysteria 2 TCP/UDP 转发，核对实际报文源端口。Realm 报文先于 QUIC 混淆解码分流。[固定版 Go 对照测试](../crates/mahoro-transport/src/hysteria2/server.rs)

- Hysteria 2 命名入站支持 `realm-opts`。固定版 Mihomo 客户端对固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **6/6** 组，覆盖 IPv4、IPv6 Salamander、双栈 STUN、控制请求经 SOCKS5 上游、307 重定向和 HTTPS 双向 TLS。独立 Mahoro 与 Front Door 各通过一组 Rust 双端实机，共 **20/20** 组。每组均转发 128 KiB TCP 和真实 UDP，并核对 STUN 使用监听端口。配置校验 **9/9**，覆盖缺少控制服务器 URL、Realm ID 或 STUN 服务器时拒绝启动该监听器。三套二进制均通过注册、心跳、会话失效后重新注册、切换 SSE 和重载后停止心跳。两套 Rust 构建在移除监听器时向 rendezvous 注销会话，固定版 Mihomo 在同一用例中未发送注销请求。Front Door 回退日志为空。[Realm 入站实机对照](app-cases/hysteria2-realm-parity.py)
- 反复运行固定版 Go 的共用套接字传输探针时，空 UDP 数据报回显偶发超时。该现象在 `bbdff85` 的探针构建中也可复现。[探针](app-cases/fixtures/hysteria-udp-peer.go)

## ShadowQUIC

- 命名监听器 `listener/shadowquic/` 已按 ADR-003 完成原生验证。入站按原始 UTF-8 匹配显式或从上游地址推导的主机名。出站去掉末尾的点，保留 SNI 的原始拼写。仅 Quinn 和 rustls 内部使用经 IDNA 转换并校验的 DNS 名。固定版 Mihomo、独立 Mahoro 与 Front Door 在 Linux 回环上交叉作为客户端和服务端，QUIC v1/v2 连续两轮各 **162/162**。匹配时核对 TCP 和 UDP 回显，Punycode、大小写或 Unicode 组合形式不匹配时核对上游收到 QUIC Initial。两个 Rust 入口的应用回放各 **20/20**，Front Door 回退 **0/20**。[域名对照](app-cases/shadowquic-unicode-sni-parity.py) · [JLS 补丁](../vendor/rustls-jls/MAHORO.md)
- 本轮复验 SNI 和 ALPN 重载 **6/6**、分片 Initial **42/42**、入站 0-RTT **38/38**、认证连接路径迁移 **18/18**、上游路径迁移 **12/12**，直连和 SOCKS5 交叉转发各 **36/36**。[入站对照](app-cases/shadowquic-inbound-parity.py) · [出站对照](app-cases/shadowquic-outbound-parity.py)
- 单条可靠 UDP 子流被对端正常停止后，关联继续服务其他目标。QUIC v1/v2 的三入口共通过六组，核对后续回包与原关联 ID。 [独立子流回放](app-cases/shadowquic-packet-stream-stop-parity.py)
- ShadowQUIC 出站按 `ip-version` 和 `tcp-concurrent` 选择候选地址。直连与 SOCKS5 各 30 项对照通过，覆盖双栈竞速、单栈多地址和代理服务器专用 DNS。只提供 IPv4 监听时，首选 IPv6 的三个入口均约 300 毫秒回退。QUIC v1/v2 版本重试与 0-RTT 回归通过。 [地址回放](app-cases/shadowquic-address-parity.py)
- ShadowQUIC 出站保活服从协商的空闲期限。三个入口各通过默认禁用、短间隔和长间隔六项对照，验证长时间空闲后复用同一连接。三入口也通过 1.4 秒远端期限的对照。固定版的 5 秒远端下限和按探测超时调整的保活间隔已接入原生 QUIC。 [保活回放](app-cases/shadowquic-keepalive-parity.py)
- `max-open-streams` 为负时，ShadowQUIC 出站不给对端发起双向或单向流的额度。省略或显式零保留 1,024 条。三个入口共通过 30 项，原有出站 TCP 正常。命名监听器和出站的 `max-datagram-frame-size: -1` 允许向支持 DATAGRAM 的对端单向发送，双方仍可用可靠流承载 UDP。24 项回放核对单向收发、可靠 UDP 和存量 TCP。 [流额度回放](app-cases/shadowquic-stream-limit-parity.py) · [DATAGRAM 回放](app-cases/shadowquic-datagram-limit-parity.py)
- 命名 ShadowQUIC 对 ALPN 的标量、映射和无效列表项返回固定版错误。显式空列表仍用默认 h3，但触发监听器替换。三个入口各通过 141 项配置检查和 QUIC v1/v2 的存量流及重连检查。 [配置回放](app-cases/shadowquic-listener-config-parity.py) · [重载回放](app-cases/shadowquic-upstream-sni-parity.py)

- QUIC Brutal 控制器按目标速率安排发送，使用近期 ACK 和丢包数补偿速率。发送窗口、初始突发和下一次发送时间的 **11/11** 组取样与固定版 Mihomo 一致。模拟丢包测试验证重传和速率补偿，QUIC v1/v2 的 JLS 回环各传输双向 128 KiB。[复测命令](../vendor/quinn-proto-jls/README.md)
- ShadowQUIC 入站和出站从握手开始采用固定版 JLS QUIC 的默认 NewReno。首个 RTT 样本前按 100 ms 估算，初始拥塞窗口为 32 个 1280 字节包。固定版 Go 的 **18/18** 个检查点核对初始发包、ACK 延迟校正、跨包号空间的迟到 ACK、Retry 取样、MTU 增长和恢复。模拟握手验证 200 ms、400 ms 两级探测退避及 Retry 的 5 ms 取样下限，首次 Initial 已超时时跳过 Retry 取样。QUIC v1/v2 默认配置的本机对照直连与 SOCKS5 各 **36/36**，两个并发 TCP 流各回显 10 MiB，并验证两种 UDP 模式。显式拥塞控制与带宽协商回归共 **72/72**，0-RTT 回归 **54/54**。Front Door 回退日志为空。[固定版发送选择](https://github.com/MetaCubeX/jls-quic-go/blob/732f2fc9a34d/internal/ackhandler/sent_packet_handler.go) · [RTT 估算器](https://github.com/MetaCubeX/jls-quic-go/blob/732f2fc9a34d/internal/utils/rtt_stats.go) · [Go 轨迹](app-cases/fixtures/shadowquic-default-congestion-trace.txt) · [实机对照](app-cases/shadowquic-outbound-parity.py)
- 命名 ShadowQUIC 入站省略 `congestion-controller` 或传入空 YAML 值时选择 BBR Meta v2，显式空字符串保留 JLS NewReno。固定版 Mihomo、独立 Mahoro 和 Front Door 在 QUIC v1/v2 上核对了三种配置的首批确认前发送量，并逐字节验证完整的 256 KiB 业务响应。Front Door 回退日志为空。
- 命名 ShadowQUIC 的 `jls-upstream` 映射必须包含 `addr`，且同组字段错误按固定版顺序报告。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **60/60** 项文件、标准输入和 Base64 校验。空地址通过配置检查，启动监听器时返回对应错误。[配置对照](app-cases/shadowquic-listener-config-parity.py)
- 命名 ShadowQUIC 的 `quic-versions` 按固定版要求使用列表，成员类型错误会报告索引。扩展配置对照在固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **93/93** 项。结构错误重载返回 400，并保留现有监听器和配置。不受支持的版本值通过配置检查，在启动监听器前报告错误。重载应用其他配置并关闭被替换的监听器，恢复配置的行为与固定版一致。文件、标准输入、Base64、PUT、SIGHUP 和控制面日志均通过对照，Front Door 回退日志为空。[配置对照](app-cases/shadowquic-listener-config-parity.py)
- 命名 ShadowQUIC 在监听器启动时从上游主机名推导 SNI。省略、null 和空字符串之间重载会保留连接，改为显式配置相同主机名会替换监听器。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 108 项配置检查和两项 QUIC v1/v2 实机对照，覆盖现有流、新连接和启动失败后的恢复。[SNI 重载对照](app-cases/shadowquic-upstream-sni-parity.py)
- ShadowQUIC 入站和出站显式选择 `cubic` 或 `new_reno` 时，在 JLS 建连后启用 Mihomo 对应的发送器。两种模式的初始拥塞窗口均为 32 个 1280 字节包。固定版 Go 的 **108/108** 个检查点与 Rust 一致，覆盖混合慢启动、应用受限、拥塞恢复、MTU 增长和长 RTT 下的发包等待。模拟链路丢包后，两种控制器均缩小窗口并传完 192 KiB。QUIC v1/v2 的本机互通直连与 SOCKS5 各 **36/36**，每组两个并发 TCP 流各回显 10 MiB，并验证 DATAGRAM 或可靠流 UDP。带宽协商回归 **36/36**，Front Door 回退日志为空。[固定版发送器](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/congestion/cubic_sender.go) · [Go 轨迹](app-cases/fixtures/shadowquic-cubic-trace.txt) · [实机对照](app-cases/shadowquic-outbound-parity.py)
- ShadowQUIC 入站和出站支持 `bbr_meta_v1`，在已建立的 JLS 连接上应用控制器。未设置或将 `cwnd` 设为零时采用 32 个 1280 字节包的初始窗口。固定版 Mihomo 的 **48/48** 个轨迹点精确匹配，覆盖初始窗口、发包时机、丢包恢复、RTT 探测和退出启动阶段。三套二进制交叉互通，QUIC v1/v2 和两种 UDP 模式在直连与 SOCKS5 各通过 **36/36** 组，单条流双向回显 768 KiB。Front Door 回退日志为空。[固定版控制器](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/congestion/bbr_sender.go) · [实机对照](app-cases/shadowquic-outbound-parity.py)
- ShadowQUIC 入站和出站支持 `bbr_meta_v2` 及 `bbr` 别名，接受 `conservative`、`standard` 和 `aggressive`，未知 profile 沿用 `standard`。**120/120** 个固定版 Go 轨迹点核对窗口、发包时机、速率、丢包恢复、MTU 变化和 RTT 探测。三套二进制在 QUIC v1/v2 下交叉验证，直连与 SOCKS5 各 **108/108** 组通过，涵盖三种 profile、两种 UDP 模式及同一条 TCP 流的 768 KiB 回显。Front Door 回退日志为空。[固定版控制器](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/congestion_v2/bbr_sender.go) · [实机对照](app-cases/shadowquic-outbound-parity.py)
- QUIC 可按连接切换拥塞控制器，切换时保留流、RTT 和在途数据。QUIC v1/v2 的 JLS 回环在同一条已认证流上从 CUBIC 切到 Brutal 并完成双向传输。依赖测试 **367/367**，文档测试 **3/3**。[复测命令](../vendor/quinn-proto-jls/README.md)
- ShadowQUIC 命名监听器支持完整的接收速率协商。按客户端声明的接收带宽启用 Brutal 时，`up` 限制服务端发送速率。自动模式返回 `rxAuto` 并切换到配置的 BBR Meta v2 profile。要求固定客户端带宽时，零速率请求结束协商流，业务连接继续使用。固定版 Mihomo、独立 Mahoro 和 Front Door 通过 QUIC v1/v2 的 **48/48** 组实测，覆盖八种监听器配置、无效帧、重复协商、连接隔离和同一连接从限速切到自动模式。Front Door 回退日志为空。[入站实机对照](app-cases/shadowquic-inbound-parity.py) · [固定版协商](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/shadowquic/server.go#L119-L147)
- ShadowQUIC 在 JLS 鉴权成功、对端缺少 `version_information` 时兼容固定版 Mihomo 的 QUIC v2 密钥更新标签。标准 v2 对端使用 RFC 9369 的派生标签。实机通过 **18/18** 组强制更新用例，涵盖 AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305 和两个 QUIC 版本。固定版 Mihomo 与独立 Mahoro、Front Door 双向通过 **8/8** 组 768 KiB 回传。入站 Brutal 的 **18/18** 组实测均完成跨实现限速回传，Front Door 回退日志为空。[密钥更新与限速实机对照](app-cases/shadowquic-inbound-parity.py) · [RFC 9369 §3.3.2](https://www.rfc-editor.org/rfc/rfc9369.html#section-3.3.2)
- `quinn-proto-jls` 0.4.1 的本地依赖支持显式选择 QUIC v2，接入 v2 长包头、Retry 完整性和握手版本校验。QUIC v1/v2 各通过四组回环实测，覆盖固定版 mihomo 双向 JLS 鉴权、错误密码、Retry 及 TCP CONNECT。依赖测试通过 **363/363**，文档测试通过 **3/3**。 [依赖与复测命令](../vendor/quinn-proto-jls/README.md) · [实机对照](app-cases/shadowquic-carrier-parity.py)
- ShadowQUIC 规则重载后，同一条已认证 sing-mux 载体上的新 TCP 子流和新 UDP 关联使用当前规则。普通 ShadowQUIC UDP 关联在首个数据报时选路，重载前已转发的关联继续经原路径。三个入口各通过两项 QUIC v1/v2 复用对照和四项普通 DATAGRAM/流式 UDP 对照，直连与经 SOCKS5 的常规 TCP/UDP 矩阵各通过 36 项。[复用重载对照](app-cases/shadowquic-mux-routing-reload-parity.py) · [UDP 重载对照](app-cases/shadowquic-udp-routing-reload-parity.py)
- `type: shadowquic` 出站可在同一条 JLS QUIC 连接上复用 TCP 和 UDP。固定版 mihomo、独立 Mahoro 和 Front Door 的 **12/12** 组对照覆盖 v1/v2、DATAGRAM 和可靠流、IPv4/IPv6 多目标、空数据报、并发关联和关闭后重建。已接入 ALPN、保活、流数、接收窗口、DATAGRAM 帧上限、MTU 发现及 Cubic/NewReno。[ShadowQUIC 出站实机对照](app-cases/shadowquic-outbound-parity.py) · [mihomo 配置](https://wiki.metacubex.one/en/config/proxies/shadowquic/)
- ShadowQUIC 出站支持 `up` 和 `down` 带宽协商。每条新连接独立协商，业务 TCP 和 UDP 可以先于应答传输。固定模式取本地和对端发送限制，自动模式切到配置的 BBR Meta v2 profile。无效应答或超时保留当前控制器和业务流。直连与 SOCKS5 各 **60/60** 组对照通过，十秒超时 **6/6** 通过，实际入站与出站交叉互通直连和 SOCKS5 各 **36/36** 组。Front Door 回退日志为空。[协商实机对照](app-cases/shadowquic-inbound-parity.py) · [双向实机对照](app-cases/shadowquic-outbound-parity.py) · [固定版协商](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/shadowquic/client.go#L55-L94)
- ShadowQUIC 命名入站和出站默认按已读字节与 RTT 扩大接收窗口。流窗口从 1.5 MiB 起、最高 15 MiB，连接窗口从 6,710,886 字节起、最高 64 MiB。显式非零窗口保持固定。流控帧与固定版 Go 的 **14/14** 个检查点一致，覆盖扩容阈值、RTT 未知、上限、固定窗口和流与连接联动。QUIC v1/v2 在本机直连与 SOCKS5 各通过 **36/36** 组，两个并发 TCP 流各回显 10 MiB，并验证两种 UDP 模式。Front Door 回退日志为空。[固定版流控器](https://github.com/MetaCubeX/jls-quic-go/blob/732f2fc9a34d/flow_controller_base.go) · [Go 轨迹](app-cases/fixtures/shadowquic-window-trace.txt) · [实机对照](app-cases/shadowquic-outbound-parity.py)
- ShadowQUIC 出站支持 `dialer-proxy`，与 DoQ 共用有界 UDP 转发队列。SOCKS5 上游的 **12/12** 组对照覆盖 QUIC v1/v2 与两种 UDP 模式，并用上游连接记录核对 QUIC 只占用一条 UDP 关联。直连和代理用例的 Front Door 回退日志均为空，DoQ 直连与 `respect-rules` 路由回归通过。 [ShadowQUIC 代理拨号对照](app-cases/shadowquic-outbound-parity.py) · [DoQ 路由对照](app-cases/dns-quic-routing-parity.py)
- 命名 ShadowQUIC 入站接入真实 TCP/UDP 隧道、`IN-USER` 和控制面连接信息。三个二进制交叉作为客户端和服务端，固定 QUIC v1/v2 各跑两种 UDP 模式，**36/36** 通过。普通 QUIC 和错误凭据经 `jls-upstream` 进入原生 UDP 路由，支持按规则选路、显式代理及转发限速。**6/6** 组对照通过普通 QUIC 转发、经 SOCKS5 代理和同端口凭据重载。[认证流量实机对照](app-cases/shadowquic-outbound-parity.py) · [转发和重载实机对照](app-cases/shadowquic-inbound-parity.py)
- 命名 ShadowQUIC 监听器会跨多个 QUIC Initial 重组 ClientHello，等 JLS 鉴权完成后才发送握手数据。普通 QUIC 或密码错误的连接按接收顺序向 `jls-upstream` 转发原始数据报。固定版 Mihomo、独立 Mahoro 和 Front Door 在 v1/v2 上共通过 **42/42** 组实测，覆盖有序、乱序、重复数据报、鉴权成功与失败，以及 133 个数据报触发的上游队列压力。普通分片用例逐字节核对转发内容，压力用例验证队列满后连接仍可经重传完成。Front Door 回退日志为空。[分片实机对照](app-cases/shadowquic-inbound-parity.py) · [RFC 9000 §7.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.5)
- ShadowQUIC 命名入站在客户端新地址通过路径校验后保留原拥塞控制器，重新估算 RTT 和 MTU，并重发旧路径上未确认的可靠数据。新路径校验超时后恢复上一个已验证路径。固定版 Go 的前后快照核对窗口保留和 RTT 重置，模拟链路还验证未确认流数据续传、路径回退及校验期间切换控制器。固定版 Mihomo、独立 Mahoro 和 Front Door 的 **18/18** 组本机对照覆盖 QUIC v1/v2、默认 NewReno、CUBIC 和 BBR Meta v2。客户端先换 IPv4 地址再换 UDP 端口，原 TCP 流连续回显 384 KiB，控制面确认新开流使用新地址。Front Door 回退日志为空。[固定版恢复逻辑](https://github.com/MetaCubeX/jls-quic-go/blob/732f2fc9a34d/internal/ackhandler/sent_packet_handler.go#L1177-L1200) · [Go 轨迹](app-cases/fixtures/shadowquic-migration-trace.txt) · [实机对照](app-cases/shadowquic-inbound-parity.py)
- `jls-upstream` 支持普通 QUIC 客户端换 UDP 地址。监听器为新地址打开独立上游关联，先转回上游回包，再等客户端后续包成功发往上游以及上游再次回包，随后启用新路径。原路径仍可转发，由上游 QUIC 验证迁移。固定版 Mihomo、独立 Mahoro 和 Front Door 的 **12/12** 组实机对照覆盖 v1/v2、直连和 SOCKS5 UDP，同一条双向流跨两次客户端换端口验证回显，控制面同时保留三条上游关联。Front Door 回退日志为空。[路径迁移实机对照](app-cases/shadowquic-inbound-parity.py) · [RFC 9000 §9](https://www.rfc-editor.org/rfc/rfc9000.html#section-9)
- JLS 客户端认证后可查询连接的丢包数、发送包数、毫秒 RTT 和当前 MTU。QUIC v1/v2 的 **6/6** 组实机对照校验返回长度和字节序、数据传输后发送包数递增，以及未知扩展和用户管理返回 `NotAvailable`。 [连接统计实机对照](app-cases/shadowquic-inbound-parity.py)
- ShadowQUIC 监听器把本地不支持的 QUIC 版本探测转发到 `jls-upstream`。上游接受普通 QUIC 后继续转发，上游返回 Version Negotiation 时保留客户端切换版本后进行 JLS 鉴权的机会。**12/12** 组实测覆盖 v1/v2 双向探测、普通 QUIC 回包及固定版 Mihomo 客户端重新鉴权。 [版本探测实机对照](app-cases/shadowquic-inbound-parity.py)
- ShadowQUIC 的上游回落分别维护内层 UDP 路由和外层转发。内层沿用 60 秒空闲回收，外层 120 秒期限由客户端发送或有效上游回包刷新。固定版 Mihomo、独立 Mahoro 和 Front Door 的 QUIC v1/v2 共 **6/6** 组均在 60.01–60.03 秒移除原 Inner 连接记录，并在同一条 QUIC 流上回显，控制面显示新关联。Front Door 回退日志为空。[上游空闲回放](app-cases/shadowquic-inbound-parity.py)
- ShadowQUIC 的 `quic-versions` 保留配置顺序并消除重复别名，单个监听器可同时接收 v1/v2。出站按首选版本发起连接，收到可用的 Version Negotiation 后，在原 UDP 套接字上重试并重新完成 JLS 鉴权。Rust 对端提供 `version_information` 时会核对协商结果。固定版 Mihomo 省略该字段，仍可通过 JLS 鉴权互通。直连和 SOCKS5 拨号各 **36/36** 组通过，覆盖首选版本、协商重试后 TCP 与两种 UDP 模式及三种二进制的交叉互通。三个双版本监听器均通过实测。 [版本协商实机对照](app-cases/shadowquic-inbound-parity.py) · [QUIC 版本协商](https://www.rfc-editor.org/rfc/rfc9368.html)
- 命名 ShadowQUIC 入站默认启用 `zero-rtt`，并支持显式关闭。有状态 TLS 缓存会一次性消费票据，JLS 认证通过后才将早期流量送进隧道。v1 与 v2 的票据分开保存。固定版 Mihomo 通过 **10/10**，独立 Mahoro 和 Front Door 各通过 **14/14**，覆盖默认与显式启用、显式关闭、同端口关闭后重新启用，以及 Rust 监听器的跨版本拒绝。拒绝后可在已认证的连接上以 1-RTT 继续。 [0-RTT 实机对照](app-cases/shadowquic-inbound-parity.py) · [QUIC v2 票据规则](https://www.rfc-editor.org/rfc/rfc9369.html#section-5)
- ShadowQUIC 关闭监听器时等待 QUIC 驱动和转发写入任务释放旧 UDP 套接字。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **16/16** 次同端口重载，覆盖 QUIC v1/v2、拒绝旧票据和重载后恢复 1-RTT 流量。常规流量对照共 **6/6**，Front Door 回退日志为空。
- ShadowQUIC 出站仅使用通过 JLS 鉴权的会话票据。固定版在票据被拒时会取消接收任务，下一次请求重新拨号。探针同时监听旧连接和新握手，核对旧请求收到 EOF、新连接只收到新请求的内容。固定版、独立 Mahoro 和 Front Door 的 QUIC v1/v2 直连共 **34/34**、SOCKS5 拨号 **30/30**、入站 **38/38**，覆盖 TCP、两种 UDP 模式、拒绝与恢复。密钥更新回归通过，应用回放 **20/20**，回退 **0/20**。[0-RTT 实机对照](app-cases/shadowquic-inbound-parity.py) · [对端](app-cases/fixtures/shadowquic-carrier/src/main.rs)

## TUIC

- TUIC v5 命令的线格式已迁移，鉴权、连接、UDP 包、解除关联和心跳的编码与固定版 Go 一致。解码沿用参考实现的读取方式：不校验版本字节，未知地址类型不读地址但仍读端口，字段完全缺失时报 `EOF`、读到一半时报 `unexpected EOF`。参考实现计算包头开销时漏掉 2 字节的长度字段，`PacketOverHead` 为 27、`MaxFragSize` 为 1170，Rust 保留这两个值。原生 UDP 分片与固定版 Go 经 QUIC 实际发出的数据报逐字节一致，257 个分片时分片总数按字节截断为 1。重组按包 ID 缓存 10 秒，分片总数变化时重新开始，重复分片被忽略。Go 向量覆盖 **6/6** 组命令编码、**8/8** 组连接目标、**5/5** 组 UDP 目标、**21/21** 组解码、**5/5** 组分片和 **27/27** 步重组。分片大小为 0 时 Rust 不发送，参考实现会除零崩溃；缓存过期按单调时钟计算，参考实现按整秒。[线格式探针](app-cases/fixtures/tuic-v5-wire-probe_test.go) · [固定版协议](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/v5/protocol.go)
- TUIC v5 客户端已迁移。每个客户端维持一条 QUIC 连接，建连后以 UUID 为标签、密码为上下文导出 TLS 密钥，用于鉴权。TCP 流写入连接命令后直接转发。参考实现的流没有 `CloseWrite`，转发一侧读完时 Go 会整体关闭该流，所以 `shutdown` 同样结束发送并以代码 0 停止接收，之后的读取返回本地取消错误。UDP 关联使用随机 ID。原生模式按 `max-udp-relay-packet-size` 或 QUIC 数据报上限分片，QUIC 模式每个包占一条单向流。收到的包先写入该关联的字节流，再解码和重组。打开的流数达到上限时，连接池改用新客户端；TCP 和 UDP 各用各的客户端。quic-go 的连接错误都经 `Unwrap` 链到 `net.ErrClosed`，而它实现了 `net.Error`，所以任何连接错误（包括服务端主动关闭和鉴权失败）都会让下一次请求重新建连；流错误和流数上限不会。连接已被对端关闭时不再本地关闭，读取方仍看到对端的关闭原因。与固定版 Go 服务端互通 **4/4**：IPv4 原生中继和 IPv6 QUIC 中继下，域名、IPv4、IPv6 三种 TCP 目标各回显 128 KiB；UDP 覆盖 5 字节、3000 字节分片和 IPv4 映射地址。另外核对了鉴权失败的关闭码、失败后重新建连，以及流数达到上限时换用新客户端。连接、流计数、UDP 关联输入和流类型与 v4 共用 `tuic/types.rs`。[Go 服务端](app-cases/fixtures/tuic-peer.go)
- TUIC v4 已迁移线格式和客户端。鉴权发送 `token` 的 BLAKE3 哈希，UDP 关联 ID 为 32 位，UDP 包不分片，原生模式下超过 `max-udp-relay-packet-size` 的包直接报 `DATAGRAM frame too large`。地址构造与 v5 相同，但没有 `ATYP_NONE`，任何类型都带端口。v4 服务端对每个连接命令回复 `Response`：客户端默认在 `request-timeout` 内等待回复后才返回流；开启 `fast-open` 时立即返回，首次读取再等待。回复失败（`0xff`）报 `connect failed`，其他回复码都视为成功；读取失败会关闭该流，之后的读取都返回同一错误，但不替换连接。参考实现只为 UDP 客户端读取数据报（原生模式）或单向流（QUIC 模式），所以纯 TCP 客户端在连接被关闭后，要等下一次开流失败才重新建连。错误 token 时，每次请求交替出现“建连后回复失败”和“开流失败并丢弃连接”，Rust 相同。Go 向量覆盖 **4/4** 组 token 哈希、**9/9** 组命令编码、**8/8** 组连接目标、**5/5** 组 UDP 目标、**26/26** 组包解码和 **9/9** 组回复解码。与固定版 Go 服务端互通 **4/4**：IPv4 原生中继加等待回复、IPv6 QUIC 中继加 `fast-open` 的 TCP 回显与 UDP 往返，错误 token、失败回复和回复超时。Go 服务端同时接受 v4 token 与 v5 用户，`refused.example` 的连接命令回复失败，`slow.example` 一秒后才回复。[线格式探针](app-cases/fixtures/tuic-v4-wire-probe_test.go) · [固定版协议](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/v4/protocol.go)
- TUIC 出站（`type: tuic`）已接入，配置了 `token` 时走 v4，否则走 v5。默认值与参考实现一致：ALPN `h3`，`heartbeat-interval` 10 秒，`max-udp-relay-packet-size` 1252，`max-open-streams` 100（客户端按 90 计，服务端可开 110 条流），`cwnd` 32。DATAGRAM 帧上限默认为包大小加 27，最大 1400，包大小再按帧上限减 27 重算并封顶 1170。`recv-window-conn` 设流窗口，`recv-window` 设连接窗口，未设时初始为 15 MiB、64 MiB 的十分之一。`ip` 只替换拨号地址，SNI 仍默认用 `server`；`disable-sni` 不发送 SNI 并跳过默认校验，指纹和 `name-cert-verify` 仍生效。参考实现只解析 `ech-opts` 而不使用，Rust 相同；参考实现没有会话缓存，`reduce-rtt` 不会产生 0-RTT，Rust 也关闭了 TLS 会话恢复。quic-go 会把 keep-alive 间隔压到协商空闲超时的一半，vendored quinn 为此新增可选开关 `keep_alive_within_idle_timeout`，TUIC 启用；初始包大小按 quic-go 取 1280。`udp-over-stream` 版本 0 和 1 走旧版 UoT，2 走 v2，其他值报与 Go 相同的错误；v2 请求头由 Rust 先行写出，参考实现随首个包写出，服务端收到的内容相同。服务端返回的 UDP 源地址沿用 Go 的处理：地址字节为 4 或 16 字节时视为 IP，其他长度在 Go 中是无效地址，Rust 记为 `0.0.0.0` 加原端口。v4 的 `request-timeout` 默认 8000 毫秒，包大小不封顶 1170，也不做下限处理。守护进程实机对照固定版 Mihomo、独立二进制和 Front Door 各 **13/13**，比较固定版 Go 服务端看到的连接数、SNI 与 ALPN、TCP 目标与关闭、UDP 目标与长度和 UoT 请求，覆盖受信 CA、IPv6 跳过校验加 QUIC 中继与两条流上限、指纹加禁用 SNI、`name-cert-verify` 加 `dialer-proxy` 和 BBR、ECH 选项、两种 UoT、错误指纹（各 20 次握手）和错误密码（每次请求重新建连），以及 v4 的原生中继、IPv6 QUIC 中继加 `fast-open`、UoT v2 加 `fast-open` 和错误 token（两次请求共 10 条连接）。Front Door 回退日志为空。[实机对照](app-cases/tuic-outbound-parity.py) · [固定版出站](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/adapter/outbound/tuic.go)
- TUIC v4 和 v5 服务端传输层已迁移。单个 QUIC 端点可同时接受 v4 token 与 v5 UUID 用户，按首字节分派双向流、单向流和数据报。连接进入 0.5-RTT，握手完成（或超过握手空闲超时）后再按 `authentication-timeout` 计时，超时以 `0xfffffff2` 关闭，鉴权失败以 `0xfffffff1` 关闭。鉴权完成前到达的 `Connect` 与 UDP 包排队等待鉴权结果；v4 接收或拒绝 TCP 请求时先写出 `Response` 帧再移交流，v5 传递连字符小写 UUID 作为用户名并支持原生分片重组与回包分片，`Dissociate` 立即关闭对应关联与回写。同时修复 OpenSSL QUIC 服务端密钥导出以支持任意二进制标签（TUIC v5 16 字节 UUID）。固定版 Go 客户端在 IPv4 与 IPv6 双栈下与 Rust 服务端互通 **2/2**，覆盖 v5 原生分片与 QUIC 模式 UDP、128 KiB TCP、v4 普通与 `fast-open` TCP、拒绝目标及两种 UDP 模式；原生单元测试覆盖错误凭据、鉴权超时、先发 `Connect` 后鉴权、心跳与 `Dissociate`。[Go 客户端探针](app-cases/fixtures/tuic-client-probe.go) · [固定版服务端](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/tuic/server.go)
- TUIC 命名入站（`type: tuic`）和顶层 `tuic-server:` 已接入守护进程与控制面。命名入站要求配置 `certificate` 与 `private-key` 字段（显式留空时生成内存 RSA-2048 自签名证书），支持多端口绑定失败回滚、证书文件热轮换、mTLS、`ech-key`、自定义 ALPN、拥塞控制、`mux-option`（sing-mux / UoT v2）与 `rule`/`proxy` 路由覆盖。顶层 `tuic-server:` 支持逗号分隔的 IPv4/IPv6 多地址、`DEFAULT-TUIC` 入站名、`GET /configs` 精确字段与归一化默认值（`cwnd: 32`、`max-udp-relay-packet-size: 1373`）、`PUT /configs`（非强制保留、强制替换）与 `PATCH /configs` 部分合并、停用和按 `LastTuicConf` 重启。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **16/16** 项命名入站用例与 **8/8** 项逐字段一致的控制面快照；Linux `controller-ech` 构建三套二进制均通过 TUIC v4/v5 QUIC ECH 实机对照，Front Door 回退日志均为空。[TUIC 入站实机对照](app-cases/tuic-inbound-parity.py) · [固定版入站](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/listener/tuic/server.go)
- 命名 TUIC 的 `congestion-controller` 省略或设为 `null` 时选择 BBR Meta v2，显式空字符串和其他名称按固定版的选择规则处理。六组配置对照通过，三套程序各通过命名入站 **16/16** 项和全局入站 **8/8** 项控制面快照。
- TUIC 在重载或关闭时等待 QUIC 驱动释放 UDP 套接字。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **8/8** 次同端口重载，重载前后均以固定版客户端实测 v4/v5 TCP 与 UDP。命名入站各通过 **16/16** 项，全局入站各核对 **8/8** 项控制面快照。Front Door 回退日志为空。
- 文件和 HTTP provider 可导入 `tuic://` 订阅链接，按用户信息中是否含 `:` 区分 v5（`uuid` + `password`）与 v4（`token`），支持 Base64、IPv6、同名节点去重以及 `congestion_control`、`alpn`、`sni`、`disable_sni=1`、`udp_relay_mode` 查询项，并沿用参考实现忽略 `allow_insecure`。固定版 Mihomo、独立 Mahoro 和 Front Door 在 [TUIC 出站实机对照](app-cases/tuic-outbound-parity.py) 中各通过 v5/v4 订阅导入与真实 TCP/UDP 转发，Front Door 回退日志为空。

## VLESS UDP

- [实机对照](app-cases/vless-udp-parity.py) **5/5**，覆盖默认 XUDP、显式 `packetaddr`、`packet` 别名、TCP/WebSocket/HTTPUpgrade 和 SOCKS5 `dialer-proxy`。两种数据报模式均验证 IPv6、Hosts 解析、多目标、流量统计和连接关闭。
- 命名 VLESS 入站接通明文与 TLS，按 UUID 或映射后的字符串凭据鉴权。参考 mihomo、独立 Mahoro 和 Front Door 的 **27/27** 对照覆盖 TCP 半关闭、固定目标 UDP、`packetaddr`、Mux.Cool/XUDP、sing-mux、用户路由及热重载。Front Door 回退日志为空。REALITY 与 XHTTP 已接通。[VLESS 入站实机对照](app-cases/vless-inbound-parity.py)
- REALITY 客户端与服务端（`listener/reality/`、`component/tls/reality.go`、`adapter/outbound/reality.go`）已以零 `unsafe` 纯 Rust 完成迁移（`mahoro-tls::reality`），并接入 VLESS/VMess/Trojan 出站、`vless://` 订阅以及 VLESS/VMess/Trojan/HTTP/SOCKS/Mixed 六类命名入站。客户端通过 `shaped-rustls` 的 `StartsKeyExchange` 与 `FinalizesClientHello` 钩子支持全量浏览器指纹（含 `X25519` 与 `X25519MLKEM768`、Firefox 共享 X25519 混合密钥、Ed25519 `HMAC-SHA512` 证书签名校验、普通 TLS WebPKI 验证与异步 HTTP/2 主动探测回落，并通过 `RecordTlsStream` 支撑零 `unsafe` VLESS Vision 直拷）；服务端以纯 Rust RFC 8446 TLS 1.3 状态机镜像目标站 `ServerHello`/加密套（AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305）/密钥共享/记录合并与填充及伪 NST 空应用数据记录，复用最小 178 字节 Ed25519 X.509 证书并实现 `VisionCarrier` 与令牌桶回落限速（沿用参考版 `max-time-difference` 微秒单位与负值全拒行为）。**17/17** 项固定版 Go 线格式、证书证明与配置解析向量逐字节匹配；固定版 Mihomo、独立 Mahoro 和 Front Door 通过 **7/7** 组双向实时交叉矩阵与 **33/33** 项 `-t` 配置校验（覆盖 VLESS Vision 128 KiB 直拷/TLS 1.2/XUDP/gRPC、Trojan TCP/UDP/gRPC、VMess TCP/UDP/gRPC、命名 HTTP/SOCKS/Mixed、11 种浏览器指纹、`vless://` REALITY 订阅、真实回落转发与下载限速、负值时间差拒绝及同端口热重载轮换 `short-id`，Front Door 回退日志为空）。[REALITY 实机对照](app-cases/reality-parity.py) · [Go 线格式向量](app-cases/fixtures/reality-wire-vectors.txt)
- VLESS Vision（`flow: xtls-rprx-vision`）已迁移并接入 VLESS 出站与命名入站。Rust 在 `mahoro-tls::record_tls::RecordTlsStream`（覆盖标准 `rustls` 与浏览器 `client-fingerprint` 的 `rustls_shaped`）及 `controller-ech` 的 `EchVisionStream` 上按单条 TLS 记录读取，在不引入任何 `unsafe` 的前提下保证切换直拷时 TLS 解帧缓冲严格为零字节，并支持读写方向独立切回底层原始流及直拷后不发送外层 `close_notify`。出站按参考行为对长度 `>= 16` 的 `flow` 截断校验（支持 `xtls-rprx-vision-udp443`，拒绝 `xtls-rprx-direct` 等未知流），接入 `tls.custom-certifactes`、证书固定、`name-cert-verify`、mTLS、`ech-opts` 与 `vless://` 订阅；命名入站按用户校验 `flow`（允许客户端空 `flow` 回退普通 VLESS）、拒绝非 TLS 与 TLS 1.2 外层及直连 `CMD_UDP`，支持 TCP 与 XUDP。固定版 Mihomo、独立 Mahoro 和 Front Door 在默认构建与 Linux `controller-ech` ECH 构建下各通过 **7/7** 组交叉实机矩阵与 **12/12** 项 `-t` 配置校验，覆盖内层 TLS 1.3 128 KiB 双向直拷、TLS 1.2 回退、明文 10 包与 24 KiB 重塑、服务端先发、TCP 半关闭、XUDP 及四类负面拒绝，Front Door 原生用例回退日志为空。[VLESS Vision 实机对照](app-cases/vless-vision-parity.py) · [固定版 Vision](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/vless/vision/conn.go)
- VLESS Encryption（`mlkem768x25519plus`，`transport/vless/encryption/`）已以零 `unsafe` 完成迁移并接入 VLESS 出站、命名入站与 `vless://` 订阅。覆盖原始二进制上下文的 BLAKE3 密钥派生、`native`/`xorpub`/`random` 三种混淆模式、AES-256-CTR 记录头 `XorStream`、客户端硬件加速检测与服务端 AES-256-GCM/ChaCha20-Poly1305 自动识别、单/多级 X25519 与 ML-KEM-768 中继密钥、1-RTT/0-RTT 票据缓存与失效噪声恢复、0-RTT 重放拒绝、`MAX_NONCE` 溢出轮换重密钥，以及 `EncryptionStream` 对 `VisionCarrier` 的零拷贝直通承载（含明文 TCP、WS、gRPC、TLS 与 ECH 上的 Vision）。**55/55** 项固定版 Go 线格式与解析向量逐字节一致，固定版 Go 探针验证 AES-256-GCM 与 ChaCha20-Poly1305 双向 1-RTT/0-RTT 互通 **12/12**。固定版 Mihomo、独立 Mahoro 和 Front Door 在默认构建与 Linux `controller-ech` 构建下各通过 **7/7** 组实机交叉矩阵与 **36/36** 项 `-t` 校验（覆盖原样保留参考诊断拼写、无 TLS/无 `allow-insecure` 裸 TCP、WS、HTTPUpgrade Fast Open、h2c gRPC、TLS、JLS、ECH、Vision 直拷、同端口热重载换密钥与 0-RTT 票据失效自动恢复，Front Door 回退日志为空）。参考版 `CommonConn` 未实现 `CloseWrite`/`Upstream`，半关闭验证限于纯 Rust 两端。[VLESS Encryption 实机对照](app-cases/vless-encryption-parity.py) · [Go 线格式探针](app-cases/fixtures/vless-encryption-wire-probe_test.go) · [Go 对端探针](app-cases/fixtures/vless-encryption-peer.go)
- VLESS XHTTP（`transport/xhttp/`）已接入 VLESS 出站（`network: xhttp`、`xhttp-opts`）与命名 VLESS 入站（`xhttp-config`）。覆盖 stream-one、stream-up、packet-up 三种模式与 `auto` 选择，HTTP/1.1，h2c 及 TLS、REALITY 上的 HTTP/2，`alpn: [h3]` 的 HTTP/3（单条 QUIC 连接复用、10 秒保活、禁止服务端发起双向流、ECH、客户端证书与 `ip-version`），Referer 与混淆填充（`repeat-x`/`tokenish`，cookie、header、query 放置），会话与序号的 path、query、header、cookie 放置，header 与 cookie 分块上行，浏览器请求头伪装，`reuse-settings` 连接复用和 `download-settings` 分离下载（含 HTTP/3 上传配 HTTP/2 下载）。请求与 Go 一致地携带 `accept-encoding: gzip` 和 `content-length`；参考连接没有 `CloseWrite`，因此本端关闭时先给上传最多 1 秒排空，再取消下载，服务端随即释放会话。无 TLS 或带 REALITY 等安全层的 HTTP/3 拨号按参考报错。服务端按 Go 默认放宽请求头上限（HTTP/2 头列表 1 MiB + 320 字节）。参考 mihomo 没有 HTTP/3 XHTTP 监听器，对照用 Go 夹具以固定版 `xhttp.NewServerHandler` 同时提供 HTTP/3 与 TLS HTTP/1.1/2 并中继到命名 VLESS 入站，同时记录请求形态。固定版 Mihomo、独立 Mahoro 和 Front Door 两两组合的 **7/7** 组实机矩阵各通过 **35/35** 项，包括 29 种代理配置的 TCP 往返、大流量与 XUDP，以及模式不匹配、路径错误、Host 错误、HTTP/3 无 TLS、HTTP/3 配 REALITY 与无效模式监听器不绑定 6 项拒绝用例；三种客户端的请求形态 **9/9** 一致。配置校验 **48/48** 的报错与参考一致，Front Door 回退日志为空。命名入站与 `ws-path` 和 `grpc-service-name` 共用监听端口，三个入口各通过 48 项认证转发。共存监听器的长连接规则热重载另行跟踪。[VLESS XHTTP 实机对照](app-cases/vless-xhttp-parity.py) · [HTTP/3 夹具](app-cases/fixtures/xhttp-h3-relay.go) · [参考实现](https://github.com/MetaCubeX/mihomo/tree/0455d0d28c4526937380505153e65a843d8612e8/transport/xhttp)
- 命名 VLESS 通过 `grpc-service-name` 接入明文 HTTP/2、TLS 和 Linux `controller-ech`。参考 mihomo、独立 Mahoro 与 Front Door 对照覆盖命名服务、自定义路径、路径热重载、同一连接中的 TCP、独立 UDP 和 XUDP、连接元数据、错误凭据隔离与无效请求的 404。Front Door 回退日志为空。[VLESS gRPC 入站实机对照](app-cases/trojan-grpc-inbound-parity.py) · [参考 gRPC 接入](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/listener/sing_vless/server.go)
- 命名 VLESS 的 `ws-path` 支持 WebSocket 和原始 HTTPUpgrade，可与 gRPC 共用明文或 TLS 监听端口。参考 mihomo、独立 Mahoro 和 Front Door 对照覆盖 Xray 早期数据、流水线首包、Ping、分片、大帧增量转发、认证失败、路由匹配和 TCP/UDP。Linux `controller-ech` 实测确认 ECH 被接受且协商到 HTTP/1.1 后，两种升级均成功。Front Door 回退日志为空。[VLESS WebSocket 入站实机对照](app-cases/trojan-websocket-inbound-parity.py) · [参考 HTTP 升级实现](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/vmess/websocket.go)
- VLESS 出站通过 `jls-opts` 接入 JLS，支持浏览器 `client-fingerprint`。启用指纹的实机对照共 **39/39**，覆盖 TCP、WebSocket、HTTPUpgrade、gRPC、HTTP/1.1 和 HTTP/2，以及 XUDP、packetaddr、独立用户鉴权和普通 TLS 回落限速。配置校验 **11/11**，Front Door 回退日志为空。固定版 mihomo 的 HTTP/2 UDP 双 PUT 竞态沿用原有测试边界，HTTP/2 UDP 已验证两种 Rust 二进制。VLESS Encryption over JLS 已随 VLESS Encryption 一起验证。单路 XHTTP 的 JLS 已支持 HTTP/1.1 和 HTTP/2，独立版和 Front Door 各通过 48 项认证 TCP/UDP 及 16 组浏览器 ClientHello 对照。四种 HTTP/3 配置返回 503，未发出 QUIC 报文。[XHTTP JLS 对照](app-cases/vless-jls-xhttp-parity.py) · [VLESS JLS 实机对照](app-cases/trojan-jls-parity.py) · [mihomo VLESS 配置](https://wiki.metacubex.one/en/config/proxies/vless/)
- XHTTP 分离下载已支持 JLS。独立版和 Front Door 各通过 12 项认证转发和 18 组按上传、下载分别采集的 ClientHello 对照。覆盖继承、覆盖、仅下载启用以及显式清除后使用明文或普通 TLS。四种 HTTP/3 配置均未发送 QUIC 报文，状态码与固定版一致。[分离 JLS 对照](app-cases/vless-jls-xhttp-split-parity.py)
- `transport/jls/` 已结项，固定版 Go 传输测试十项通过。XHTTP 分离下载也支持 ShadowTLS。原生和 Front Door 各通过 12 项认证转发、18 组握手和 6 项证书或 HTTP/3 拒绝回放。[分离 ShadowTLS 对照](app-cases/vless-shadowtls-xhttp-split-parity.py)
- XUDP 的读取测试覆盖保活帧、取消读取后恢复半帧，以及中继结束会话。VLESS 和 VMess 共用 XUDP 帧处理。

## Shadowsocks

- Shadowsocks UDP 出站收到以域名标记来源的回包时，使用该会话解析后的首个目的地址和端口交付。IPv4 和 IPv6 对照验证了发往不同端口的请求、域名回包后的会话复用和保留数字地址的后续回包，也验证了 ShadowsocksR 对域名来源的丢弃行为。固定版、独立 Mahoro 和 Front Door 各通过 8 项检查。[UDP 回包地址对照](app-cases/shadowsocks-udp-reply-address-parity.py)
- 传统流加密的十种方法通过 **70/70** 组固定版 Go 线格式对照，其中 TCP 10 组、UDP 60 组。TCP 覆盖短读写、IV 读取中途取消、显式空首写和半关闭。Shadowsocks 入出站和 SSR 出站直接在 UDP 接收缓冲区解密，SSR 随后在同一数据上完成协议认证。每个数据报使用独立 IV，流加密发送端沿用 Go 的 64 KiB 封装上限。[Go 向量](app-cases/fixtures/shadowstream-vectors.txt) · [固定版 UDP 封装](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/shadowsocks/shadowstream/packet.go)
- 内嵌核心的 `ListCipher` 与 `Kdf` 通过 rust-anything 门禁，**61/61** 条固定版 Go 记录逐字节匹配，零长度 KDF 在桥接端保留 Go 的 nil 输出。原生 `PickCipher` 对照通过 **224/224** 组，覆盖 20 个常规方法、`DUMMY`、别名与大小写、二进制密码、显式密钥和长度错误。SSR、Trojan-SS、内嵌 AEAD 与顶层 `ss-config` 的 TCP 和 UDP 实机回归通过。cgo 微基准的耗时几何平均为直接 Go 调用的 3.9 倍，守护进程通过 Cargo 直接调用 Rust。[差分 crate](units/ss-core-rs/README.md) · [选择向量](app-cases/fixtures/shadowsocks-core-vectors.txt) · [固定版 Go 核心](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/shadowsocks/core/cipher.go)
- ShadowsocksR 公共工具的 MD5、SHA-1 和完整 HMAC 输出通过 rust-anything 门禁，固定版 Go 录制的 **241/241** 条有效用例逐字节一致。XorShift128Plus 验证 **72/72** 组 Go 种子向量，每组比较八个输出。随机填充验证 **5/5** 组追加长度与前缀保留。生产路径直接调用 Rust。含跨语言开销的 cgo 微基准耗时几何平均为直接调用 Go 的 3.0 倍。[差分 crate](units/ssr-tools-rs/README.md) · [Go 参考向量](app-cases/fixtures/ssr-tools-vectors.txt)
- ShadowsocksR 出站支持 `tls1.2_ticket_auth` 和 `tls1.2_ticket_fastauth`。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **12/12** 组实机对照，覆盖两种名称、ClientHello 和 Finished 的 HMAC、连接间 client ID 复用、SNI 列表和数字结尾时的空 SNI、ticket 长度、应用记录分片、Auth Chain 的 5 字节混淆开销、大流量、半关闭及 UDP。握手继续沿用固定版要求的单次首读认证。Front Door 回退日志为空。[实机对照](app-cases/ssr-auth-parity.py) · [固定版 TLS ticket](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/obfs/tls1.2_ticket_auth.go)
- ShadowsocksR 出站支持 `random_head`。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **5/5** 组实机对照，覆盖首部 CRC32 校验、服务端回包前暂存目标和加密数据、回包后的大数据传输、TCP 半关闭及 UDP。Rust 在暂存量达到 64 KiB 时等待回包再继续写入，独立测试覆盖写端取消后读端仍能被唤醒。Front Door 回退日志为空。[实机对照](app-cases/ssr-auth-parity.py) · [固定版 Random Head](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/obfs/random_head.go)
- ShadowsocksR 出站支持 `http_simple` 和 `http_post`。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **10/10** 组实机对照，覆盖流加密 IV、`none` 首包、默认与自定义请求头、多 Host 选择、POST multipart boundary、半关闭和 UDP 回包。首读若没有完整 HTTP 响应分隔符，沿用固定版 Mihomo 的 EOF 行为。Front Door 回退日志为空。[实机对照](app-cases/ssr-auth-parity.py) · [固定版 HTTP 混淆](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/obfs/http_simple.go)
- ShadowsocksR 出站的 `auth_chain_a` 和 `auth_chain_b` 在 `obfs: plain` 下支持 TCP 和 UDP。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **8/8** 组实机对照，覆盖双向 RC4 状态、加密首包元数据、服务端首帧 MSS 字段、Auth Chain B 的密钥尺寸表、TCP 帧长边界、长用户密钥、空密钥回退和 UDP 空包。Front Door 回退日志为空。[实机对照](app-cases/ssr-auth-parity.py) · [固定版 Auth Chain A](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/protocol/auth_chain_a.go) · [固定版 Auth Chain B](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/protocol/auth_chain_b.go)
- ShadowsocksR 出站的 `auth_aes128_md5` 和 `auth_aes128_sha1` 支持 `obfs: plain`。TCP 对照验证首包认证、加密元数据、分片和双向帧序号，UDP 对照验证请求使用用户密钥、回包使用流加密密钥。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **8/8** 组实机对照，覆盖 AES-CFB、AES-CTR、ChaCha20-IETF 和 `none`，以及显式用户 ID、空用户密钥、缺省参数和无效 ID 时的密钥回退。Front Door 回退日志为空。[实机对照](app-cases/ssr-auth-parity.py) · [固定版 Auth AES](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/protocol/auth_aes128_sha1.go)
- ShadowsocksR 出站支持 `protocol: auth_sha1_v4` 与 `obfs: plain`。首包使用连接的写入 IV、流加密密钥和 NTP 时间认证，后续 TCP 帧校验 CRC32 和 Adler-32。UDP 沿用流加密的数据报格式。固定版 Mihomo、独立 Mahoro 和 Front Door 分别通过 **4/4** 组实机对照，覆盖 AES-CFB、AES-CTR、ChaCha20-IETF 和 `none`，并核对首包认证、连接编号、服务端先发及分片、跨帧回显、半关闭和空 UDP 数据报。Front Door 回退日志为空。[实机对照](app-cases/ssr-auth-parity.py) · [固定版协议](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/transport/ssr/protocol/auth_sha1_v4.go)
- `type: ssr` 出站支持 `protocol: origin`、`obfs: plain`、十种传统流加密，以及 `none` 和 `dummy`。独立 Mahoro 和 Front Door 分别与固定版 Mihomo 的 Shadowsocks 中继互通，SSR 出站与中继交叉对照 **48/48**，参考基线 **12/12**。用例覆盖控制面 `ShadowsocksR` 类型、TCP 半关闭、IPv4/IPv6 UDP、空数据报、SOCKS5 `dialer-proxy`、错误配置和凭据热重载。Front Door 回退日志为空。[实机对照](app-cases/shadowsocks-stream-parity.py) · [Mihomo 配置](https://wiki.metacubex.one/en/config/proxies/ssr/)
- 命名入站支持十种传统 AEAD 加密方法及显式配置的 `none`。参考 mihomo 客户端对照验证了 TCP、原生 UDP、UDP-over-TCP、多用户选路、错误密码、跨端口 UDP 回包、连接统计与凭据热重载。省略 `udp` 时默认启用。独立 Mahoro 和 Front Door 均通过，Front Door 回退日志为空。[命名入站实机对照](app-cases/shadowsocks-inbound-parity.py)
- 传统流加密的十种方法已接入 Shadowsocks 命名入站和出站，与 Trojan-SS 共用字节流实现。双向实机对照各 **10/10**，覆盖 AES-CTR、AES-CFB、RC4-MD5 和三种 ChaCha20 方法、TCP 半关闭、IPv6 UDP、空数据报与配置重载。内嵌监听的 UDP 回包从最近收到数据的监听端口发送，使用同一客户端源地址的会话复用出站。Trojan-SS 的 `XChaCha8` 名称仍按内嵌 Go 注册表使用 20 轮算法。[传统流加密双向实机对照](app-cases/shadowsocks-stream-parity.py) · [Trojan-SS 回归](app-cases/trojan-ss-parity.py)
- 顶层 `ss-config` 支持多地址 TCP/UDP 启动、百分号解码、显式 PATCH、强制重载和控制面返回逐字节一致的配置字符串。密码按解码后的原始字节派生密钥，控制面沿用 Go 对无效 UTF-8 的逐字节替换。实测非强制重载保留顶层监听，省略 `ss-config` 的 PATCH 与显式 `null` 都关闭它。命名和顶层监听支持内嵌 `DUMMY`。绑定中途失败时 Rust 释放本次已绑定的套接字。[顶层监听实机对照](app-cases/shadowsocks-global-parity.py)
- 内嵌 AEAD 的 20 个大写及 `AEAD_*` 别名已通过 TCP 和 UDP 实机对照。顶层 `ss-config` 可加载这些别名。内嵌监听与 Trojan-SS 共用 TCP 帧规则，覆盖长度掩码和零长度帧。UDP 验证了跨端口复用同一出站并从最近接收的监听端口回包。[内嵌 AEAD 实机对照](app-cases/shadowsocks-stream-parity.py)
- 内嵌 AES-128-CFB 命名监听器通过 `v1.mux.cool` 处理两条独立 TCP 子流和一条 UDP 会话。固定版 Mihomo、独立 Mahoro 和 Front Door 核对了子流路由、监听器元数据，以及结束其中一条子流后其他会话继续转发。三套实现也验证了内嵌监听器在启用 `kcp-tun` 标志时仍接受普通 TCP。Front Door 回退日志为空。[内嵌 Mux 与 KCP 标志对照](app-cases/shadowsocks-vmess-mux-inbound-parity.py)
- 嗅探读取期限验证了内嵌 AES-128-CFB、VMess 的 gRPC、WebSocket 和 HTTPUpgrade，以及 VLESS XHTTP 的 stream-one、stream-up 和 packet-up。完整 Host 走域名规则，分两段送达的 Host 在约 1 秒后走默认规则。固定版 Mihomo、独立 Mahoro 和 Front Door 各三轮验证了同一连接上前后两段原样回显、连接 ID 保持和 TCP 半关闭。Front Door 回退日志为空。[嗅探读取期限对照](app-cases/stream-sniff-deadline-parity.py)
- Shadowsocks 的未知 simple-obfs 模式在监听器启动时给出固定版诊断，`-t` 仍接受字段结构合法的配置。三套实现各通过未知模式和大写 `HTTP` 两个启动用例，并核对监听端口释放。HTTP/TLS 两种模式的双向 TCP、UDP 和 UoT 回归共通过 **40/40** 项。[simple-obfs 实机对照](app-cases/shadowsocks-simple-obfs-parity.py)
- Shadowsocks 2022 命名入站支持参考 mihomo 的六种 TCP 加密方法。实机对照 **11/11**，覆盖 AES-GCM 和 AES-CCM 多用户身份、长 PSK 归一化、跨端口拒绝重复请求、服务端先发数据、跨帧转发、TCP 半关闭和配置重载。[Shadowsocks 2022 TCP 入站实机对照](app-cases/shadowsocks-2022-inbound-parity.py)
- Shadowsocks 2022 原生 UDP 入站实机 **10/10**，覆盖六种加密方法及四种 AES 多用户配置。用例验证同一会话换源端口和监听端口时继续转发、从首次接收端口回包、同源不同会话隔离、认证失败、重复数据报、控制面关闭后重建转发及计数。独立 Mahoro 和 Front Door 均通过，Front Door 回退日志为空。[Shadowsocks 2022 UDP 入站实机对照](app-cases/shadowsocks-2022-udp-inbound-parity.py)
- AES-128-GCM、AES-256-GCM、ChaCha20-IETF-Poly1305 和 XChaCha8-IETF-Poly1305 已接通原生 UDP 出站。[实机对照](app-cases/shadowsocks-udp-parity.py) 使用 mihomo 加密中继验证 IPv4、IPv6、多目标复用、Hosts、空数据报、连接计数与关闭，以及通过 SOCKS5 `dialer-proxy` 转发。
- Shadowsocks 2022 UDP 出站实机覆盖 AES-128/256-GCM、AES-128/256-CCM、ChaCha8 和 ChaCha20、四种 AES 多用户身份头及 SOCKS5 上游，连同传统 AEAD 共 **16/16**。单元测试覆盖重放窗口、认证失败、时间戳、客户端会话 ID 和服务端会话轮换。
- Shadowsocks 2022 TCP 出站实机 **11/11**，覆盖六种方法、AES 多用户身份头、服务端先发数据、跨帧转发、TCP 半关闭和 SOCKS5 上游。单元测试验证响应中的请求盐绑定。[实机对照](app-cases/shadowsocks-tcp-parity.py)
- Shadowsocks `cipher: none` 出站已通过明文 TCP、原生 UDP 和 UDP-over-TCP v1/v2 实机对照。配置需要提供 `password` 字段，允许空字符串。测试核对服务端先发数据、TCP 半关闭、IPv6 UDP、空数据报及控制面关闭，独立 Mahoro 和 Front Door 回退日志为空。[TCP 实机对照](app-cases/shadowsocks-tcp-parity.py) · [UDP 实机对照](app-cases/shadowsocks-udp-parity.py)
- UDP-over-TCP 实机 **6/6**，覆盖传统 AEAD、Shadowsocks 2022 和 `none` 的 v1/v2、中继仅启用 TCP、空数据报、IPv6、多目标、SOCKS5 上游及关闭后的内外层会话清理。v1 的上传计数包含地址和长度字段，v2 按净荷计数。单元测试验证取消读取后可继续解析同一帧。Shadowsocks UDP 出站实机合计 **23/23**。
- [Shadowsocks `v2ray-plugin` 实机对照](app-cases/shadowsocks-v2ray-plugin-parity.py) **9/9**，覆盖默认单会话 Mux、关闭 Mux、WebSocket 早期数据、HTTPUpgrade 快速开启、内联证书双向 TLS、SIP002 订阅、原生 UDP 和 UDP-over-TCP。通过真实 mihomo Shadowsocks 入站验证传统 AEAD 与 Shadowsocks 2022。
- Shadowsocks 命名入站的 `simple-obfs` 和出站的 `plugin: obfs` 支持 HTTP 和 TLS。独立 Mahoro 和 Front Door 与参考 mihomo 双向各通过 **8/8**，覆盖传统 AEAD、传统流加密、Shadowsocks 2022、`none`、TCP 服务端先发数据、原生 UDP 和 UDP-over-TCP v1/v2。Front Door 回退日志为空。HTTP 响应的 `Date` 统一使用 GMT。[simple-obfs 双向实机对照](app-cases/shadowsocks-simple-obfs-parity.py)
- 命名 Shadowsocks 入站支持 `jls-config`。独立 Mahoro 和 Front Door 与参考 mihomo 各通过 **7/7**，涵盖传统 AEAD、传统流加密、`none` 与 Shadowsocks 2022 的 TCP、原生 UDP 和 UDP-over-TCP v1/v2。单用户连接使用外层 JLS 用户选路，多用户连接采用内层 Shadowsocks 用户。实测也覆盖错误内外层密码、独立 UDP、无用户配置拒绝绑定和普通 TLS 回落限速。[Shadowsocks JLS 入站实机对照](app-cases/shadowsocks-jls-parity.py)
- Shadowsocks 出站支持 `plugin: jls`。默认及显式 ALPN、双向 TCP、UDP-over-TCP v1/v2、纯 Rust 两端和错误凭据均通过实机对照。启用五种浏览器指纹的实机对照通过 **42/42**，覆盖传统流加密、AEAD、无加密和 Shadowsocks 2022，并逐一核对 UDP-over-TCP v1/v2 的归一化 ClientHello。原生 UDP 直接使用 Shadowsocks 数据报格式。Front Door 回退日志为空。[Shadowsocks JLS 双向实机对照](app-cases/shadowsocks-jls-parity.py)
- 命名 Shadowsocks 入站支持 `res-tls`。独立 Mahoro 和 Front Door 与参考 mihomo 各通过 **8/8**，覆盖 TLS 1.2 票据恢复、TLS 1.3、TCP、原生 UDP、UDP-over-TCP v1/v2、传统流加密、AEAD、`none` 和 Shadowsocks 2022。实测还覆盖内层密码拒绝、JLS 与 Restls 配置冲突、普通 TLS 和非 TLS 回落及限速。Front Door 回退日志为空。[Shadowsocks Restls 入站实机对照](app-cases/shadowsocks-restls-parity.py)
- Shadowsocks 出站支持 `plugin: restls`。独立 Mahoro、Front Door 和参考 mihomo 的双向及纯 Rust 对照共 **48/48**，包括 `force-tls12`、TLS 1.3、证书固定、错误密码和指纹以及 UDP-over-TCP v1/v2。原生 UDP 仍使用 Shadowsocks 数据报格式，原生用例回退日志为空。缺少必填插件字段时配置检查报错，显式浏览器指纹配置通过 Front Door 的参考实现校验。原生 TLS 1.2 客户端使用完整握手，票据恢复待迁移。[Shadowsocks Restls 双向实机对照](app-cases/shadowsocks-restls-parity.py)
- 命名 Shadowsocks 入站支持 ShadowTLS v1/v2/v3。独立 Mahoro 和 Front Door 对照参考 mihomo 各通过 **8/8**，覆盖 TLS 1.2/1.3、双向 TLS、按 SNI 选择握手上游、TCP、原生 UDP、UDP-over-TCP v1/v2、内外层身份选路和普通 TLS 回落。v2 的 TLS 1.3 用例关闭了上游票据，参考客户端会将迟到票据误读为应用数据。Front Door 回退日志为空。[Shadowsocks ShadowTLS 入站实机对照](app-cases/shadowsocks-shadowtls-parity.py)
- Shadowsocks 出站支持 `plugin: shadow-tls`，未指定版本时使用 v2。参考 mihomo、独立 Mahoro 和 Front Door 的双向实机矩阵通过 **48/48**，覆盖 TLS 1.2 双向认证、TLS 1.3、与 SNI 独立的证书名称、证书指纹、原生 UDP 和 UDP-over-TCP v1/v2。Rust v2 客户端额外通过上游发出 TLS 1.3 会话票据的用例。显式配置 `chrome120` 浏览器指纹时，Front Door 的配置校验调用参考 mihomo。[Shadowsocks ShadowTLS 双向实机对照](app-cases/shadowsocks-shadowtls-parity.py)
- 命名 Shadowsocks 入站接通 `mux-option`，支持 SMUX、H2Mux 和 YAMux。参考 mihomo、独立 Mahoro 与 Front Door 各通过 **6/6**，涵盖 TCP 和 UDP 共用连接、传统 AEAD 和 Shadowsocks 2022 的用户选路、传统流加密叠加 HTTP simple-obfs、强制填充，以及 H2Mux 和 YAMux 的半关闭。TCP Brutal 验证覆盖当前内核缺少该模块时的错误响应，以及同一复用会话内后续子流仍能传输；成功启用需支持 TCP Brutal 的内核实测。Front Door 回退日志为空。[Shadowsocks sing-mux 入站实机对照](app-cases/shadowsocks-sing-mux-inbound-parity.py) · [mihomo Shadowsocks 入站配置](https://github.com/MetaCubeX/Meta-Docs/blob/main/docs/config/inbound/listeners/ss.en.md)
- 默认 rustls 后端支持 VMess、VLESS、Trojan 和 Shadowsocks `v2ray-plugin` 出站 ECH。独立 Mahoro、Front Door 和参考 mihomo 各通过 **11/11** 项，覆盖静态配置、通过代理 DNS 的 HTTPS 记录获取混合 ML-KEM-768/X25519 配置、WebSocket Host、TCP/UDP 转发，以及拒绝过期密钥、缺失记录和非法 Base64。Front Door 回退日志为空。[出站 ECH 实机对照](app-cases/proxy-ech-parity.py)
- 同一脚本新增文件式客户端证书对照 **10/10**。静态节点和文件 provider 的相对路径均以配置目录为根，外部路径沿用 `SAFE_PATHS` 校验。新连接读取当前证书和私钥，验证缺失或不匹配时的拒绝、轮换后使用新证书，以及轮换期间已建立连接继续转发。

## Snell

- 独立 Mahoro 和 Front Door 的 Snell v1/v3 TCP 出站与参考 mihomo 各通过 **6/6**。覆盖省略版本时默认 v1、非 ASCII PSK、普通 TCP、HTTP 和 TLS obfs、服务端先发数据、跨帧传输、半关闭和控制面连接计数。Front Door 回退日志为空。单元测试覆盖跨帧的服务端错误应答。[Snell 实机对照](app-cases/snell-tcp-parity.py)

- Snell v2 TCP 出站复用承载连接。双方以认证空帧结束逻辑请求，连接池按先进先出保留最多 10 条空闲连接，取用时淘汰已空闲超过 15 秒的连接。独立 Mahoro 和 Front Door 与参考 mihomo 各通过 **3/3**，覆盖普通 TCP、HTTP 和 TLS obfs、同一承载切换目标、并发请求隔离、控制面取消后重连。单元测试验证短写时只发送一次空帧、对端先结束时完成空帧写入后回池、底层 EOF 不回池，以及池容量和过期。Front Door 回退日志为空。[Snell v2 实机对照](app-cases/snell-reuse-parity.py)

- Snell v3 UDP 经 TCP 逐个转发认证记录。独立 Mahoro 和 Front Door 与参考 mihomo 各通过 **4/4**，覆盖普通 TCP、HTTP 和 TLS obfs、SOCKS5 上游、IPv4 最大载荷 16,374 字节、IPv6、空数据报、多目标复用、连接计数和关闭后重建。控制面返回 `udp` 与 `uot`，Front Door 回退日志为空。单元测试验证 TCP 合并传输时保留数据报边界和超长数据报拒绝。[Snell UDP 实机对照](app-cases/snell-udp-parity.py)

- Snell v4/v5 出站共用 v4 记录层，TCP 支持 `reuse: true`，UDP 收到服务端确认后发送，并为每个数据报保留完整记录。独立 Mahoro 和 Front Door 与参考 mihomo 各通过 TCP **6/6**、UDP **8/8** 和复用 **6/6**，覆盖普通 TCP、HTTP/TLS obfs、SOCKS5 上游、最大 IPv4 载荷、并发隔离与取消。单元测试验证首帧填充、TCP 分帧上限及空帧后继续读取。Front Door 回退日志为空。 TLS obfs 的 TCP 用例偶发在首包前收到 EOF，Go 对 Go 也出现过。v4/v5 TCP 对照随后连续三轮通过，偶发 EOF 的原因仍未确认。

- Snell v6 出站支持默认、`unshaped` 和显式配置的 `unsafe-raw`。独立 Mahoro 和 Front Door 与参考 mihomo 各通过 TCP **3/3**、UDP **4/4**、复用 **3/3**，涵盖确认后转发、SOCKS5 上游、跨目标复用、并发隔离和取消后重建。默认记录层用固定盐对照参考 Go 的 32 组 PSK 和 384 条记录，覆盖全部填充生成和交错分支，记录字节及分帧上限摘要一致。Front Door 回退日志为空。

- Go mihomo 客户端连接独立 Mahoro 和 Front Door 的 Snell v1–v6 命名入站，各通过 TCP **15/15**、UDP **16/16** 和复用 **12/12**。用例覆盖默认 v4、v1–v5 HTTP/TLS obfs、v6 三种模式、IPv4 最大载荷和 IPv6、跨目标复用及控制面取消。额外实测覆盖 **15/15** 配置校验、端口占用时回滚、释放端口后重试，以及移动端口和更换 PSK 后存量 TCP 连接继续转发。单元测试覆盖 Ping/Pong、客户端 ID、认证结束帧和域名 UDP 请求。Front Door 回退日志为空。[TCP 对照](app-cases/snell-tcp-parity.py) [UDP 对照](app-cases/snell-udp-parity.py) [复用对照](app-cases/snell-reuse-parity.py)

- Snell 命名入站接入 ShadowTLS v1/v2/v3。独立 Mahoro 和 Front Door 使用参考 mihomo 客户端各通过 **5/5**，每项均检查 TCP 和 UDP。用例覆盖 TLS 1.2/1.3、Snell v3–v6、精确 SNI、两名 v3 用户的独立路由和普通 TLS 回落。Snell 提供客户端 ID 时优先采用该 ID。Front Door 回退日志为空。[ShadowTLS 入站对照](app-cases/snell-shadowtls-parity.py)

- Snell 出站支持 `obfs-opts.mode: shadow-tls`，省略外层版本时使用 v2。独立 Mahoro 和 Front Door 与参考 mihomo 的出站和入站对照均通过 **5/5**，纯 Rust 两端也通过 **5/5**。新增对照覆盖嵌套客户端证书文件、证书指纹、与 SNI 独立的证书名称、显式 ALPN，以及 ShadowTLS 上的 Snell 承载复用。上述实机用例无 Go 回退。ShadowTLS v2/v3 的浏览器指纹已原生支持。ShadowTLS v2 与 Snell v6 的入站回归遇到一次首包 EOF，同一组随后通过，原因待确认。[ShadowTLS 双向对照](app-cases/snell-shadowtls-parity.py)

- Snell 命名入站支持 `jls-config`。独立 Mahoro 和 Front Door 对照参考 mihomo 各通过 **3/3**，包括 Snell v3 与 v6 的 TCP/UDP 用户路由、v6 连接复用，以及普通 TLS 转发和限速。v6 用例使用参考客户端的 Chrome 120 指纹。握手使用固定版本的 `rustls-jls`，回落连接由 Mahoro 隧道路由处理。Front Door 回退日志为空。[JLS 入站对照](app-cases/snell-jls-parity.py) · [Rust JLS 库](https://github.com/spongebob888/rustls-jls)

- Snell 出站支持 `obfs-opts.mode: jls`。独立 Mahoro 和 Front Door 对照参考 mihomo 双向各通过 **3/3**，纯 Rust 两端也通过 **3/3**。实测覆盖默认和显式 ALPN、Snell v3/v6 的 TCP/UDP、v6 连接复用、错误凭据以及普通 TLS 转发限速。Firefox 和 Chrome 120 的浏览器握手通过 **21/21** 项实机对照，归一化 ClientHello 与参考版一致。Front Door 回退日志为空。[JLS 双向对照](app-cases/snell-jls-parity.py)

- Snell 命名入站支持 `res-tls`。独立 Mahoro 和 Front Door 对照参考 mihomo 各通过 **4/4**，覆盖 TLS 1.2 会话恢复、TLS 1.3、TCP/UDP、Snell v6 连接复用、Restls 脚本、普通 TLS 和非 TLS 回落，以及回落速率限制。Front Door 回退日志为空。Snell 监听器单元完成，其他监听器的 Restls 接入仍待迁移。[Restls 入站对照](app-cases/snell-restls-parity.py) · [Restls 协议](https://github.com/3andne/restls)

- Snell 出站通过 `obfs-opts.mode: restls` 支持 TLS 1.2 完整握手、`force-tls12` 和 TLS 1.3。独立 Mahoro 和 Front Door 对照参考 mihomo，各通过三组 TCP/UDP 和两组鉴权失败用例。纯 Rust 两端同样通过。实测覆盖 TLS 1.2 AES-GCM 和 P-384/ChaCha20、TLS 1.3 证书指纹、错误密码和错误证书指纹、Restls 脚本，以及 Snell v6 连接复用。原生用例的 Front Door 回退日志为空。Snell 和 Shadowsocks 的 Restls 插件支持默认及显式浏览器指纹，三个入口各通过合计 56 项 ClientHello、私有 CA、TCP 和 UDP 对照。默认 TLS 1.2 会话票据与固定版互通。显式强制 TLS 1.2 的配置保留原有能力范围，浏览器指纹组合仍待补齐。[插件指纹对照](app-cases/restls-plugin-fingerprint-parity.py) · [Restls 双向实机对照](app-cases/snell-restls-parity.py)

## WireGuard 出站

- `type: wireguard` 支持用户态 IPv4/IPv6 TCP、UDP、预共享密钥、单对端和多对端 `allowed-ips`，可通过 `dialer-proxy` 接入命名上游。隧道转发无需创建宿主机接口或路由。`proto-wireguard` 可在构建时关闭。[GotaTun](https://docs.rs/gotatun/0.7.0/gotatun/) · [tokio-smoltcp](https://docs.rs/tokio-smoltcp/0.5.2/tokio_smoltcp/)
- 固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 3 组回环互通用例，覆盖控制面出站类型、单对端、双对端和带鉴权的 SOCKS5 上游。每组都验证了 IPv4/IPv6 TCP 和 UDP，Front Door 回退日志为空。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- Linux WireGuard 单对端直连的外层 UDP 按目标地址应用路由标记。固定版 Mihomo、独立 Mahoro 和 Front Door 在私有网络命名空间各通过 **5/5** 个端点，覆盖单对端 IPv4/IPv6 回环、私有单播和跨地址族的双对端。单对端回环使用零标记，私有单播和双对端使用带高位的全局标记，同时通过隧道内 TCP、UDP 回显。[WireGuard 路由标记对照](app-cases/wireguard-routing-mark-parity.py)
- 双对端直连时，报文发往配置端点使用该端点的 `reserved` 覆盖值，发往漫游后学习到的新端点使用节点级 `reserved`。三端实机核对了 IPv6 外层 UDP 端口切换前后的三个保留字节、入方向保留字节清零、已有 TCP 流连续传输、IPv4/IPv6 UDP 及另一对端的正常转发。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- `refresh-server-ip-interval` 到期后由下一次拨号触发对端重新解析，继续使用 `proxy-server-nameserver`。只有地址实际变化并且新 UDP 路径建立成功后才切换，解析失败时继续走原路径。直连与 SOCKS5 上游各通过一组地址切换用例，覆盖现有 TCP 流、切换后的新连接和 DNS 失败时的继续转发。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- `remote-dns-resolve` 将目的域名交给节点的 `dns` 解析。配置的网络 DNS 请求沿 WireGuard 链路发送，对端自身仍通过 `proxy-server-nameserver` 解析。实机覆盖 UDP、TCP、DoT、自定义 CA、UDP 截断后改用 TCP、独立 DNS 缓存、IPv4/IPv6 以及同一 UDP 会话中的多个域名。固定版 Mihomo、独立 Mahoro 和 Front Door 均通过。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- `PATCH /configs` 热切换 `ipv6` 时，已运行的 WireGuard DNS 立即对新会话应用全局开关。实机验证了启动时关闭后启用，以及禁用时缓存中的 AAAA 地址也无法用于新会话。重新启用后可继续使用缓存，IPv4 解析与转发持续可用。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- 命名 SOCKS5 上游的 UDP 关联断开后会自动重建。实机让连续 16 次关联协商失败，确认持续失败后进入退避，并验证旧 TCP 流和新 TCP、UDP 流量经新的 UDP 中继恢复。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- WireGuard 的 `auto` 和 `mips` 模式默认使用 CUBIC，支持 `reno`、`cubic`、`bbr`（BBRv1）和 `bbr3`。`gvisor` 模式沿用参考版忽略拥塞控制覆盖项的行为。固定版 Mihomo、独立 Mahoro 和 Front Door 均验证了四种控制器的 IPv4/IPv6 TCP 和 UDP 互通、大小写归一化及无效配置诊断。单元测试核对连接实际使用的控制器。[WireGuard 实机对照](app-cases/wireguard-parity.py)
- BBRv1 的 Startup、Drain、ProbeBW 和 ProbeRTT 在固定版 mipstack 的 **12/12** 条 ACK 记录上匹配阶段、拥塞窗口、慢启动阈值和 pacing 速率。Rust 使用 tcpip 的 ACK 采样、发送定时和重传，参考版的调度受限与延迟 ACK 标记在当前 Rust TCP 栈中缺少对应字段。[BBRv1 对照记录](../crates/mahoro-tun/tests/fixtures/bbr-v1-trace.txt) · [BBRv1 实现](../crates/mahoro-tun/src/bbr_v1.rs)
- `amnezia-wg-option` 接入原生 AmneziaWG 会话。固定版 Mihomo、独立 Mahoro 和 Front Door 各对照 6 组场景，覆盖固定和范围消息类型、S1–S4、握手前随机数据报、v3 头部保护与填充、多对端最长前缀路由、SOCKS5 UDP 上游和 DNS 端点切换。v3 接受自定义握手和会话定时、随机后缀及 cookie 开关。抓包核对了握手前数据报数量和长度、握手长度及 H1 值域。[WireGuard 实机对照](app-cases/wireguard-parity.py) · [Rust AmneziaWG 后端](https://github.com/Wiresock-Foundation/wiresock-boringtun/tree/93ee37da7f4a25a6813aace9d46c287b77cfce43)
- `i1`–`i5` 已接入旧版和 v3，旧版还支持 `j1`–`j3` 和 `itime`。固定版 Mihomo、独立 Mahoro 和 Front Door 的回环抓包核对了两次握手丢失后的 I/J/I 模板切换、计数器回绕、两种时间戳宽度、随机字段、握手前数据报顺序及 1301 字节填充。模板生成期间其他对端可继续转发。[模板实机对照](app-cases/wireguard-parity.py) · [Mihomo WireGuard 配置](https://github.com/MetaCubeX/Meta-Docs/blob/main/docs/config/proxies/wg.en.md)
- AmneziaWG v3 接受以零秒为下界的定时区间。三端丢包对照核对了 `rekey-timeout: 0-1` 的短间隔重传和 `rekey-timeout: 0` 的约 5 秒默认重传，两组重传后均恢复了转发。[定时实机对照](app-cases/wireguard-parity.py)
- 旧版 `wt` 模板的重传等待从握手发出后计算。将第一次握手延迟 6.6 秒并在回环中丢弃后，三端在 `persistent-keepalive: 60` 下均于发出约 5 秒后重传，在 `persistent-keepalive: 1` 下均于发出约 1 秒后再次握手。两组均恢复了 TCP 和 UDP 转发。Rust 按 100 毫秒轮询对端定时器。[定时实机对照](app-cases/wireguard-parity.py)
- 关闭保活并在 `wt` 等待期间发出第二个 UDP 包时，固定版 Mihomo 在第一次握手发出后立即再次握手，独立 Mahoro 和 Front Door 分别在 51 毫秒和 47 毫秒后再次握手。抓包确认了 I/J 模板次序，三端均恢复 TCP 和 UDP。数据触发后重置连续重试预算、以及等待跨越旧会话密钥过期的时序仍需对照。[定时实机对照](app-cases/wireguard-parity.py)

## EasyTier 出站和 DNS

- `type: easytier` 复用上游原生 Rust `easytier-core`（与固定版 Mihomo 内嵌的提交一致），由 Mahoro 拨号器实现 TCP/UDP 套接字、监听、DNS 和 STUN 解析接口，首次拨号或 DNS 查询时启动实例，失败后按 1–30 秒退避重启。`instance_id` 保存在 `state-dir` 中，权限 `0600`。配置校验文案与参考实现一致，含 `proxy N: ` 前缀。固定版 Mihomo、独立 Mahoro 和 Front Door 在 user/net 命名空间中两两互为服务端和客户端，经子网代理核对 TCP、UDP、控制面列表与 `instance_id` 持久化，另验证经 SOCKS5 `dialer-proxy` 承载的对端会话。Front Door 回退日志为空。构建需要 `protoc`，工作区 `rust-version` 随之升至 1.95。[EasyTier 实机对照](app-cases/easytier-parity.py)

- DNS 上游支持 `easytier://` 和 `et://`，按区分大小写的代理名查询配置或 provider 中的 EasyTier 节点，可由 DNS 首次启动节点。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **16/16** 项对照和 **2/2** 项无效配置检查，覆盖本地和对端 A/PTR、自定义域与 60 秒 TTL、AAAA 和 MX 空应答、NXDOMAIN、UDP/TCP 监听、SOCKS5 拨号、缺失或类型错误的代理，以及重载到含中文名称的 provider 代理。Front Door 回退日志为空。[EasyTier DNS 实机对照](app-cases/easytier-dns-parity.py)

- EasyTier 运行事件接入守护进程控制台和控制器 `/logs`。启动和对端加入、离开使用 info 级别，连接等细节使用 debug，启动失败与重启使用 warning。固定版 Mihomo、独立 Mahoro 和 Front Door 在隔离网络中核对启动顺序、对端与连接事件、两个输出通道的级别过滤，以及状态目录错误后的 1 秒、2 秒退避和恢复。重载后的新实例继续发送日志，Front Door 回退日志为空。Linux 工作区测试通过 309 项，Windows GNU 和 Android ARM64 默认构建通过严格交叉 Clippy。[EasyTier 日志实机对照](app-cases/easytier-logs-parity.py)

## AnyTLS

- Rust 已实现 AnyTLS 认证首包、填充方案与 MD5 摘要、会话记录分包及 `cmdWaste`。固定版 Mihomo 两次录制与 Rust **26/26** 逐字节匹配，覆盖缺省方案、重复键、无效条目、结束计数、分包边界、纯填充及 `c` 检查标记。另验证了随机区间上界、分片读取和长度字段边界。[对照脚本](app-cases/anytls-padding-parity.py) · [Go 录制](app-cases/fixtures/anytls-padding-vectors.txt)
- Rust 客户端和服务端会话均在回环 TCP 上与固定版 Mihomo 互通。成功的逻辑流同时双向各传输 128 KiB，覆盖单会话连续流、拨号拒绝后继续开流、填充更新及新会话复用协商结果。Rust 回归额外覆盖并发流、心跳、缺少客户端设置或密码错误时拒绝，以及后续流等待 SYNACK 超时后关闭会话。[会话实机对照](app-cases/anytls-session-parity.py)
- 固定版 Mihomo 和 Rust 均通过会话级 SYNACK 计时对照。新 SYN 替换上一次计时，收到任意流 ID 的 ACK 头即可取消计时，迟到的错误正文仍会继续读取。测试让两个逻辑流先后打开，跨过旧计时和新计时各自的截止时刻后仍成功收发。[会话实机对照](app-cases/anytls-session-parity.py)
- 客户端空闲池按载体创建顺序优先复用最新会话。固定版 Mihomo 和 Rust 均验证了恰好达到空闲期限时保留，以及优先保留较新的载体以满足最少空闲数。Rust 回归还覆盖定时回收、远端 FIN 后立即归还载体、`disable-reuse`、关闭活跃和空闲载体及取消待完成拨号。[空闲池对照](app-cases/anytls-session-parity.py)
- `type: anytls` 出站接入 TCP 和 UDP-over-TCP v2。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过十四组 TCP/UDP 场景，覆盖证书固定、文件式 mTLS、ECH、ShadowTLS v1–v3、JLS、Restls TLS 1.2 和 1.3、IPv4/IPv6 UDP、命名 SOCKS5 上游以及复用和禁用复用。控制面核对了类型与 `uot`，并验证拒绝错误密码和证书指纹，以及 `udp: false` 时继续匹配后续规则。[出站实机对照](app-cases/anytls-outbound-parity.py)
- 普通 AnyTLS TLS 的十八个 `client-fingerprint` 选项均通过原生实机验证。十三种固定预设的 ClientHello 经归一化后与固定版 Mihomo 一致，`random` 和 `randomized` 验证了进程内一致性，三种空 PSK 预设均在发出 ClientHello 前拒绝连接。Chrome 与 ECH、mTLS 组合的 TCP 和 UDP 均通过，ShadowTLS v1 继续采用参考版的 TLS 1.2 握手行为。测试中 Front Door 无回退。[指纹实机对照](app-cases/anytls-outbound-parity.py)
- AnyTLS 的 ShadowTLS v2 出站通过十九组指纹实机对照。ClientHello 的 `supported_groups` 和 `key_share` 按参考版移除 X25519MLKEM768，并保留 `chrome_pq` 的旧版 Kyber。固定预设核对了归一化线格式，测试还覆盖 `random`、`randomized`、三种空 PSK 拒绝、HTTP/1.1 ALPN 和 TCP/UDP 转发。指纹矩阵关闭了握手服务端的 TLS 1.3 票据，现有无指纹回归仍运行带票据的覆盖。Front Door 专项无回退。[指纹实机对照](app-cases/anytls-outbound-parity.py)
- AnyTLS 的 ShadowTLS v3 出站按固定版 uTLS 的标准扩展顺序序列化带认证 Session ID 的 ClientHello。固定版 Mihomo、独立 Mahoro 和 Front Door 各对照十八组固定预设与 `random` 用例，以及五组 `randomized` 用例。后者覆盖 X25519 握手的四种 ALPN 配置、TCP、UDP 和仅支持 P-256 的端点拒绝。32 个固定种子的首个 ClientHello 在归一化后与参考版一致。[指纹实机对照](app-cases/anytls-outbound-parity.py) · [首轮握手对照](app-cases/fixtures/anytls-shadowtls-v3-randomized-hellos.txt)
- ShadowTLS v3 的 `randomized` 重试使用原始预设及签名前的 Session ID，收到不匹配的 `ServerHello` 回显时发送 `illegal_parameter`。32 组重试覆盖换组、cookie 以及两者同时出现，归一化后与参考版一致。实机捕获第二个 ClientHello 和告警，确认 TCP、UDP 均拒绝转发。Front Door 专项无 Go 回退。[重试报文对照](app-cases/fixtures/anytls-shadowtls-v3-randomized-retries.txt)
- AnyTLS 的 JLS 出站认证序列化后的 ClientHello 和 ServerHello。固定版 Mihomo、独立 Mahoro 与 Front Door 各通过 **21 组**指纹和 ALPN 对照，覆盖 TCP、UDP、三种空 PSK 及两种仅支持 TLS 1.2 的预设拒绝。`randomized` 在缺少服务端首选混合组密钥份额时按参考版拒绝握手。另验证了可信普通 TLS 的 HTTP/1.1 和 HTTP/2 回退、未受信证书拒绝，以及 HelloRetryRequest 后仍拒绝 JLS 转发。Front Door 专项无 Go 回退。[JLS 实机对照](app-cases/anytls-outbound-parity.py)
- AnyTLS 的 Restls 出站对照了 Chrome 106、Firefox 105、Safari 16 和 iOS 14。未指定或 Restls 无法识别的 `client-fingerprint` 按参考版使用 Chrome 106。TLS 1.2 和 1.3 各六组均通过归一化首个 ClientHello 和 TCP/UDP 实机对照，Front Door 无回退。[指纹实机对照](app-cases/anytls-outbound-parity.py)
- AnyTLS 的 Restls 出站按代理节点缓存 TLS 1.2 票据。Chrome 和 Firefox 支持独立载体的恢复握手，服务端轮换票据密钥后完成完整握手并采用新票据。Safari 和 iOS 继续使用完整握手。四种预设通过参考 Mihomo、独立 Mahoro 与 Front Door 的 **20 组**回环对照，涵盖归一化 ClientHello、TCP、UDP 和票据轮换。Front Door 无回退。[票据实机对照](app-cases/anytls-restls-resumption-parity.py)
- Trojan WebSocket 和 HTTPUpgrade 的 Restls 出站支持 Chrome、Firefox、Safari 和 iOS。每个载体完成 20 组固定版、独立 Mahoro 和 Front Door 对照，核对 ClientHello、TCP、UDP 和 TLS 1.2 票据轮换。包含固定版的组合偶发无回包时，从空票据缓存重新跑完整序列。两套 Rust 入口均通过 20/20 应用回放，零回退。[票据实机对照](app-cases/anytls-restls-resumption-parity.py)
- VLESS WebSocket 和 HTTPUpgrade 的 Restls 接入运行时根证书，核对浏览器 ClientHello 和协商的 HTTP/1.1。固定版、独立版和 Front Door 各通过 56 项回放，覆盖认证后的 TCP/UDP、WebSocket packetaddr、HTTPUpgrade XUDP 与提前数据。一个原生 iOS TLS 1.3 UDP 场景在握手完成后重试一次并通过。另通过 9 项 gRPC 回归。[线路回放](app-cases/vless-restls-websocket-parity.py)
- VLESS 普通 TCP 也支持 Restls。固定版、独立版和 Front Door 各通过 34 项回放，覆盖 TLS 1.2/1.3、六种浏览器指纹、默认和显式 TCP、私有 CA、证书名称、证书固定值及错误固定值拒绝、XUDP 和 packetaddr。16 项 WebSocket / HTTPUpgrade 回归在每个入口通过，固定版其中两项重试后通过。另通过三个入口的 gRPC Firefox 回归。本轮 ClientHello 回放在测试对端关闭会话票据。[普通 TCP 对照](app-cases/vless-restls-websocket-parity.py)
- VLESS Restls 的 HTTP/1.1 和 HTTP/2 各覆盖 TLS 1.2/1.3，独立版和 Front Door 合计各通过 56 项，固定版通过 42 项。固定版 H2 的 XUDP 和 packetaddr 均在 TLS 握手后反复超时。两套 Rust 入口连接固定版 Restls 和 H2 对端并转发到固定版认证入站，两种 UDP 编码均通过，其中原生有一项重试后通过。[HTTP/H2 对照](app-cases/vless-restls-http-parity.py)
- VLESS Restls 单路 XHTTP 在 HTTP/1.1 和 HTTP/2 上支持 stream-one、stream-up、packet-up 和 auto。固定版、独立版和 Front Door 各通过 96 项，覆盖 TLS 1.2/1.3、浏览器指纹、私有 CA、认证后的 TCP 和 UDP。HTTP/3 拒绝回放确认三个入口均未发送 QUIC 报文。原有 XHTTP 配置 48 项通过。[XHTTP 对照](app-cases/vless-restls-xhttp-parity.py)
- VLESS Restls XHTTP 分离下载支持继承、覆盖、仅下载启用和显式清除 Restls。固定版、独立版和 Front Door 各通过 10 项认证 TCP/UDP 回放。上传或下载单独使用不支持的 HTTP/3 时，请求拒绝且没有发出 QUIC 报文。stream-up 首次写入会返回实际拨号错误。三个入口分别连续 8 次在原 1500 毫秒期限内返回 503，正常 HTTP/3 的五种模式和分离路径也通过 TCP/UDP 回归。[分离下载和错误对照](app-cases/vless-restls-xhttp-split-parity.py)
- VLESS Restls Vision 在普通承载上对齐固定版。没有 VLESS 加密时配置可加载，连接完成承载初始化后记录诊断并关闭。启用 VLESS 加密后，固定版、独立版和 Front Door 各通过 24 项认证 TCP、UDP 回放，覆盖 12 种配置。未加密分支另覆盖 12 条运行时诊断，HTTP/2 未发出 PUT。[Vision 对照](app-cases/vless-restls-vision-parity.py)
- VMess Restls 在普通 TCP、WebSocket、HTTPUpgrade、HTTP/1.1、HTTP/2 和 Mekya 上匹配固定版浏览器 ClientHello。固定版、独立版和 Front Door 各通过 174 项认证 TCP/UDP 回放，另各通过 9 项 gRPC 和 7 项配置检查。TLS 1.2 票据恢复和失效通过 20 组实机。[VMess 指纹对照](app-cases/vmess-restls-fingerprint-parity.py) · [票据对照](app-cases/anytls-restls-resumption-parity.py)
- Snell 和 Shadowsocks 的强制 TLS 1.2 在固定版、独立版和 Front Door 各通过 28 项浏览器指纹及流量对照。TLS 1.2 票据恢复和可协商 TLS 1.3 的后端均通过既有用例。原生在发送握手前拒绝互相矛盾的版本设置。[强制 TLS 对照](app-cases/restls-plugin-fingerprint-parity.py)
- Restls 脚本中的固定随机长度按客户端配置独立取样，同一配置的连接复用已取样长度。固定版、独立版和 Front Door 各验证 12 个配置，每个配置建立两条认证连接。Snell 和 Shadowsocks 全部既有回放通过。
- `transport/restls/` 已结项。Snell 和 Shadowsocks 的空 `host` 在 TLS 1.2 和 1.3 均省略 SNI。固定版、独立版和 Front Door 各通过 20 项对照，覆盖证书固定值、显式校验名称、错误名称及没有校验策略时握手前的拒绝。普通 VMess 的空 `servername` 另核对从拨号地址推断名称。应用适配器的剩余承载组合继续按地图对应条目跟踪。[空主机对照](app-cases/restls-plugin-fingerprint-parity.py)
- VLESS TCP、WebSocket 和 HTTPUpgrade 的 TLS 1.2 票据分别通过 20 组对照，每组包含五次握手，涵盖票据恢复、失效和更新。包含固定版对端的两个 Web 承载有间歇性无回包，从空缓存重跑相关序列后通过。[票据对照](app-cases/anytls-restls-resumption-parity.py)
- 命名 AnyTLS 入站支持 `users` 映射、`IN-USER` 路由、明文显式启用和自定义填充方案。固定版 Mihomo、独立 Mahoro 和 Front Door 均通过独立客户端的 TCP、传统 UDP-over-TCP、v2 已连接 UDP、错误密码和凭据重载检查。重载保留已认证的载体及其逻辑流，新建载体采用更新后的凭据。固定版 Mihomo 客户端与三种服务端各通过十一组 TCP/UDP 场景，含 TLS、mTLS、ECH、ShadowTLS v1–v3、JLS 和 Restls TLS 1.2/1.3。Front Door 无回退。[入站实机对照](app-cases/anytls-inbound-parity.py)

## 入站复用的规则热重载

- 命名 Shadowsocks 的 AEAD、2022、传统加密和 Kcptun 已通过 12 组 sing-mux 对照。命名 VMess 通过 18 组对照，覆盖内建复用和 TCP、WebSocket、HTTPUpgrade、gRPC、mKCP 上的 sing-mux。重载后，现有 TCP 流和 UDP 关联继续转发，新 TCP 子流和首个数据报按当前规则选路。[Shadowsocks 对照](app-cases/shadowsocks-mux-routing-reload-parity.py) · [VMess 对照](app-cases/vmess-mux-routing-reload-parity.py)
- AnyTLS 的旧承载继续处理现有 TCP 流和 UDP 关联。承载上的新流和收到首个数据报的 UDP 流使用当前规则。固定版、独立 Mahoro 和 Front Door 对照共六组，覆盖 UoT v1 与 v2。[AnyTLS 对照](app-cases/anytls-routing-reload-parity.py)

## 隧道拨号重试

- TCP 和 UDP 隧道共享 5 秒拨号预算，临时失败时从 10 毫秒起带抖动地退避，最多尝试十次。DNS 地址族错误、无地址应答及回环拒绝会提前返回。提前握手失败时保留首包，拨号成功后按实际转发字节记账。
- 固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **6/6** 个回环 SOCKS5 场景，覆盖首次成功、两次失败后恢复和十次失败。单元测试验证提前握手失败后完整重放首包及连接统计。[拨号重试实机对照](app-cases/dial-retry-parity.py)

## SOCKS5 UDP

- `socks-port` 和 `mixed-port` 同时监听 TCP 和 UDP。UDP ASSOCIATE 保持 TCP 控制流，数据报按客户端 UDP 源地址复用出站 socket。两种端口的 UDP 连接都报告 `DEFAULT-SOCKS`。
- [实机对照](app-cases/socks-udp-parity.py) 验证鉴权握手、IPv4/IPv6、Hosts 域名、多目标复用、空数据报、非法头丢弃、规则拒绝、跳过仅支持 TCP 的代理、配置重绑，以及 `/connections` 的字节计数和关闭。参考 mihomo、独立 Rust 二进制和 Front Door 均通过，Front Door 实机回退日志为空。
- 从同一客户端 UDP 地址切换 SOCKS 与 Mixed 入口时，继续使用原来的出站端口、规则和连接 ID。包括迟到响应在内的回包从最近处理过数据报的入口发出。实机还覆盖了端口重绑、配置重载、回包入口已关闭时清理会话，以及控制面关闭后按新规则重新选路。
- [FakeIP UDP 实机对照](app-cases/fakeip-udp-parity.py) 通过 DNS 获取 IPv4/IPv6 FakeIP，验证域名选路和回包恢复原始 FakeIP。未分配或已清理租约的数据报在进入会话前丢弃，即使出站会话已缓存过该目标。
- 静态 `type: socks5` 节点的 `udp: true` 接通出站转发。实机覆盖用户名密码鉴权、上游返回未指定的中继 IP、数据报封装、多目标复用、代理链字段和计数，以及上游 TCP 控制连接关闭后注销 UDP 会话。
- UDP 会话接通 Selector、URLTest、Fallback、LoadBalance 和 GLOBAL。实机覆盖嵌套组、健康节点轮询、`disable-udp`、连接快照链路和运行时切换 Selector。已建立的会话沿用原节点。
- 规则可通过 `use:` 选择 provider 的 SOCKS5 UDP 节点。文件原子替换后，新会话使用刷新后的节点，既有会话继续使用原中继。实机核对了新旧 UDP 流量及 `providerChains`。
- 命名 `dialer-proxy` 同时承载 SOCKS5 出站的 TCP 控制流和 UDP 中继。两跳实机核对了每一跳的收发、内层 TCP 与 UDP 连接记录、全局流量去重，以及删除内层 UDP 连接后对外层会话的清理。
- Linux SOCKS5、Mixed 和固定目标 UDP 隧道按固定版接收缓冲区处理数据报，标准构建为 16 KiB，低内存构建为 8 KiB。两种构建的三个入口各通过 80 项对照，覆盖双栈目标、零长度载荷、入站与 DIRECT 回包的读满和超出边界，以及截断后继续接收。Windows 构建在 Wine 的 48 项 IPv4 对照中丢弃超限报文，随后仍可正常转发。实际 Windows 主机仍待复测。[UDP 接收边界对照](app-cases/udp-receive-window-parity.py)
- `common/buf` 的转发封装由 Rust 切片、`Vec`、`Bytes` 和 RAII 覆盖。已核对固定版调用点，并通过缓冲池、预读数据转发、回调顺序、Vision 七组互通、VMess 28 组帧对照、WebSocket 16 组覆盖头和 gRPC 流量检查。Vision 回放先通过真实探测确认启动完成，避免固定版控制面先就绪导致的偶发 EOF。TrustTunnel 帧格式和传输错误计数继续在各自单元跟踪。[Vision 实机对照](app-cases/vless-vision-parity.py)
- Linux 透明 UDP 在监听套接字和已连接回包套接字上都使用固定版接收上限。标准和低内存构建各验证了命名 TProxy、顶层 TProxy 和顶层 Redir 的双栈首包与后续包，覆盖边界和超长报文、回包源地址、会话复用和热重载。[透明 UDP 实机对照](app-cases/named-tproxy-parity.py)
- Shadowsocks UDP 入站在解码前应用同一接收上限。标准和低内存构建的三个入口各通过 35 项专门对照，涵盖命名与内嵌明文监听器的双栈边界、经典 AEAD 和 Shadowsocks 2022 的超长帧丢弃及后续合法报文恢复。通用 UDP 对照也在两种构建的三个入口各通过 80 项。[Shadowsocks UDP 实机对照](app-cases/shadowsocks-udp-receive-window-parity.py)
- SOCKS5 和 Shadowsocks 出站回包在解封装前应用同一上限。使用固定版代理作为本地上游，两种构建的三个入口各通过 48 项检查，覆盖 SOCKS5、明文 Shadowsocks、经典 AEAD 和 Shadowsocks 2022 的双栈目标、零长度回包、线格式长度边界及超长回包后恢复。[UDP 出站接收边界对照](app-cases/udp-outbound-window-parity.py)
- UDP 上传续期会重置空闲计时器，同时保留同一次接收。确定性回归核对续期后网络栈仍能交付已取出的数据报。固定版、CLI 和 Front Door 的 DIRECT 和 SOCKS5 共通过 18 项空闲回放，私有尾网 UDP 和两种 OpenVPN 承载也通过。 [空闲回放](app-cases/udp-idle-deadline-parity.py)
- DIRECT 和 SOCKS5 UDP 出站的空闲会话在 60 秒后注销。三个入口共通过 18 次到期观测，均在 60.01–60.08 秒，上传和下载各自续期。控制面核对了到期后同一客户端套接字建立的新关联。SOCKS5 用例覆盖固定版的 UDP deadline 包装器。[UDP 空闲超时对照](app-cases/udp-idle-deadline-parity.py)

## 代理 provider

- `proxy-providers` 接入 inline、文件和 HTTP/HTTPS YAML 订阅，支持名称与类型筛选、基础 override、age 解密、文件热加载、HTTP 验证器、订阅用量缓存和定时刷新。刷新失败时保留最后一次成功加载的节点。文件与 HTTP 更新后的代理组选路会读取新一代节点。
- HTTP 代理与规则 provider 共享手动和定时刷新的失败计数。启动下载失败且没有可用缓存时立即重试，后续按指数退避，成功后恢复配置的间隔。实机用例核对 23 秒刷新配置下的 20 秒首次退避、手动失败的计数继承、缓存保留和恢复后的 23 秒间隔。[Provider 刷新退避实机对照](app-cases/provider-retry-parity.py)
- 控制面接通 `/providers/proxies` 的列表、详情、更新和健康检查，以及 provider 内节点查询和单节点探测。代理组的 `use:` 和 `include-all-providers` 接入实际拨号，连接快照记录所用 provider。
- 自动健康检查支持 `enable`、`interval`、`lazy`、`timeout` 和 `expected-status`。代理组可为 `use:` 注册探测 URL。URLTest、Fallback 和 LoadBalance 根据对应 URL 的健康结果选择节点。
- LoadBalance 支持一致性哈希、轮询和粘性会话。两种哈希策略支持 `hash-key: in-user`，匿名请求仍按地址选路。一致性哈希使用与参考实现相同的公共后缀数据。粘性会话最多保存 1,000 项并在写入 10 分钟后过期。没有健康节点时回退到首节点。[实机对照](app-cases/load-balance-parity.py) 覆盖域名与用户亲和性、健康状态变化和配置错误，Front Door 回退日志为空。
- URLTest、Fallback 和 LoadBalance 在代理拨号遭拒时立即触发 provider 探测，其他错误按组的 `timeout` 和 `max-failed-times` 累计。URLTest 对 UDP 建链错误使用相同规则。延迟握手的首写错误参与累计，首写成功重置计数。探测结果继续用于新连接选路。[拨号失败实机对照](app-cases/group-dial-health-parity.py) 覆盖静态节点、动态 provider、计数窗口、Selector、UDP 和 VLESS 延迟握手。
- URLTest 复用选中的节点 10 秒。手动固定和解除固定会清除缓存，组内拨号失败触发的健康检查在开始和结束时清除缓存。省略 `tolerance` 时使用 0 毫秒。`/group/:name/delay` 使用组自己的探测 URL。[URLTest 实机对照](app-cases/url-test-cache-parity.py) 覆盖缓存内实际转发、到期换节点、容差、手动切换，以及在健康检查进行中读取选中节点后再次换路。
- [代理组选项实机对照](app-cases/group-options-parity.py) 覆盖弱类型配置、包含选项的成员顺序、`default-selected` 与持久化选择、控制面字段、非法热重载和实际 TCP 转发。
- Fallback 手动固定失效节点时会按组的探测 URL 和状态码要求复测，控制面等待复测结束。若固定节点仍失效，首次检查解除固定并从它之后继续寻找健康节点，下一次从组首开始。规则模式先检查再拨号，因此首条连接已从组首开始选路。节点从 provider 移除时保留固定名，直到手动解除固定。[Fallback 实机对照](app-cases/fallback-selection-parity.py)
- 规则匹配会逐层检查代理组当前选中的节点。命中 `PASS` 后继续外层规则列表，子规则中命中 `PASS-RULE` 后继续当前子规则列表。正常拨号保留完整代理组链，检查阶段的轮询不会消耗下一节点。TCP 和 UDP 均经实机对照，Front Door 回退日志为空。[命名隧道实机对照](app-cases/named-tunnel-parity.py) [负载均衡实机对照](app-cases/load-balance-parity.py)
- 静态代理和 provider 中的 `type: rematch` 可以更新 `rematchName` 和子规则链，再从规则列表开头匹配。同一节点在一次匹配中重复出现时终止循环，循环告警仍待接入日志。TCP、UDP、嵌套组、空值清除子规则和 `-t` 错误诊断均经实机对照，Front Door 回退日志为空。[REMATCH 实机对照](app-cases/rematch-parity.py)
- 内建 `REJECT`、命名 `type: reject` 和作为最终出站时的 `PASS-RULE` 向 TCP 客户端返回 EOF。代理组内的 `REJECT-DROP` 将 EOF 延后 60 秒，发包、半关闭和控制面删除连接均会先移除连接记录。UDP 直接丢弃。实机核对了静态和 provider 节点、连接链、字节统计、自然到期以及 `-t`，Front Door 无回退。[拒绝出站实机对照](app-cases/reject-outbound-parity.py)
- [代理 provider 实机用例](app-cases/proxy-provider-parity.py) 共 **70/70**。其中 inline 17/17、文件 12/12、HTTP/HTTPS 14/14、健康检查 8/8、健康选路 5/5、代理组探测注册 4/4、静态代理组探测 10/10。静态代理组通过 Compatible provider 执行探测，支持默认周期、手动检查、lazy 和超时。独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。
- `override-expr` 在常规字段覆盖和节点改名之后按顺序执行。验证覆盖路径更新、过滤与多结果管道、集合变换、正则匹配和插值。[Go 录制对照](app-cases/override-expr.jsonl) **112/112**，[实机用例](app-cases/override-expr-parity.py) **9/9**，包括语法和求值错误、文件更新、失败后保留节点与实际拨号。极端正则和 YAML 样式的逐字节等价仍待扩大验证。
- 八组订阅链接回放中，独立 Mahoro 与 Front Door 各通过 **48/48**。文件和 HTTP 源可导入明文及 Base64 URI 列表，已验证 HTTP/HTTPS、SOCKS、Shadowsocks、ShadowsocksR、Trojan、AnyTLS、VLESS 和 VMess 链接。覆盖 SIP002、旧版 SS、Xray AEAD 与 V2RayN JSON。用例验证实际 TCP 转发，包括 Trojan TLS/WebSocket/HTTPUpgrade 与 VLESS、VMess 的 TCP/WebSocket。AnyTLS **7/7**，覆盖百分号编码、显式空密码、重名、八进制端口、不带端口的链接被忽略，以及 `hpkp` 和 `insecure=1` 的校验行为。URL 查询中错误的百分号编码字段会被跳过，同一链接的其他字段和第一个有效同名字段仍可用。无效订阅用例对比 HTTP 状态和转换错误后缀，YAML 解析错误前缀仍有差异。[订阅链接实机用例](app-cases/proxy-subscription-parity.py)
- `ssr://` 订阅通过 **9/9** 项实机对照。文件和 HTTP 源覆盖标准和 URL-safe Base64、空名称、同名编号、八进制端口与无效链接。`origin` + `plain` 出站通过 TCP 和 UDP 验证 Unicode 和非 UTF-8 密码，失败刷新后继续使用旧节点。Go 解析对照另核对了 `obfs-param`、`protocol-param` 和默认 UDP。Front Door 回退日志为空。[固定版转换器](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/common/convert/converter.go#L495-L552)
- [链式拨号实机用例](app-cases/dialer-proxy-parity.py) 共 **11/11**。静态节点和 provider 节点的 TCP `dialer-proxy` 可命名代理或代理组。内外连接分别计数，控制面关闭上游连接会终止转发。配置重载和 `-t` 校验会拒绝找不到目标或存在循环的静态配置。
- `hysteria://` 通过固定版 Mihomo、独立 Mahoro 和 Front Door 的 **6/6** 组实机验证。文件明文与 HTTP 无填充 Base64 订阅可导入并实际转发 TCP、UDP，覆盖同名编号、无效刷新后保留节点、IPv6 和八进制端口。保留非 UTF-8 鉴权与混淆密钥，核对 `upmbps`、`downmbps`、SNI、ALPN、WeChat 和 XPlus。Front Door 回退日志为空。[订阅实机对照](app-cases/hysteria-outbound-parity.py) · [固定版转换器](https://github.com/MetaCubeX/mihomo/blob/0455d0d28c4526937380505153e65a843d8612e8/common/convert/converter.go)
- 订阅链接和链式拨号用例在独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。

复现实机对照

```sh
cargo build -p mahoro-cli
python3 rust/app-cases/proxy-provider-parity.py
python3 rust/app-cases/override-expr-parity.py
cargo test -p mahoro-core matches_recorded_mihomo_overrides
python3 rust/app-cases/proxy-subscription-parity.py
python3 rust/app-cases/dialer-proxy-parity.py
```

## 规则 provider

- 域名 trie 使用固定版 Go 的 Unicode 17.0 逐码位小写映射。对照覆盖 1,112,064 个 Unicode 标量值，其中 1,488 个发生变化。MRS 编译和导出逐字节匹配，DNS 策略验证了含 `İ` 的配置匹配对应 ASCII 域名及其子域。[MRS 线格式对照](app-cases/mrs-wire-parity.py) · [DNS 策略对照](app-cases/dns-policy-parity.py)
- `rule-providers` 支持 Domain、IPCIDR 和 Classical 规则，文件及 HTTP 源可读取 YAML、文本和 MRS。转发路径支持 `RULE-SET`、`src` 和 `no-resolve`，控制面支持 `GET /providers/rules` 和 `PUT /providers/rules/{name}`。
- 文件保存或原子替换后自动刷新。HTTP 源支持自定义请求头、命名代理、ETag、本地缓存、大小限制和周期刷新。失败时继续使用最后一次成功加载的规则。Front Door 的 `-t` 校验 provider 配置，既有 Go 回退保留错误文案与标准输入。
- [规则 provider 实机用例](app-cases/rule-provider-parity.py) 共 **33/33**，包括 inline 12/12、文件 10/10、HTTP 11/11。独立二进制和 Front Door 均通过，Front Door 实机回退日志为空。另实测了 HTTPS 自定义 CA 与三个 `-t` provider 用例。
- [BundleMRS 实机用例](app-cases/rule-bundle-parity.py) 核对文件和 HTTP provider 的 `path-in-bundle`。启动优先读取有效的本地文件，其次读取数据目录的 `BundleMRS.7z` 条目。条目解析成功后写入 provider 的缓存路径，启动时间戳来自归档条目。用例覆盖归档文件名大小写、嵌套 MRS 条目、无效本地内容、归档条目缺失或无效时的 HTTP 回退、新目录热更新和手动刷新。实机覆盖 LZMA2 和 Zstandard 两种归档。7z 的 Zstandard 解压与 MRS 共用 Rust 解码器，独立二进制和 Front Door 的依赖中均已移除 libzstd。
- Windows 构建中，EasyTier 的 protoc 下载器会启用 ZIP 的 Zstandard 功能。本地 Zstandard 适配库提供缓冲读取、归还底层读取器与流式写入，写入使用 zstd 0.14 的 Rust 后端。启用默认 ZIP 功能的最小工程通过 Windows MSVC 和 GNU 目标编译检查，适配库的缓冲边界用例在 Linux 通过。
- Domain 与 IPCIDR 的文本、YAML 规则均由 Rust 流式编码为 MRS，Front Door 的正常转换走同一实现。与 mihomo 逐字节对照通过单块转换和导出 **17/17**、完整帧及分块边界 **11/11**。另有 **211/211** 组压缩载荷通过，包括跨块匹配、历史窗口淘汰、FSE 表复用和 Huffman 表复用。MRS 解码改用纯 Rust 的 `ruzstd`。解码实机 **22/22**，涵盖历史文件、串接帧、可跳过帧、256 MiB 声明窗口、校验和、截断与未知字典。另有 50 组由不同压缩级别和分帧方式生成的 Domain 与 IPCIDR 文件通过导出对照。[MRS 转换实机对照](app-cases/mrs-wire-parity.py)
- `convert-ruleset` CLI 对照 **28/28**，独立二进制与 Front Door 共用 Rust 入口，参数与文件路径保留原始 OS 值。用例校验退出码、首行诊断、规则警告、目标文件保留或截断、非 UTF-8 路径和流式输入。Front Door 在这些用例中零回退，仍可通过 `RUST_ANYTHING_UNIT_CONVERT_RULESET=original` 显式切换到参考程序。

复现实机对照

```sh
cargo build -p mahoro-cli
python3 rust/app-cases/rule-provider-parity.py
```

## TUN 入站

- Linux 顶层和命名 TUN 都会转发零长度 UDP 数据报。固定版、独立 Mahoro 和 Front Door 通过空首包、同会话后续空包与普通数据报交替回显的对照。命名监听覆盖 IPv4、IPv6 和热重载后的会话。[顶层 TUN 对照](app-cases/tun-parity.py) · [命名 TUN 对照](app-cases/named-tun-parity.py)
- 顶层 `tun:` 已在 Linux 接入守护进程。`mahoro-tun` 的 `device` 特性用 `xtun` 创建接口，由 `tcpip` 用户态栈接收发往任意目的地址的 TCP、UDP 和 ICMP 回显，`stack` 的三种取值共用该栈。接口名缺省为 `Meta`，MTU 缺省为 9000，IPv4 地址取 `fake-ip-range` 首地址并改为 `/30`，`inet6-address` 沿用配置加载时的 IPv6 判定。启动和失败日志与参考一致。`/configs` 的 `tun` 报告运行中的接口名和 `gso-max-size`，启动失败时报告 `enable: false`。
- TCP 和 UDP 按参考元数据进入隧道，类型为 `Tun`，入站名为 `DEFAULT-TUN`。TCP 的入站地址取目的地址，UDP 不带入站地址。UDP 回包以原目的地址为源写回接口，与 SOCKS 等入站共用会话表。`dns-hijack` 按参考规则去掉协议前缀并替换首个 `any`，并追加接口地址的下一个地址的 53 端口。未指定地址的条目劫持所有发往 53 端口的查询。UDP 应答截断到 2048 字节，TCP 按长度帧连续应答且不截断。解析错误沿用 Go `netip.ParseAddrPort` 的文案。
- 发往接口网段或 FakeIP 的 ICMP 回显，以及启用 `disable-icmp-forwarding` 时的全部回显，均由本地应答。其他目的地址按 `interface-name` 和 `routing-mark` 直连转发，收到对端回包后再应答。与 sing-tun 一致，先使用原始 ICMP 套接字，无权限时改用非特权套接字。
- 重载和 PATCH 按 `ReCreateTun` 比较排序后的配置。配置相同则保留接口，变化则先关闭旧接口再创建。启动失败时记录错误并报告 TUN 已关闭。控制面 PATCH 支持启停和更新参数。守护进程退出时释放本进程创建的接口配置。
- Linux 自动路由、接口发现、继承描述符和选择器的验证结果见[兼容范围](#后续兼容范围)。`udp-timeout` 与 `endpoint-independent-nat` 暂沿用入站共用的 UDP 会话超时和回包方式。
- 固定版 Mihomo、独立 Mahoro 和 Front Door 在两个隔离网络命名空间中各通过 **20/20** 项对照，Front Door 回退日志为空。对照覆盖接口属性、`/configs`、TCP/UDP 回显及连接元数据、UDP 与 TCP DNS 劫持、FakeIP、REJECT、ICMP 本地应答与转发、相同与变更配置的重载、无效 `dns-hijack` 后恢复、PATCH 关闭、退出清理和日志。用例同时验证不可用选项使独立 Mahoro 拒绝启动、Front Door 回退。Windows GNU（zig cc 提供 C 工具链）与 Android ARM64 通过严格 Clippy。[TUN 实机对照](app-cases/tun-parity.py) · [ADR-008 修订](DECISIONS.md#adr-008-tun-用户态-tcpip-协议栈首期选型)

## Wave 2E 交付

- `mahoro-api` 提供版本、配置查询与热更新、代理和代理组选择及延迟测试、规则开关、连接快照及关闭、DNS 查询、缓存清理和持久化存储。连接、流量、内存和日志支持 WebSocket。控制面支持 Bearer、WebSocket 查询令牌和 CORS。
- Android 的 `android-cmfa` 构建默认启用嵌入式控制面。`/configs` 和 `/rules` 允许查询，写方法在鉴权后返回 405。规则禁用、Geo 数据更新和核心升级路径在鉴权后返回 404，`/restart` 直接返回 404。面板更新、存储、WebSocket 和公开 DoH 继续服务。Android API 37 x86_64 模拟器中，固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **92/92**，Front Door 回退日志为空。两个普通 Android 构建各通过 **4/4** 个配置和重启路由检查。[CMFA 控制面对照](app-cases/controller-cmfa-parity.py)
- Android 进程在启动时从 Bionic 读取并固定本地时区偏移。日志、`age` 创建时间、规则和 provider 时间、延迟历史及连接 REST/WS 时间戳沿用该偏移。实机覆盖历史文件的夏令时差异、秒级偏移、UTC 回退及越界偏移的 HTTP 500。Android API 37 x86_64 上，固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 **10/10**，Front Door 回退日志为空。Android x86_64 和 ARM64 均通过严格 Clippy。[Android 时区实机对照](app-cases/android-timezone-parity.py) · [Bionic 时间接口](https://android.googlesource.com/platform/bionic/%2B/main/libc/include/time.h)
- `external-doh-server` 在配置的绝对路径上挂载公开的 DNS GET 和 POST，沿用控制面的 CORS。挂载路径在监听器启动时确定，后续请求使用热重载后的 DNS 配置。[DoH 实机对照](app-cases/controller-doh-parity.py) **38/38**，覆盖 HTTPS 证书校验、Bearer 边界、Hosts、FakeIP、无效报文、EDNS、512 与 2048 字节应答上限，以及 DNS 停用和恢复。
- 独立守护进程提供 `POST /restart`。发送 JSON 响应后释放监听器，并以原参数和环境重新启动。[重启实机对照](app-cases/controller-restart-parity.py) 通过 TCP、TLS 和 Unix socket 核对鉴权、应答完整性、WebSocket 存续期间的重启、PID 保留、磁盘配置重读及启动和关闭脚本。Windows 重启分支仍待实机验证。
- 独立守护进程的 `POST /upgrade` 支持 `release`、`alpha` 和自动通道，以及 `force=true`。安装前校验压缩包、保留现有可执行文件的权限并写入 `meta-backup`。完成安装后返回 JSON 并重启，下载和解包失败时继续使用原进程及文件。Windows x86-64 在 Wine 下验证了固定版、独立版和 Front Door 的 ZIP 安装、备份与重启，Front Door 更新到独立版的发布可执行文件。MinGW 联合构建遇到 EasyTier 导出序号超限，本次用隔离的构建禁用了该可选功能。实际 Windows 主机和 macOS 的升级仍待验证。[内核升级实机对照](app-cases/controller-core-upgrade-parity.py)
- `POST /upgrade/ui` 接入面板更新。启动和配置重载会填充空面板目录，按 `external-ui-name` 安装到对应子目录。[面板实机对照](app-cases/controller-ui-parity.py) 覆盖重定向、ZIP 与 tar.gz、单层目录展开、公开静态文件、更新鉴权、并发更新、拒绝越界路径和失败时保留已有面板。安装使用同文件系统内的目录重命名，目标目录作为文件系统挂载点时仍待适配。
- `mahoro-cli` 从 YAML 文件、标准输入或 Base64 加载 RawConfig，启动 HTTP、SOCKS 和 Mixed TCP 监听器。支持端口热切换、SIGHUP 重新加载、SIGINT/SIGTERM 关闭和每秒流量统计。控制面支持 TCP、服务端 TLS 和 Unix socket，同时提供本地 External UI。
- 顶层 `tunnels:` 支持缩写和映射两种配置，转发固定目标的 TCP 和 UDP。指定出站时优先使用该出站，否则按当前模式和规则路由。转发与 SOCKS 共用按客户端源地址索引的 UDP 会话，回包使用最新入口。控制面热重载可替换目标、移除监听器并重试之前绑定失败的端口。[固定目标转发实机对照](app-cases/tunnel-inbound-parity.py) 核对参考 mihomo、独立二进制和 Front Door，实机回退日志为空。
- 顶层 `tunnels:` 的监听地址可使用系统服务名。按 TCP 和 UDP 各自的端口解析，服务名匹配忽略大小写。Linux 实机覆盖 `http-alt` 的重复定义取最后一项、`raid-am` 的 TCP 和 UDP 端口不同，以及通过控制面移除和重新加载服务名监听。Windows GNU 编译通过，Windows 运行时仍待验证。[固定目标转发实机对照](app-cases/tunnel-inbound-parity.py)
- 顶层 `tunnels:` 中的无效网络、缺少端口、错误字段数量和未知代理均由 Rust 返回参考文案。实机核对 `-t`、控制面 400 响应以及配置失败后既有连接继续转发，Front Door 回退日志为空。[固定目标转发实机对照](app-cases/tunnel-inbound-parity.py)
- `listeners:` 下的 `type: tunnel` 支持端口列表和区间、入站名称、指定代理、指定规则链及嵌套 `SUB-RULE`。监听器可指定 Linux `routing-mark`。控制面热重载会应用监听器配置，已建立的 TCP 连接继续转发。[命名隧道实机对照](app-cases/named-tunnel-parity.py) 验证 TCP、UDP、`IN-NAME`、连接元数据、配置诊断、端口冲突和重载，Front Door 回退日志为空。
- 命名隧道的 `listen` 校验对齐 IPv4、IPv6、内嵌 IPv4、作用域后缀和出错位置的文案。控制面返回原始错误文本，`-t` 按参考实现的日志格式处理百分号和 Unicode 字符。[命名隧道实机对照](app-cases/named-tunnel-parity.py)
- 命名隧道按参考结构解码器的顺序汇总字段类型错误和缺少的字段。实机核对网络数组下标、`routing-mark` 的语法和溢出、科学计数法、非法端口和重名，同时校验 `-t` 日志和控制面 400 响应。Front Door 回退日志为空。[命名隧道实机对照](app-cases/named-tunnel-parity.py)
- HTTP 和 Mixed 入站对齐 Basic 鉴权的响应头及状态码。缺少凭据返回 407，错误凭据返回 403。客户端可用 `Proxy-Connection: keep-alive` 在同一连接上重试，CONNECT 应答沿用请求的 HTTP 版本。实机核对了 HTTP/1.0、大小写混合的 Basic 前缀、实际流量和 `IN-USER` 规则命中。[HTTP 入站实机对照](app-cases/http-inbound-parity.py)
- 普通 HTTP 代理按消息边界转发，同一客户端连接可访问多个源站。相同用户和目标可复用已选路的上游连接，用户变化后按新身份选路。实机覆盖流水线请求、定长和分块传输、HEAD、重定向、HTTPS 源站、502 后继续请求，以及 Upgrade 后双向透传。已鉴权连接若显式提交错误凭据，Rust 返回 403。[HTTP 转发实机对照](app-cases/http-forwarding-parity.py)
- `listeners:` 下的 `type: http` 支持端口列表、独立用户、入站名称和 `rule`、`proxy` 路由覆盖。省略用户表时继承全局鉴权、来源限制和跳过鉴权前缀。显式空用户表允许该监听器关闭鉴权。实机核对 CONNECT、普通 HTTP 转发、重复名称、认证表热更新和旧连接保留。[HTTP 入站实机对照](app-cases/http-inbound-parity.py)
- 命名 HTTP 入站支持 TLS 1.2 和 1.3、内联或文件证书，以及客户端证书请求和校验模式。文件证书可热换，证书和私钥不匹配时继续使用最后一组有效凭据。实机核对轮换前连接、Basic 鉴权和 Front Door 零回退。[命名 HTTP TLS 实机对照](app-cases/named-http-tls-parity.py)
- Linux 的 `controller-ech` 构建支持命名 HTTP 入站的 `ech-key`。实机对照覆盖内联和多密钥文件、密钥与证书独立热换、ECH 接受和空重试列表、Basic 鉴权、mTLS 及实际转发。Front Door 在这些用例中零回退。命名 HTTP/SOCKS/Mixed 的 REALITY 已另行接通并验证。[命名 HTTP ECH 实机对照](app-cases/named-http-ech-parity.py)
- 命名 SOCKS 入站支持 SOCKS4/4a、SOCKS5、默认开启的 UDP 中继，以及端口列表、用户鉴权和规则覆盖。实机核对双向 TLS、跨端口复用 UDP 会话、无效配置诊断、关闭 UDP 与更换账号后的旧连接续传。配置了 SOCKS5 账号的监听器会发起密码校验，即使客户端只声明了无认证方法。Front Door 在这些用例中零回退。[命名 SOCKS 实机对照](app-cases/named-socks-parity.py)
- 命名 Mixed 入站在同一端口处理 HTTP、SOCKS4/4a、SOCKS5 和默认开启的 UDP 中继，沿用监听器级鉴权、路由覆盖和热重载。实机核对普通 TCP、mTLS、HTTP CONNECT、UDP 及 Linux ECH 下的 HTTP 转发和证书轮换。两组对照的 Front Door 回退日志均为空。[TCP/UDP 实机对照](app-cases/named-socks-parity.py) · [ECH 实机对照](app-cases/named-http-ech-parity.py)
- Linux 命名 REDIR 入站从 netfilter 读取 TCP 原始目的地址。隔离网络中的 IPv4 和 IPv6 转发对照覆盖 `IN-TYPE,REDIR`、指定出站、配置诊断和监听重载后旧连接继续转发。Front Door 回退日志为空。Android 仍待实机验证，macOS 和 FreeBSD 的原始目的地址查询仍待迁移。[命名 REDIR 实机对照](app-cases/named-redir-parity.py)
- Linux 命名 TPROXY 入站支持 IPv4、IPv6、TCP 和默认开启的 UDP。UDP 提取原始目的地址与 DSCP，以原始目的地址和端口回包，回复套接字随 UDP 会话回收。两网络命名空间实机对照覆盖空数据报、会话复用、TCP 和 UDP 的入站规则、重载后既有会话继续转发。Front Door 回退日志为空。Android 仍待实机验证。[TPROXY 实机对照](app-cases/named-tproxy-parity.py)
- Linux 顶层 `tproxy-port` 接入 TCP 和 UDP，入站名为 `DEFAULT-TPROXY`。实机验证双栈转发、UDP 端口占用时 TCP 继续服务、`PATCH /configs` 更换和停用端口，以及非强制 `PUT /configs` 保留运行端口。Front Door 回退日志为空。[顶层 TPROXY 实机对照](app-cases/named-tproxy-parity.py)
- Linux 顶层 `redir-port` 同时提供 `DEFAULT-REDIR` TCP 和 `DEFAULT-TPROXY` UDP。实机分别通过 IPv4、IPv6 的 netfilter REDIRECT 和 TPROXY 规则对照了转发、连接元数据、端口热切换和重载后的既有会话。Front Door 回退日志为空。[顶层 REDIR 实机对照](app-cases/named-tproxy-parity.py)
- Linux 的 `iptables` 配置接入 IPv4 TPROXY、策略路由、出站标记、网段绕过和 TCP/UDP DNS 重定向。隔离网络验证了规则顺序、实际转发、重载和退出清理，Front Door 回退日志为空。Rust 为内建链中的自有规则添加注释，重载失败时恢复上一组规则，并在 `PATCH /configs` 切换 TPROXY 端口时同步更新拦截规则。非回环接口开启的 IPv4 转发按 mihomo 行为保留。[自动防火墙实机对照](app-cases/iptables-parity.py)
- 启动或经控制面切换顶层透明端口时，TCP 绑定失败会停用对应入站，`GET /configs` 报告该端口为 `0`。守护进程与其他监听器继续服务，端口释放后可通过 `PATCH /configs` 重试。三端实机覆盖 REDIR 和 TPROXY 的 TCP、UDP 端口占用情况。[端口冲突对照](app-cases/named-tproxy-parity.py)
- `inbound-tfo` 和 `inbound-mptcp` 应用于新建的代理入站、固定目标转发和 DNS TCP 监听器。配置重载保留的套接字沿用创建时的选项。控制面首次启动使用默认 TCP 选项，SIGHUP 重绑 TCP 和 TLS 时使用重载后的设置。[监听套接字实机对照](app-cases/inbound-socket-parity.py) 读取 Linux 内核状态，验证 Fast Open 的 SYN 数据、MPTCP 协商、MPTCP 禁用时的 TCP 回退和热重载。Front Door 回退日志为空。隔离网络内也核对了控制面 TCP/TLS、命名隧道及 DNS 的非零 `SO_MARK`。
- 已迁移的出站适配器会根据节点配置的 `mptcp` 建立 TCP 传输，控制面显示节点的有效配置。通过 `dialer-proxy` 转发时，上游节点决定物理连接的套接字选项。[出站 MPTCP 实机对照](app-cases/outbound-mptcp-parity.py) 核对 Linux 协商、普通 TCP 对端、MPTCP 禁用的隔离网络、provider 覆盖热更新和 SOCKS5 UDP 关联的 TCP 控制连接。Front Door 回退日志为空。
- 出站 `tfo` 已接入 Linux TCP 拨号与控制面。内核允许时随 SYN 发送首包，服务端先发数据时等待客户端首包最多 200 毫秒，随后发起普通握手。内核关闭客户端 Fast Open 时，显式启用 `tfo` 的拨号会失败。[出站 Fast Open 实机对照](app-cases/outbound-tfo-parity.py) 核对 SYN 数据、普通 TCP 对端、`dialer-proxy`、provider 覆盖热更新和 Linux 内核禁用行为。Front Door 回退日志为空。
- `DIRECT` 和 `COMPATIBLE` 按适配器登记 TCP 源地址及本地 UDP 源端口，连接关闭后清理登记。TCP 接收早于套接字登记时会等待对应目的地址的拨号完成，再核对实际源地址。保留 `DISABLE_LOOPBACK_DETECTOR` 和 CMFA 的禁用行为。[直连回环实机对照](app-cases/direct-loopback-parity.py) 验证普通转发、TCP/UDP 回环判定和环境开关。Front Door 回退日志为空。
- 命名 `type: direct` 支持 TCP/UDP、直连 DNS、`ip-version`、Linux `interface-name`、`routing-mark` 和 `mptcp`，并沿用每个适配器自己的回环检测。和参考实现一致，直连节点直接拨号，配置中的 `dialer-proxy` 不生效。[命名直连实机对照](app-cases/named-direct-parity.py) 验证各地址族、回退、UDP 会话后续目的地和 provider 覆盖热更，Front Door 回退日志为空。也在隔离网络内核对了非零路由标记、接口绑定和 MPTCP 协商。
- SIGHUP 重新读取启动配置并应用 CLI 覆盖，重绑 TCP、TLS 和 Unix 控制面监听器。新监听器使用新的 Bearer、CORS 和 DoH 设置。旧的 HTTP 持久连接关闭，已升级的 WebSocket 继续收发。无效配置保留正在运行的监听器，单个监听器绑定失败时其他监听器继续服务。`PUT /configs` 只重新加载代理内核。[SIGHUP 实机对照](app-cases/controller-sighup-parity.py)
- Windows 上可通过 `external-controller-pipe` 或 `-ext-ctl-pipe` 监听 `\\.\pipe\mahoro` 这类地址。管道的 REST 和 WebSocket 访问由 Windows ACL 控制，默认 ACL 与参考实现一致，可通过 `LISTEN_NAMEDPIPE_SDDL` 配置。管道名称冲突或 SDDL 无效时，其他控制面监听器仍可服务。Wine 下的固定版依赖补上对象路径大小写无关标志后，三入口通过 REST、WebSocket、ACL、CLI 覆盖和重载检查。固定版原始构建在同一 Wine 环境不能绑定管道，实际 Windows 主机仍待复验。[Windows 管道对照脚本](app-cases/controller-pipe-parity.py)
- 独立命令提供 `-d`、`-f`、`-ext-ctl`、`-secret`、`-t`、`-v`、`age`、`generate` 和 `convert-ruleset`。常规守护进程入口已接入 Front Door，`RUST_ANYTHING_UNIT_DAEMON=original` 可切回参考实现。

## 验证

- [版本契约实机用例](app-cases/version-contract.py) 核对 `-v` 原生 Mahoro 输出、`--compat-version` 兼容前缀、构建信息、功能标签、`/version` 及默认 `global-ua`。按 ADR-011，版本号与固定基线的发行标签 `v1.19.34` 一致，用例同时核对 `reference/mihomo` 的标签。历史回放保留原版本快照，并按 ADR-006 在比较时归一化品牌、编译器和功能标签。原始 Rust 输出另由版本用例校验。
- [配置文件实机对照](app-cases/yaml-config-parity.py) 覆盖 YAML 首文档、空值默认配置、UTF-8 与 UTF-16 BOM，以及文件、标准输入和 Base64 参数。用例还核对启动样例配置、控制面从 UTF-16 文件重载和拒绝零字节文件。
- [YAML 语法诊断实机对照](app-cases/yaml-diagnostics-parity.py) **25/25**，核对文件、标准输入、Base64 和控制面重载的错误文案及行号。失败重载保留当前运行配置。历史无效 YAML 用例已由 Rust 提供诊断。
- 工作区 `cargo fmt --check`、`cargo clippy --workspace --all-targets -- -D warnings` 和 `cargo test --workspace` 通过，**289/289**，另有 33 项需单独执行。Windows GNU 目标的 CLI 通过交叉检查，关闭 `proto-wireguard` 的出站构建也通过。
- 最新 Linux 工作区检查通过格式化、严格 Clippy 及 547 项常规测试。另有 43 项测试默认跳过，前次已单独通过，本轮未全量复跑。
- UDP 接收窗口在 Linux 三个入口各通过 80 项。Wine 中使用 Windows 构建在 IPv4 的 SOCKS5、Mixed 和固定隧道及 DIRECT 回复上各通过 48 项，核对超限报文丢弃和随后收包。工作区使用修复 Windows GNU 编译的 `socket2` 0.6.7。独立版和 Front Door 的 Windows GNU 发布构建均启用默认功能，含 EasyTier，并在 Wine 各通过 48 项 UDP 检查。实际 Windows 主机仍待复测。[UDP 窗口对照](app-cases/udp-receive-window-parity.py)
- 固定 TLS 证书指纹时，匹配到签发证书会继续验证叶证书的签发链及名称。测试覆盖有效链、附带固定签发证书但未经其签发的叶证书，以及名称不匹配。[证书指纹回归](../crates/mahoro-tls/src/ca.rs)
- 控制面实机对照 **123/123**，VLESS、ECH 和 Sudoku 生成器 **4/4**。控制面用例覆盖 REST 状态码、响应 JSON、鉴权与 CORS、WebSocket 帧、DNS 查询、真实代理流量和连接关闭。独立二进制和 Front Door 均通过，实机用例的 Front Door 回退日志为空。[控制面实机对照](app-cases/controller-parity.py)
- `/dns/query` 的 `SVCB` 和 `HTTPS` 响应与固定版 Mihomo 对照 **6/6**。AliasMode 保留目标名的 ASCII 标签，ServiceMode 核对 ALPN、端口、地址提示、ECH、`dohpath`、`ohttp` 和私用参数。包含非 UTF-8 字节的 ALPN 在三个响应区段中原样转义。UDP 和 TCP DNS 监听器逐字节转发 ALPN，连续通过 UDP、TCP 和 REST 查询每种记录只触发一次上游请求。Hickory Proto 0.26.4 回移上游的字节存储改动，依赖库测试通过 **234/234**。[RFC 9460 §7.1](https://www.rfc-editor.org/rfc/rfc9460.html#section-7.1) · [依赖来源](../vendor/hickory-proto/MAHORO.md) · [DNS 转发实机对照](app-cases/dns-upstream-types-parity.py)
- `/dns/query` 的 `TXT`、`HINFO`、`NAPTR`、`NINFO`、`SPF`、`UINFO` 和 `AVC` 与固定版 Mihomo 实机对照 **7/7**。三段应答共用记录格式，保留各段字符字符串、空字符串、引号和反斜杠，按十进制转义不可打印字节。DNS 缓存回归和控制面 DoH **38/38** 也通过。[RFC 1035 §5.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1) · [RFC 3403 §4.1](https://www.rfc-editor.org/rfc/rfc3403.html#section-4.1)
- `/connections`、`/traffic`、`/memory` 和 `/logs` 的 WebSocket 握手与固定版 Mihomo 对照 **32/32**。不支持的 WebSocket 版本返回 `426` 和 `Sec-WebSocket-Version: 13`，HTTP/1.0 返回 `505`。用例同时核对请求头错误正文，以及鉴权优先于握手校验。[RFC 6455 §4.4](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.4)
- 配置加载按参考 mihomo 处理 IPv6 FakeIP 地址池和 TUN 的 `inet6-address`。全局 `ipv6` 开启时，非回环的 IPv6 单播地址（含 ULA）或有效的 `SKIP_SYSTEM_IPV6_CHECK` 可保留这两项。只有 IPv6 回环及链路本地地址时，FakeIP 的 AAAA 返回空应答，常规 AAAA 解析仍可用，控制面省略空的 TUN 地址字段。启动、PATCH 后状态、重载和无效地址池验证实机 **24/24**，Front Door 无回退。仅有回环地址的隔离环境中，独立 Mahoro 和 Front Door 的控制面对照各通过 **78/78**。[IPv6 配置实机对照](app-cases/ipv6-config-parity.py) · [Go 单播地址定义](https://pkg.go.dev/net/netip#Addr.IsGlobalUnicast)
- 独立进程实测还覆盖了 TLS 证书校验与鉴权、Unix socket、端口冲突回滚、热换监听地址、SIGHUP 和存储重启持久化。
- [控制面客户端证书实机对照](app-cases/controller-mtls-parity.py) 覆盖 TLS 1.2 和 1.3 下的 `request`、`require-any`、`verify-if-given`、`require-and-verify`，以及配置 CA 后默认强制校验。用例核对内联或文件 CA、未受信任证书、无效或缺失 CA，以及握手成功后仍执行 Bearer 鉴权。
- [服务端证书热换实机对照](app-cases/controller-cert-rotation-parity.py) 验证文件写入和原子替换。证书与私钥完整匹配后才供新连接使用，读取失败时保留最后一组有效凭据。用例确认客户端证书策略、Bearer 鉴权和运行中配置持续生效。
- 控制面 HTTPS 在证书与私钥均省略时生成内存中的 RSA-2048 自签名证书。每次启动监听器生成一组凭据，同时应用配置中的客户端证书策略和 Bearer 鉴权。只提供一项凭据时，HTTPS 不启动，其他监听器可以继续服务。[缺省证书实机对照](app-cases/controller-default-cert-parity.py)
- Linux 的 `controller-ech` 构建支持 HTTPS 控制面的 `tls.ech-key`，需要带 ECH 的 OpenSSL 4.0+。支持 Go 和 Rust 生成的内联或文件密钥、多把密钥共享同一 config ID、密钥与证书独立热换，以及 mTLS 和 Bearer 鉴权。旧 ECH 密钥被拒绝时沿用参考实现的空重试列表。[ECH 握手实机对照](app-cases/controller-ech-parity.py)
- [历史 Whole-App Replay](app-cases/replay-report.md) 对 Front Door 为 **20/20**，回退率 **0.0% (0/20)**。独立二进制也通过 **20/20**，包括四个 MRS 转换用例。Mahoro 品牌版本格式见 [ADR-006](DECISIONS.md#adr-006-品牌标识与第三方-gui面板版本兼容)。
- 在隔离目录中扫描固定版 Go 的 CLI 入口时，16 个参数均有现有回放，未绑定的义务为 **0**，仍有 **6** 个检测族待确认。扫描同一版本的完整 Go 源码时，工具另列出 **1,172** 条导出函数和 **1,300** 条错误路径义务，待与单元和实机对照建立映射。两次扫描的 waived 和 attested 数均为 **0**。[CLI 回放绑定](obligations-bindings.toml)

复现实机对照

```sh
cargo build -p mahoro-cli
python3 rust/app-cases/controller-parity.py
unshare --user --map-root-user --net sh -c 'ip link set lo up && ip -6 address add fe80::1/64 dev lo nodad && python3 rust/app-cases/ipv6-config-parity.py --front-door rust/app/target/debug/mihomo'
unshare --user --map-root-user --net sh -c 'ip link set lo up && ip -6 address add fd00:cafe::2/64 dev lo nodad && python3 rust/app-cases/ipv6-config-parity.py --system-ipv6 --front-door rust/app/target/debug/mihomo'
python3 rust/app-cases/controller-doh-parity.py
python3 rust/app-cases/controller-restart-parity.py
python3 rust/app-cases/controller-ui-parity.py
python3 rust/app-cases/controller-geo-parity.py
python3 rust/app-cases/geo-auto-update-parity.py
python3 rust/app-cases/controller-mtls-parity.py
python3 rust/app-cases/controller-cert-rotation-parity.py
python3 rust/app-cases/controller-sighup-parity.py
python3 rust/app-cases/controller-default-cert-parity.py
python3 rust/app-cases/controller-core-upgrade-parity.py --front-door
cargo build --manifest-path rust/app/Cargo.toml
python3 rust/app-cases/tunnel-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-tunnel-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/tun-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/process-routing-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/http-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/http-forwarding-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-http-tls-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-grpc-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-websocket-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-smux-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-sing-mux-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-sing-mux-client-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-uot-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-vmess-mux-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-brutal-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-ss-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/rematch-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/reject-outbound-parity.py --front-door rust/app/target/debug/mihomo --wait-for-expiry
python3 rust/app-cases/inbound-socket-parity.py --front-door rust/app/target/debug/mihomo
unshare --user --map-root-user --net sh -c 'ip link set lo up && sysctl -w net.ipv4.tcp_fastopen=519 net.mptcp.enabled=0 && python3 rust/app-cases/inbound-socket-parity.py --mptcp-fallback --fast-open-data --front-door rust/app/target/debug/mihomo'
python3 rust/app-cases/outbound-mptcp-parity.py --front-door rust/app/target/debug/mihomo
unshare --user --map-root-user --net sh -c 'ip link set lo up && sysctl -w net.mptcp.enabled=0 && python3 rust/app-cases/outbound-mptcp-parity.py --mptcp-fallback --front-door rust/app/target/debug/mihomo'
for fast_open in 519 1 0; do
  unshare --user --map-root-user --net sh -c 'ip link set lo up && sysctl -w "net.ipv4.tcp_fastopen=$1" && python3 rust/app-cases/outbound-tfo-parity.py --front-door rust/app/target/debug/mihomo' sh "$fast_open"
done
python3 rust/app-cases/direct-loopback-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-direct-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/load-balance-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/group-dial-health-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/url-test-cache-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/dns-group-l3-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/group-options-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/fallback-selection-parity.py --front-door rust/app/target/debug/mihomo
cargo build -p mahoro-cli --features controller-ech
cargo build --manifest-path rust/app/Cargo.toml --features controller-ech
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/shadowquic-cubic-trace.go | cmp rust/app-cases/fixtures/shadowquic-cubic-trace.txt -
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml matches_pinned_mihomo_cubic_and_reno_trace
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml meta_cubic_and_reno_recover_after_packet_loss
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --cubic-reno --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --cubic-reno --dialer-proxy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/fixtures/shadowquic-go-trace.py migration | cmp rust/app-cases/fixtures/shadowquic-migration-trace.txt -
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml jls_migration
cargo build --manifest-path rust/app-cases/fixtures/shadowquic-carrier/Cargo.toml --target-dir target/quinn-proto-jls
python3 rust/app-cases/shadowquic-inbound-parity.py --native-migration --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/fixtures/shadowquic-go-trace.py default-congestion | cmp rust/app-cases/fixtures/shadowquic-default-congestion-trace.txt -
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml matches_pinned_jls_default_congestion
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml jls_newreno_
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --default-congestion --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --default-congestion --dialer-proxy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/fixtures/shadowquic-go-trace.py window | cmp rust/app-cases/fixtures/shadowquic-window-trace.txt -
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml matches_pinned_jls_quic_receive_window_trace
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --receive-windows --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowquic-outbound-parity.py --inbound --receive-windows --dialer-proxy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/controller-ech-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --mkcp --ech --legacy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-http-ech-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-grpc-inbound-parity.py --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-grpc-inbound-parity.py --protocol vless --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --grpc --legacy --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --web-transport ws --legacy --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --web-transport httpupgrade --legacy --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-websocket-inbound-parity.py --protocol vless --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-websocket-inbound-parity.py --ech --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-socks-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-socks-parity.py --kind mixed --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-http-ech-parity.py --kind mixed --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-redir-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-tproxy-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-tproxy-parity.py --top-level --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/named-tproxy-parity.py --top-level redir --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/iptables-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/hosts-routing-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sniffer-tcp-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sniffer-http2-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sniffer-quic-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-framing-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --legacy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --grpc --legacy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --web-transport ws --legacy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --web-transport httpupgrade --legacy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-global-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-jls-parity.py --protocol vmess --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-restls-parity.py --protocol vmess --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-shadowtls-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-restls-parity.py --protocol vless --inbound-only --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/tls-fingerprint-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/gun-fingerprint-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowtls-fingerprint-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/random-fingerprint-parity.py --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
(cd reference/mihomo && go build -mod=readonly -o /tmp/mahoro-mkcp-go-peer ../../rust/app-cases/fixtures/mkcp-stream-probe.go)
MAHORO_MKCP_PEER=/tmp/mahoro-mkcp-go-peer cargo test -p mahoro-transport exchanges_with_the_pinned_go_transport -- --ignored --nocapture
(cd reference/mihomo && go build -mod=readonly -o /tmp/mahoro-mekya-go-peer ../../rust/app-cases/fixtures/mekya-client-probe.go)
MAHORO_MEKYA_PEER=/tmp/mahoro-mekya-go-peer cargo test -p mahoro-transport rust_mekya_client_exchanges_with_the_pinned_go_listener -- --ignored --nocapture
(cd reference/mihomo && go build -mod=readonly -o /tmp/mahoro-hysteria-udp-go-peer ../../rust/app-cases/fixtures/hysteria-udp-peer.go)
MAHORO_HYSTERIA_UDP_PEER=/tmp/mahoro-hysteria-udp-go-peer cargo test -p mahoro-transport hysteria -- --include-ignored --skip faketcp --nocapture
MAHORO_HYSTERIA_UDP_PEER=/tmp/mahoro-hysteria-udp-go-peer unshare --user --map-root-user --net sh -c 'ip link set lo up && cargo test -p mahoro-transport --lib hysteria::faketcp -- --include-ignored --test-threads=1'
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/faketcp-wire-probe.go > rust/app-cases/fixtures/faketcp-wire-vectors.txt
go -C reference/mihomo run -mod=readonly ../../rust/app-cases/fixtures/hysteria-udp-host-probe.go > rust/app-cases/fixtures/hysteria-udp-host-vectors.txt
cargo test -p mahoro-outbound udp_target_hosts_match_the_pinned_client
python3 rust/app-cases/hysteria-outbound-parity.py --peer /tmp/mahoro-hysteria-udp-go-peer --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
python3 rust/app-cases/hysteria-outbound-parity.py --port-hopping --peer /tmp/mahoro-hysteria-udp-go-peer --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
python3 rust/app-cases/hysteria-outbound-parity.py --subscription --peer /tmp/mahoro-hysteria-udp-go-peer --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
python3 rust/app-cases/hysteria-faketcp-parity.py --peer /tmp/mahoro-hysteria-udp-go-peer --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
cargo test -p mahoro-transport tlsmirror
python3 rust/app-cases/vmess-mekya-outbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-outbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-outbound-parity.py --inbound --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-enrollment-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-fingerprint-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint chrome_psk_shuffle --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint chrome_pq --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-fingerprint-parity.py --tls12-cbc --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-fingerprint-parity.py --tls12-cbc --client-fingerprint 360 --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-fingerprint-parity.py --client-fingerprint random --front-door rust/app/target/debug/mihomo
cargo test -p mahoro-tls seeded_client_hellos_match_pinned_mihomo_utls
python3 rust/app-cases/vmess-tlsmirror-fingerprint-parity.py --client-fingerprint randomized --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint safari16 --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint safari --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint ios --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint edge --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint qq --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint chrome120 --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint chrome --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint firefox120 --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint firefox --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-ech-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-ech-parity.py --client-fingerprint firefox --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-ech-parity.py --client-fingerprint chrome120 --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-ech-parity.py --client-fingerprint chrome --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-tlsmirror-traffic-parity.py --client-fingerprint android --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-mekya-outbound-parity.py --inbound --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vmess-inbound-parity.py --mkcp --legacy --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/proxy-http2-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/proxy-grpc-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sing-mux-outbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sing-mux-outbound-parity.py --protocol smux --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sing-mux-outbound-parity.py --protocol yamux --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/sing-mux-outbound-brutal-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/vless-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-grpc-inbound-parity.py --protocol vless --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/trojan-websocket-inbound-parity.py --protocol vless --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/yamux-outbound-keepalive-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/proxy-http1-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/proxy-ws-early-data-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/snell-tcp-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/snell-reuse-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/snell-udp-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/snell-tcp-parity.py --front-door rust/app/target/debug/mihomo --versions 4 5
python3 rust/app-cases/snell-udp-parity.py --front-door rust/app/target/debug/mihomo --versions 4 5
python3 rust/app-cases/snell-reuse-parity.py --front-door rust/app/target/debug/mihomo --versions 4 5
python3 rust/app-cases/snell-tcp-parity.py --front-door rust/app/target/debug/mihomo --versions 6
python3 rust/app-cases/snell-udp-parity.py --front-door rust/app/target/debug/mihomo --versions 6
python3 rust/app-cases/snell-reuse-parity.py --front-door rust/app/target/debug/mihomo --versions 6
python3 rust/app-cases/shadowsocks-simple-obfs-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-v2ray-plugin-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-sing-mux-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-2022-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-2022-udp-inbound-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-stream-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-stream-parity.py --embedded-aead --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/shadowsocks-global-parity.py --front-door rust/app/target/debug/mihomo
python3 rust/app-cases/proxy-ech-parity.py --front-door rust/app/target/debug/mihomo
```

### TLSMirror ALPS 握手复验

用本地 AWS-LC 源码目录编译测试服务端。实测使用 `aws-lc-sys 0.47.0` 所附的 AWS-LC 源码。

```bash
tlsmirror_aws_lc_source=/path/to/aws-lc
tlsmirror_alps_build=$(mktemp -d)
cmake -S "$tlsmirror_aws_lc_source" -B "$tlsmirror_alps_build" \
  -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$tlsmirror_alps_build" --target ssl --parallel
cc -std=c11 -Wall -Wextra -Werror -I"$tlsmirror_aws_lc_source/include" \
  rust/app-cases/fixtures/tlsmirror-alps-peer.c \
  "$tlsmirror_alps_build/ssl/libssl.a" "$tlsmirror_alps_build/crypto/libcrypto.a" \
  -lstdc++ -lpthread -ldl -o "$tlsmirror_alps_build/tlsmirror-alps-peer"
python3 rust/app-cases/vmess-tlsmirror-alps-parity.py \
  --peer "$tlsmirror_alps_build/tlsmirror-alps-peer" --front-door rust/app/target/debug/mihomo
```

### TLSMirror Go 线格式与承载连接复验

```bash
(
  set -euo pipefail
  tlsmirror_overlay=$(mktemp)
  tlsmirror_output=$(mktemp)
  trap 'rm -f "$tlsmirror_overlay" "$tlsmirror_output"' EXIT
  python3 - "$tlsmirror_overlay" <<'PY'
import json
import sys
from pathlib import Path

root = Path.cwd()
fixture = root / "rust/app-cases/fixtures/tlsmirror-wire-probe.go"
virtual = root / "reference/mihomo/transport/tlsmirror/mahoro_wire_probe_test.go"
Path(sys.argv[1]).write_text(json.dumps({"Replace": {str(virtual): str(fixture)}}))
PY
  (cd reference/mihomo && go test -mod=readonly -overlay="$tlsmirror_overlay" \
    ./transport/tlsmirror -run '^TestTLSMirrorWireProbe$' -count=1 -v) > "$tlsmirror_output"
  sed -n 's/^TLSMIRROR|//p' "$tlsmirror_output" | cmp - rust/app-cases/fixtures/tlsmirror-wire-vectors.txt
)
```

```bash
(
  set -euo pipefail
  tlsmirror_peer_dir=$(mktemp -d)
  trap 'rm -rf "$tlsmirror_peer_dir"' EXIT
  go -C reference/mihomo build -mod=readonly -o "$tlsmirror_peer_dir/peer" \
    ../../rust/app-cases/fixtures/tlsmirror-stream-probe.go
  MAHORO_TLSMIRROR_PEER="$tlsmirror_peer_dir/peer" \
    cargo test -p mahoro-transport tlsmirror -- --ignored --nocapture
)
```

TLSMirror 在已认证载体上核对了暂停写入和读取的恢复。Rust 的首次 `flush` 超时后，重试只转发一次已排队的字节。固定版 Go 的读期限到达后可以继续读同一连接，Rust 客户端的读超时也可以恢复，随后两端完成同一条流的回显。[载体期限对照](../crates/mahoro-transport/src/tlsmirror/stream_tests.rs)

TLSMirror 传输单元已结项。普通 TLS 和浏览器握手都采用当前配置的自定义信任根。三套实现各三轮验证了移除信任根后旧认证流继续转发、新握手无法通过，以及恢复信任根后两种客户端均可重新建立。固定版 Go 传输测试、14 个原生传输测试、出站、入站、注册和内嵌流量实机对照均通过。[信任根与重载对照](app-cases/vmess-tlsmirror-trust-parity.py)

### TUIC Go 线格式复验

```bash
(
  set -euo pipefail
  tuic_overlay=$(mktemp)
  trap 'rm -f "$tuic_overlay"' EXIT
  printf '{"Replace":{"%s":"%s"}}' \
    "$PWD/reference/mihomo/transport/tuic/v5/mahoro_wire_probe_test.go" \
    "$PWD/rust/app-cases/fixtures/tuic-v5-wire-probe_test.go" > "$tuic_overlay"
  go -C reference/mihomo test -mod=readonly -overlay="$tuic_overlay" ./transport/tuic/v5 \
    -run '^TestMahoroTuicV5WireProbe$' -count=1 -v |
    sed -n 's/^TUICV5|//p' | cmp - rust/app-cases/fixtures/tuic-v5-wire-vectors.txt
  printf '{"Replace":{"%s":"%s"}}' \
    "$PWD/reference/mihomo/transport/tuic/v4/mahoro_wire_probe_test.go" \
    "$PWD/rust/app-cases/fixtures/tuic-v4-wire-probe_test.go" > "$tuic_overlay"
  go -C reference/mihomo test -mod=readonly -overlay="$tuic_overlay" ./transport/tuic/v4 \
    -run '^TestMahoroTuicV4WireProbe$' -count=1 -v |
    sed -n 's/^TUICV4|//p' | cmp - rust/app-cases/fixtures/tuic-v4-wire-vectors.txt
)
go -C reference/mihomo build -mod=readonly -o /tmp/mahoro-tuic-peer ../../rust/app-cases/fixtures/tuic-peer.go
go -C reference/mihomo build -mod=readonly -o /tmp/mahoro-tuic-client ../../rust/app-cases/fixtures/tuic-client-probe.go
MAHORO_TUIC_PEER=/tmp/mahoro-tuic-peer MAHORO_TUIC_CLIENT=/tmp/mahoro-tuic-client cargo test -p mahoro-transport --lib tuic -- --include-ignored
cargo test --manifest-path vendor/quinn-proto-jls/Cargo.toml --target-dir target/quinn-proto-jls keep_alive_within_negotiated_idle_timeout
cargo build -p mahoro-cli && cargo build --manifest-path rust/app/Cargo.toml
python3 rust/app-cases/tuic-outbound-parity.py --peer /tmp/mahoro-tuic-peer --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
python3 rust/app-cases/tuic-inbound-parity.py --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
cargo build -p mahoro-cli --features controller-ech && cargo build --manifest-path rust/app/Cargo.toml --features controller-ech
python3 rust/app-cases/tuic-inbound-parity.py --ech --client-probe /tmp/mahoro-tuic-client --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
```

### VLESS Encryption Go 线格式与实机复验

```bash
(
  set -euo pipefail
  vless_enc_overlay=$(mktemp)
  trap 'rm -f "$vless_enc_overlay"' EXIT
  printf '{"Replace":{"%s":"%s"}}' \
    "$PWD/reference/mihomo/transport/vless/encryption/mahoro_wire_probe_test.go" \
    "$PWD/rust/app-cases/fixtures/vless-encryption-wire-probe_test.go" > "$vless_enc_overlay"
  go -C reference/mihomo test -mod=readonly -overlay="$vless_enc_overlay" ./transport/vless/encryption \
    -run '^TestMahoroVlessEncryptionWireProbe$' -count=1 -v |
    sed -n 's/^VLESSENC|//p' | cmp - rust/app-cases/fixtures/vless-encryption-wire-vectors.txt
)
go -C reference/mihomo build -mod=readonly -o /tmp/mahoro-vless-enc-peer ../../rust/app-cases/fixtures/vless-encryption-peer.go
MAHORO_VLESS_ENC_PEER=/tmp/mahoro-vless-enc-peer cargo test -p mahoro-transport --lib vless::encryption -- --include-ignored
cargo build -p mahoro-cli && cargo build --manifest-path rust/app/Cargo.toml
python3 rust/app-cases/vless-encryption-parity.py --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
cargo build -p mahoro-cli --features controller-ech && cargo build --manifest-path rust/app/Cargo.toml --features controller-ech
python3 rust/app-cases/vless-encryption-parity.py --ech --original reference/mihomo/bin/mihomo target/debug/mahoro rust/app/target/debug/mihomo
python3 rust/app-cases/reality-parity.py --ref reference/mihomo/bin/mihomo --mahoro target/debug/mahoro --front-door rust/app/target/debug/mihomo
```

## DNS 出站

- `type: dns` 通过当前 DNS 服务处理 TCP 长度帧和 UDP 数据报，支持直接配置与 provider 节点。固定版 Mihomo、独立 Mahoro 和 Front Door 对照覆盖 Hosts、上游应答、NXDOMAIN、EDNS 截断、请求大小边界、域名目的地址的 UDP 回包，以及重载和 DNS 停用时的存量会话。DNS 停用时返回 SERVFAIL。控制面核对了数字接口名和引号内的路由标记，并核对出站能力与代理组的 UDP 开关。Front Door 回退日志为空。[DNS 出站对照](app-cases/dns-outbound-parity.py)

## GOST

- `gost-relay` 出站已通过六种配置的 TCP 和 UDP 对照。用例覆盖 IPv4、IPv6、域名、认证、forward 模式、证书指纹与 Chrome 指纹 TLS 握手、单连接 SMUX v1、UDP 固定目标及应答长度帧拆分。固定版、独立版和 Front Door 均拒绝服务端返回的未授权状态，Front Door 回退日志为空。TCP 和 UDP 拨号失败日志同时核对代理名称、匹配规则、连接地址及未授权错误。[GOST Relay 对照](app-cases/gost-relay-parity.py)

- Shadowsocks `gost-plugin` 通过 WebSocket、TLS、默认 SMUX 和关闭 SMUX 的 TCP 与 UDP-over-TCP 对照。早期数据用例核对首个 SMUX 帧放入 WebSocket 握手头。三种二进制各通过 **5/5**，ECH 矩阵各通过 **11/11**，Front Door 回退日志为空。原有 `v2ray-plugin` 的承载与证书文件回归也通过。[GOST 插件对照](app-cases/shadowsocks-gost-plugin-parity.py) · [ECH 对照](app-cases/proxy-ech-parity.py)

- 同端口 VLESS 监听器热更新后，已认证的 XHTTP、WebSocket 和 gRPC 流继续转发。旧 HTTP/1.1 和 HTTP/2 连接仍按接入时的路径和用户认证，在同一连接上新建的流使用最新路由，新连入的连接使用轮换后的路径和用户。三个入口通过明文和 TLS 回放，既有同端口矩阵各通过 48 条认证流，Front Door 无回退。[同端口热更新回放](app-cases/vless-xhttp-reload-inbound-parity.py)
- VLESS 的多个 UUID 或别名共享同一用户名时，按配置中该用户名的最后一项选择 Vision 流控。三个入口各通过 12 项普通 VLESS 和 Vision 认证检查，包含热更新与其他用户名继续使用原流控。[Vision 流控回放](app-cases/vless-username-flow-parity.py)
- XHTTP 的独立与同端口 HTTP/2 监听在无活动流 30 秒后发送 NO_ERROR GOAWAY，携带最后处理的流号，随后留约一秒接收对端控制帧。三个入口各通过 8 项明文、TLS 和完成请求后空闲的对照。隔离补齐参考 HPACK 测试数据后，h2 和 Hyper 的库测试分别通过 449 和 133 项。[空闲关闭回放](app-cases/vless-xhttp-h2-idle-parity.py)
- 仅启用 Gun 和 Gun 与 XHTTP 共享端口时，HTTP/2 空闲关闭携带最后处理的流 ID。三个入口各通过 24 项明文、TLS、未打开流、单流和双流的帧及时间检查，另各通过 6 项活动流继续转发的检查。[Gun 空闲关闭回放](app-cases/gun-h2-idle-parity.py)
- Gun 和 XHTTP 以固定版 Go 的顺序发送首个 HTTP/2 SETTINGS。三个入口各通过六个场景，覆盖独立和共享端口、明文和 TLS，并核对帧与头部上限、并发流数、HPACK 大小和流与连接窗口。[HTTP/2 SETTINGS 对照](app-cases/vless-h2-settings-parity.py)
- Gun 和 XHTTP 在 TLS ALPN 选中 HTTP/2 后等待客户端前言 10 秒，完整前言后的首个 SETTINGS 等待 2 秒。三个入口各通过 34 项对照，覆盖 VLESS、VMess、Trojan、普通与共享端口、明文、TLS 和 HTTP/1.1 共存。Linux ECH 构建通过编译检查。JLS 和 REALITY 的认证连接在收到完整前言后执行两秒 SETTINGS 等待，三个入口各通过 24 项，覆盖独立及共享 Gun 和实际 VLESS 回显。31.5 秒才补齐前言的场景仍有识别上限差异。[标准 HTTP/2 握手对照](app-cases/vless-h2-handshake-timeouts-parity.py) · [认证承载对照](app-cases/vless-h2-authenticated-carrier-parity.py)
- VLESS 的 Mux.Cool 和 sing-mux 在旧载体上接入新 TCP 子流时读取当前规则，UDP 在关联的首个数据报读取当前规则。已转发的子流和 UDP 关联保留原路由。隔离回放覆盖明文、TLS 和共享 WebSocket，也覆盖先打开子流再热更新、随后发送首个数据报。[TCP 回放](app-cases/vless-mux-reload-parity.py) · [UDP 回放](app-cases/vless-mux-udp-reload-parity.py)
- Trojan 的 sing-mux、原生 SMUX 与普通 UDP 会话在热更新后按新流和首个数据报读取当前规则。三个入口共通过 18 项明文、TLS 和 WebSocket 对照，已转发的 TCP、UDP 继续使用原路径。[Trojan 复用重载对照](app-cases/trojan-mux-routing-reload-parity.py)
- VMess 和 Trojan 的 gRPC 流在通过认证后读取当前路由。同一条已接入连接上的新流使用重载后的规则，已有流继续转发。三个入口共通过 12 项明文与 TLS 对照，核对 TCP 源端口以确认复用同一载体。[gRPC 重载回放](app-cases/grpc-routing-reload-parity.py)

- Kcptun 的命名入站和出站支持全部 14 种已知封包选择项。TEA 和 XOR 分别通过六条固定版 Go 向量和混合双向互通。GF(2¹⁶) 宽 FEC 发送按有效 MTU 和原有内存预算校验分片数。独立包通过 72 项固定版测试。命名入站和出站通过 30 项实机对照，覆盖 254+3、1022+3 和 2045+3 三种分组、对齐时发出校验片、非对齐时保留校验片序号和双向 TCP 与 UoT。原生程序另通过四项超预算诊断。固定版在已验证路径恢复普通 GF(256) 分组，宽分组的原始数据照常转发。命名入站、出站接受 65536 的发送窗口配置，Go 与 Rust 的独立发送端在对端通告三个可用槽时各从五个排队分段中发送三个。命名入站和出站接收窗口支持 65537 以内的配置。固定版和两套 Rust 入口的实机回放共 24 项，65537 支持双向 TCP 和 UoT，65536 的首个数据包通告零额度，65538 返回超过上限的诊断。[接收窗口对照](app-cases/shadowsocks-kcptun-receive-window-parity.py)DSCP 回放各入口通过 22 项实机检查，覆盖 IPv4 和 IPv6、有符号值及 IPv4-mapped 入站。KCP 出站的有符号 `scavengettl` 按五秒周期检查，`autoexpire: 6` 时 `-3` 在约五秒关闭原载体，`+1` 在约十秒关闭。三个入口均验证替换载体继续转发。[清理延迟对照](app-cases/shadowsocks-kcptun-scavenge-parity.py)命名入站和出站按固定版传递有符号 `sockbuf` 给系统，35 项 Linux 实机对照覆盖省略、显式 0、普通正值、负值和整数宽度边界。Windows MSVC 通过套接字辅助代码的编译检查，运行时待测。[缓冲区对照](app-cases/shadowsocks-kcptun-sockbuf-parity.py)[命名宽 FEC 回放](app-cases/shadowsocks-kcptun-wide-fec-parity.py) · [DSCP 对照](app-cases/shadowsocks-kcptun-dscp-parity.py)

### 私有 Headscale 出站

- Linux 可用 `cargo build -p mahoro-cli --features proto-tailscale` 构建独立版，Front Door 使用 `cargo build --manifest-path rust/app/Cargo.toml --features proto-tailscale`。节点配置使用 `type: tailscale`，指定私有 IPv4 HTTPS `control-url`、`hostname`、`auth-key`、`state-dir` 和 `ip-version: ipv4`。UDP 转发由节点的 `udp` 字段控制。GeiserX 将此后端标为实验性，发布说明记录了尚未完成第三方安全审计。启用后端需要 `TS_RS_EXPERIMENT=this_is_unstable_software`，私有 CA 可通过 `TS_RS_EXTRA_CA_PEM` 指定。[GeiserX 后端说明](https://github.com/GeiserX/tailscale-rs#readme)
- `ts://<节点名>` 按配置中的名称选择设备。顶层命名节点已验证 MagicDNS 区域的 A、AAAA、IPv4 PTR 和原查询 ID。区域外请求在此配置下返回 SERVFAIL。隔离网络内的两个 Headscale 实例验证了命名地址、TCP、两个并发 UDP 关联、DNS 隔离和 OpenVPN 远端 DNS。相同配置重载保留有效连接和设备，新配置遵守状态目录独占，认证失败会释放目录。两套 Rust 入口的固定版对照均无回退。[配置与重载回放](app-cases/tailscale-private-parity.py)
- 内联 Provider 支持按名称选择私有设备进行 MagicDNS 查询。启用后端时，守护进程和配置检查会报告筛选和覆写后仍生效的节点配置错误。文件、Base64 和标准输入共覆盖 36 项原生拒绝和 37 项默认构建预期回退。另验证了筛掉无效节点后仍能接受有效配置。[Provider DNS 回放](app-cases/tailscale-private-parity.py) · [入口诊断回放](app-cases/tailscale-front-policy.py)
- 启用 MagicDNS 的私有设备可把显式分流域送到已登记的 IPv4 尾网解析器。固定版和两个 Rust 入口均验证最长后缀、两台解析器、UDP 截断后经 TCP 取回完整答复，以及保留 NXDOMAIN。独立对照确认域名边界、主机地址、仅配置 DoH 的子域和未登记的尾网地址均未收到外发查询。OpenVPN 的 TCP 和 UDP 承载也通过分流查询。TXT、MX 和 SRV 实机对照覆盖两台私有设备、完整记录字段和查询 ID。HTTPS 和 SVCB 三套入口均返回 SERVFAIL，两个解析器均未收到查询。 兼作搜索域的自定义分流后缀仍按配置查询已认证的解析器，MagicDNS 权威域、显式空路由、静态记录和 IPv4 PTR 通过本地权威回归。[私有分流 DNS 回放](app-cases/tailscale-private-parity.py)
- Tailscale 和 EasyTier 分别使用 32 和 16 段 smoltcp 重组设置。可选功能引用独立的本地源码，默认构建的依赖图保留 EasyTier 原有配置。两套启用 Tailscale 的构建另通过 EasyTier 的 16 项 DNS 对照和两项诊断。[依赖来源](../vendor/geiserx-ts-netstack-smoltcp-core/MAHORO-PROVENANCE.md)

### SSH 出站

- 使用 `proto-ssh` 启用原生 `type: ssh` 出站。节点必须配置至少一条 Ed25519 或 ECDSA P-256 主机公钥，支持密码、Ed25519 私钥以及未加密的 P-256 OpenSSH 和 SEC1 PEM 私钥。显式 `host-key-algorithms` 沿用配置顺序。两种公钥同时配置且未指定顺序时优先使用 P-256。私钥支持内联内容和配置目录内的文件。SSH 仅发起 `direct-tcpip` 转发。固定版、独立 Mahoro 和 Front Door 的隔离回放覆盖认证、并发通道、重连、SOCKS5 上游拨号和认证前拒绝错误的主机公钥。[出站回放](app-cases/ssh-outbound-parity.py) · [P-256 实机回放](app-cases/ssh-p256-parity.py)
- 顶层命名节点的加密 OpenSSH Ed25519 私钥支持 AES-256-CTR、AES-256-CBC 和 1 至 64 轮 bcrypt，口令使用 `private-key-passphrase`。启用原生 SSH 时，Provider 节点在读取私钥前拒绝口令配置。HTTP Provider 更新被拒绝时保留上一份有效节点，旧未加密私钥仍可正常认证。两套 Rust 入口各通过八项认证转发和十四项拒绝检查。[加密私钥回放](app-cases/ssh-encrypted-key-parity.py)
- 内联 Provider 使用筛选和覆写后的节点类型与主机公钥。两种启动入口覆盖文件、Base64 和标准输入，共验证 24 项原生拒绝与 25 项禁用功能时的预期回退。覆写生成的 SSH 节点通过实际认证转发。运行验证覆盖 Linux。[Provider 诊断回放](app-cases/ssh-provider-policy.py)

## 后续兼容范围

- Linux 的 `proto-tailscale` 可选出站支持私有 Headscale 的 IPv4 节点连接和命名 DNS。全局递归 DNS、使用加密解析器的分流、出口节点、子网路由、IPv6 数据连接和其他平台仍待支持。macOS、FreeBSD 和 Windows 的出站 TFO 与非 Linux 平台的出站接口绑定仍待迁移。Android 的出站 TFO 待实机验证。明文 Gun 和共享 XHTTP 的协议识别，以及 XHTTP 的明文 HTTP/1.1 头部读取仍有等待上限差异。固定版在暂停 31.5 秒后接受全部七项普通请求，Rust 在同一检查中只通过独立 XHTTP 的 HTTP/2 场景。
- Mieru 订阅转换已与固定版对照。独立 Rust 包逐字节通过 12 条会话内帧、7 条 TCP 段头和 7 组加密记录向量，TCP 记录与固定版 Go 双向互通 **6/6**。单账号 TCP 服务端通过固定版客户端的 **30/30** 个 CONNECT 会话，核对认证用户、目标、服务端先发、双向各 128 KiB，以及客户端或上游发起的关闭。原生 TCP 客户端与固定版 Go 服务端另通过 **30/30** 项，覆盖双向各 128 KiB、两端分别发起关闭和 SOCKS 拒绝码 5。客户端和服务端都保留首条记录的重放窗口。双账号从同一源地址接入并转发到各自目标，与固定版 Go 完成 20 次双向互通。密钥轮换保持共享重放窗口。上游拨号失败在保留原始错误的同时，以固定版 Go 一致的 EOF 关闭。15 次回归确认其他两条现有连接与随后开启的新连接仍能转发。UDP 元数据通过 8 条字节对照，6 种无负载加密头部通过固定版 Go 双向解析。TCP 会话分派与固定版 Go 的 12 条交错记录一致，40 次运行均验证关闭 A 后 B 继续转发，C 复用同一载体。服务端发送另通过 17 条固定版对照，核对独立序号、打开应答、SOCKS 成功、交错数据与有序关闭。独立异步服务端通过 12 次固定版 Go 互通，同载体并发 CONNECT、双向各 128 KiB、独立关闭及第三会话复用均通过。原生多路复用客户端也通过 12 次固定版对照，覆盖并发 CONNECT、独立关闭及第三会话复用同一载体。认证 TCP 载体上的 UDP ASSOCIATE 与固定版 Go 双向各通过 10 轮。命名 TCP 入站通过固定版 Go 3 轮、独立版和 Front Door 各 4 轮，覆盖双账号和端口、同一载体上的 UDP 会话、规则热更新与同端口凭据轮换。受支持配置零回退。原生 TCP 出站接通 CONNECT 和 UDP ASSOCIATE、连接复用、端口范围和命名 SOCKS 拨号链。固定版、独立版和 Front Door 各通过 12 项配置与 3 组流量回放。实测覆盖 128 KiB 双向传输、独立关闭子流、空 UDP 上传和空回复后重新建立关联。命名入站支持 `tcp-idle-timeout`。固定版、独立版和 Front Door 在流量刷新后的约 64–65 秒关闭整个 60 秒空闲载体及其子流，省略或设 0 时仍可收发。TCP 出站另支持 HANDSHAKE_NO_WAIT，固定版、独立版和 Front Door 各验证提前写入、服务端先发、首个 UDP 数据报和普通拒绝。原生 UDP 载体、流量模式、强制提示和非 Linux 实机仍待完成。[提前写入回放](app-cases/mieru-no-wait-parity_test.go)[空闲超时回放](app-cases/mieru-idle-parity_test.go)[出站回放](app-cases/mieru-outbound-parity.py)[命名入站回放](app-cases/mieru-inbound-parity_test.go) · [Mieru 帧、加密载体与 TCP 会话对照](units/mieru-framing-rs/README.md)
- Kcptun 的独立 Rust 包已对照固定版 Go 的 8 组配置默认值及 7 个标准 KCP 数据报。原生 KCP 会话在 128 字节 MTU 上通过 6 组 Go 回环场景，每组各转发 5,918 字节。实测覆盖初始超时重传、后续 ACK 触发快速重传、按 RTT 样本调整超时，以及乱序重组和接收窗口重开。Snappy 的 30 次写入逐字节一致，双向解码通过。零窗口探测从 500 ms 起逐步退避至 120 秒，固定版 Go 实测在开窗通知丢失后仍能恢复转发。两套 KCP 引擎在第 20 次发送后保持死链标记，并继续处理后续 ACK。仅确认的 flush 与固定版 Go 互通，确认包可先发出，排队数据及重传计时等到完整 flush 后启动。可选拥塞窗口与固定版 Go 的慢启动、拥塞避免、超时及快速重传后的恢复一致。null 和 none 明文 UDP 封包通过 12 条固定版抓包对照，两种模式均双向各传输 5,918 字节，另验证 1,500 字节 MTU 上限。标准 FEC 的 28 个分片与固定版 Go 一致，覆盖 3+2、10+3 及 1,500 字节满包。Rust 恢复 19 个单片缺失位置，固定版 Go 也从 Rust 校验片恢复数据并原样回显。固定比例的 FEC 接收跟踪保留最近四组，首片到达即交付，交错分组实测补齐缺片后完整回显 497 字节。FEC 发送端逐片发出数据，固定版 Go 验证了最后两片的 500 毫秒规则、跳过校验后的序号和增量发送后的单片恢复。FEC 恢复包推进 ACK，同时保留常规流量更新的窗口和 RTT。与固定版 Go 的双向丢片测试完整回显 209 字节。独立 UDP 接口接通 KCP、两种明文封包和可选固定比例 FEC。四种组合与固定版均回显 497 字节，双向丢片时仍回显 213 字节。现有原生 SMUX v1 与固定版使用 null、默认 10+3 FEC 和禁用压缩完成双向双流校验。默认 Snappy 加 SMUX v1 也通过固定版双向双流对照，首条流发出 FIN 后，第二条流仍能回显。回放使用独立包提供的异步 Snappy 流，另验证分片读、取消后继续传输及关闭写端。可选 8 KiB 发送帧上限与固定版一致，双方将单次 20,000 字节写入拆为 8192、8192、3616。SMUX v1 的可选保活通过固定版回环，默认 10 秒交换空 NOP，默认 Snappy 和关闭压缩均保持原子流可用。暂停时钟测试验证 30 秒空闲检查和接收队列恢复。默认 AES 封包与固定版 50 字节向量逐字节一致，关闭 FEC 和默认 10+3 FEC 均通过 UDP 双向回环。默认 FEC 场景双方各传输 2,393 字节并观察到加密校验片。原生 UDP 字节流使用有界缓冲，验证了首次发送后 flush、等待确认后关闭写入和读侧阻塞时继续处理 ACK。固定版 Go 在默认 AES、10+3 FEC 和 Snappy，以及 AES 关闭 FEC 与压缩的配置下，各双向回显 497 和 196,627 字节。共享 UDP 监听器已验证会话分流、容量和槽位回收。三个固定版 Go 客户端均以默认 AES、10+3 FEC 和 Snappy 完成双向传输，两个会话同时承载，第三个在槽位释放后接入。Shadowsocks Kcptun 出站已接通默认 AES、10+3 FEC 和 Snappy，以及经 SOCKS5 拨号并禁用 FEC 与压缩的配置。固定版、独立版和 Front Door 各验证 3 组实机和 5 项配置，包含 TCP、强制 UDP-over-TCP v1/v2、载体池及到期回收。命名 Shadowsocks Kcptun 入站通过 11 组实机，覆盖 UDP-only 绑定、用户和 TCP/UoT 路由、关闭子流、同端口重新绑定及密钥轮换。Kcptun 入站和出站的 SMUX v1 支持自定义 smuxbuf。额度为正时接收完整帧，额度归零后等待读取释放。streambuf 在 v1 中用于校验，独立流窗口由 v2 管理。独立 SMUX 18 项、命名入站 12 项、出站 9 项及普通 sing-mux 的 18 项回归通过。Mahoro 在启动时报告缓冲区错误，固定版在建立 SMUX 会话时校验。SMUX v2 按子流交换累计接收窗口，验证一条子流耗尽额度时另一条仍可读写。命名 Kcptun 支持 `smuxver: 2`，三入口累计通过 21 项入站、12 项出站和 43 项配置检查，覆盖多个方向的 TCP/UoT、凭据和窗口重载。普通 SMUX v1 的 35 项回归通过。Kcptun 收发两侧已接通 ratelimit。每条会话按最终 UDP 负载计费，包含 ACK、重传和 FEC，初始额度 96,000 字节。固定版和原生独立回放通过，并在三个入口分别验证了仅限速入站和仅限速出站。26 项入站、15 项出站和 42 项配置检查通过。Rust 的发包批次受调度影响。aes-128 和 aes-192 的 CFB 封包通过固定版字节和双向回环对照，命名适配器累计通过 38 项入站、21 项出站及 48 项配置检查。aes-128-gcm 覆盖认证封包、FEC/Snappy 和两种 UoT，命名适配器通过 56 项入站、30 项出站和 65 项配置及诊断回放。命名适配器在配置的 MTU 低于有效下限时保留 1400 字节。省略时使用 1350 字节，显式较大的值上限为 1500 字节。35 项实机对照覆盖两种角色并核对开启和关闭 FEC 时精确的 GCM 下限。独立 PacketSession 继续执行显式校验。[MTU 线包对照](app-cases/shadowsocks-kcptun-mtu-parity.py)独立包可启用 FEC 接收比例自适应，从 10+3 起步接收 3+2 的 AES-GCM 流量时，固定版和原生均恢复了缺片，完整交付 765 字节。固定比例模式仅交付 476 字节。独立包通过 55 项测试。命名入站和出站在受控丢片对照中均在重传前恢复数据，三个入口完整回显 132,096 字节，并通过两种 UoT。关闭发送 FEC 时接收端仍可启动解码，六项双角色丢片回放核对恢复发生在重传之前。Salsa20 另通过六个固定版封包及命名双向 TCP、两种 UoT 回放，覆盖默认 FEC 与 Snappy，以及关闭两者的配置。其他加密方式仍待完成。[入站回放](app-cases/shadowsocks-kcptun-inbound-parity.py)[出站回放](app-cases/shadowsocks-kcptun-parity.py)[Kcptun 配置与会话对照](units/kcptun-rs/README.md) · [Snappy 对照](units/kcptun-snappy-rs/README.md)
- Kcptun 的 Twofish 封包通过六条固定版字节向量。三个入口通过 10 项 Twofish 入站和 6 项 Twofish 出站，覆盖认证 Shadowsocks 的 TCP、两版 UoT 和 FEC 与 Snappy 的两种配置。另通过既有 AES 和 Salsa20 配置以及 MTU、FEC 回归。3DES、CAST5、Blowfish 和 XTEA 各通过六条固定版字节向量及两种 FEC 与 Snappy 配置的命名收发对照。最近的组合回放通过 126 项入站、66 项出站、81 项诊断与配置检查。Kcptun 入站按固定版设置 IPv6 Traffic Class 和 IPv4 DSCP。三个入口各核对未指定和设 13 时的真实 UDP 报头，并完成认证 TCP 转发。[流量类别回放](app-cases/shadowsocks-kcptun-dscp-parity.py) · [Kcptun 封包对照](units/kcptun-rs/README.md)
- OpenVPN 控制包字段和 TCP 长度前缀逐字节通过固定版 Go 的 10 条向量，另验证了分段读取、连续封包和 65,535 字节的 TCP 包。9 条 PUSH_REPLY 对照覆盖双栈地址、路由、DNS、加密套件、凭据更新与续段标记。双向 tls-crypt 通过 6 条逐字节对照，覆盖带认证的包 ID、时间戳、握手重置、确认与控制记录。tls-auth 的 15 条向量覆盖固定版支持的全部摘要和三个密钥方向。tls-crypt-v2 的 4 条对照覆盖初始重置及其重传附带的封装密钥、普通控制记录与服务端应答。ACK 调度通过 24 组固定版对照，涵盖普通与加密控制通道的批量上限、未发送确认保留、最近确认顺序和换代清空。12 消息接收窗口通过 7 组固定版对照，另验证乱序交付、重复确认和序号回绕。发送队列通过 9 组固定版对照，涵盖部分确认、重传时携带当前 ACK、空重传保留确认和换代初始化。防重放窗口通过 10 组固定版对照，另验证 64 包范围和 15 秒回溯边界。四种控制保护模式与固定版控制通道互通，实测恢复初始重置与 1,100 字节控制消息的丢失，并按序交付服务端回复。TCP 控制流与固定版 Go 通过四种保护模式的 TLS 1.2/1.3 握手，验证私有根证书、域名和双方各 12 KiB 传输，覆盖短读写。TLS 内的 key-method 2 记录通过 8 组对照，覆盖分段读取以及保留紧跟其后的 PUSH_REPLY 和 AUTH_FAILED。数据密钥派生从双方随机数和会话 ID 生成各自的加密与认证密钥，4 条固定版向量逐字节一致。AEAD 数据包通过 48 条逐字节对照，覆盖两种头部、四种算法、双向传输及防重放。TLS 控制文本的 11 组对照覆盖分段 PUSH 合并、延迟认证、未读尾部和服务端终止。协商策略通过 13 条对照，覆盖服务端顺序、算法列表、别名及回退。初始 TLS 交换通过固定版的 8 种组合，合并双栈地址、peer-id、延迟认证与尾部控制文本，并双向校验协商得到的 AES-192-GCM 密钥。双方通过同一 TCP 连接收发真实 AEAD 数据包，并保留交错的 TLS 控制字节。UDP 四种保护模式也通过固定版互通，初始重置和首个 TLS 控制包丢失后按一秒间隔重传，随后完成协商与双向数据传输。AES-CBC 数据通道通过固定版 Go 的 30 组双向对照，覆盖三种 AES 密钥长度、五种 HMAC 摘要、两种头部、乱序与重复包。初始 TLS 交换另通过 12 种 TCP 和 UDP 组合协商 AES-192-CBC，覆盖默认 SHA256 和显式 SHA512。客户端选项和 peer-info 通过 7 条固定版对照，并在 AEAD 与 CBC 的真实 TLS 密钥交换中验证。可选 comp-lzo 与数据通道 ping 通过固定版 AEAD/TCP 和 CBC/UDP 实测，覆盖发送未压缩头、接收并解码 900 字节 LZO 负载及双向 ping。数据密钥轮换通过 28 项固定版 AEAD 与 CBC 对照，覆盖对端确认后切换、无确认时按时切换、旧密钥绝对期限及装入新密钥后恢复。控制通道在四种保护模式下各通过两次对端软重置，验证了先交付上一代控制字节、重传客户端响应及按序交付新一代字节。同一 TCP 或 UDP 套接字上的新 TLS 握手通过固定版 8 组 TCP 对照和 1 组 UDP 丢包对照，双方各传输 4 KiB。新 TLS 会话以缓存令牌完成 key-method 交换，验证了分段令牌轮换、无新 PUSH 时沿用旧值，以及旧密钥和新派生密钥在同一套接字上的实际数据传输。TCP 使用 AEAD，UDP 使用 CBC。内联客户端设置通过固定版 23 条对照，覆盖协议别名、凭据、计时器及四种控制保护。原生 TLS 1.2/1.3 验证私有 CA 链、双向证书认证和无关 CA 拒绝。初始及换代实测均使用系统随机数。异步 TCP 承载通过固定版 8 组 TLS 对照，另验证取消读后可接收完整的 65,535 字节帧。异步 UDP 通过四种保护模式的丢包对照，首个重置及 TLS 记录均按一秒重传。双方各传输 12 KiB。异步客户端在 TCP 和 UDP 上完成密钥与 PUSH 协商，保留最终 PUSH 前到达的数据，并通过 AEAD/TCP 和 CBC/UDP 双向数据及交错控制对照。两种异步承载都以真实协商的初始密钥完成同一套接字换代，验证了旧密钥数据和新密钥启用。后续 TLS 分片更新的令牌会用于下一轮密钥交换，并由固定版对端核对。真实 TLS 对端分两次发送的延迟 AUTH_FAILED 会终止会话。 UDP 乱序回放中，下一代软重置先于最终 PUSH 到达，客户端读完已排队的数据和 TLS 控制文本后继续在同一套接字换钥，旧密钥和新密钥流量均通过。 初始 PUSH 等待期间，AUTH_PENDING 以密钥交换完成为起点更新截止时间。实测通过延长、缩短和零时限三个场景。换钥时，分段 PUSH 可在旧密钥过渡期内完成。固定版对端延迟一秒发送末段，原生在 650 毫秒握手限时和四秒过渡期下完成交换，并成功转发双代密钥流量。[OpenVPN 帧对照](units/openvpn-framing-rs/README.md)
- OpenVPN 守护进程出站支持 TCP 与 UDP 承载和双栈内层 TCP/UDP。固定版、独立版和 Front Door 各通过四种直连与 SOCKS5 转接组合及六项配置检查，覆盖私有 CA、无 SNI、128 KiB TCP、双栈 UDP、ping 超时和替换载体。重载后旧连接按原隧道计时器退出，新连接使用新隧道。独立版和 Front Door 应用回放各 20/20，Front Door 无回退。显式 gVisor 模式另通过 18 组双栈和 6 组 DNS 对照。MTU 1279 时 IPv6 TCP 约 5 秒到期，TCP 和 UDP 均未发出 IPv6 包，原有 IPv4 继续转发。实际 gVisor 栈的其余行为仍待核对。[gVisor 回放](app-cases/openvpn-gvisor-parity.py) · [OpenVPN 出站对照](app-cases/openvpn-outbound-parity.py)
- OpenVPN 保留加密套件列表的顺序和重复项。固定版、独立版和 Front Door 各通过 20 项认证 TLS 对照，含七种现有套件、未知项未选中时正常通信及选中未知项时按固定版报错。Unicode 大小写转换与 Go Unicode 17 的全部标量对齐。[加密套件对照](app-cases/openvpn-cipher-list-parity.py)
- OpenVPN 按认证后的 PUSH 地址族校验 MTU。固定版、独立版和 Front Door 各通过 14 个场景，含 IPv6 1280 下限、IPv4 100/127/128/65535、无效值的报错时机，以及省略、零和转换后为零的默认值。IPv4 MTU 68–99 已由原生处理。三个入口各通过 28 项实测，覆盖两种外层承载、最小 MTU 的 TCP 与满载 UDP。独立 TCP 库通过 229 项测试，包括时间戳和 SACK 占用的边界。Front Door 无回退。[MTU 对照](app-cases/openvpn-mtu-parity.py)
- OpenVPN 配置的远程 DNS 通过隧道内 UDP、TCP 和带私有 CA 校验的 DoT 发送。固定版、独立版和 Front Door 各通过六项，覆盖两种外层承载、地址规则预解析后的重新解析、缓存和 UDP 截断后改走隧道内 TCP。单独核对代理流量未把查询发给本机配置的 DNS。HTTP/2 DoH 也支持私有 CA、Basic 认证和自定义路径。三个入口共通过 27 项正向和证书拒绝检查。无信任根时，固定版对端收到证书错误告警，Rust 在客户端报告 UnknownIssuer 后关闭连接。DoQ 和 HTTP/3 DoH 也通过两种外层承载的认证、缓存、双栈和不受信任证书拒绝检查。三个入口各通过总计 17 项。显式系统 DNS 已实测 36 项，覆盖主机直发、全局路由标记、缓存、截断改走 TCP 和空解析器列表时零公网查询。普通 DNS 继续走隧道，另通过 51 项回归。合成 DNS 的六种响应码通过 48 项隔离回放。合成解析器排在首位时，TCP 和 UDP 的域名请求均未向主机或隧道发 DNS 查询，字面地址仍可转发。明文 HTTP DoH 的 12 项回放核对隧道内 GET、Basic 认证、连接复用、对端关闭后重连，以及主机 DNS 无查询。真实接口 DHCP 的 18 项回放核对发现过程、同名代理优先、指定接口直连及截断后 TCP 重试。EasyTier DNS 通过三个入口共 24 项私网对照，覆盖 `easytier://`、`et://`、区分大小写的直接节点和内联 provider，以及 TCP 与 UDP 外层承载。查询由对应的 EasyTier 实例解析，普通上游仍经 OpenVPN 隧道发送。DNS 上游协议名按 ASCII 大小写不敏感解析。UDP、TCP、DoT 与 DoQ 忽略地址的 URL 查询部分，保留片段中的路由与 TLS 选项。三个入口各通过 12 项大写协议回放和 10 项非 HTTP URL 查询对照。DoH 路径按固定版解码一次并重新转义。明文 HTTP/1.1 实测核对编码的连字符和斜线，路由和证书回归也覆盖 HTTP/2 和 HTTP/3。百分号和保留字符的转义由 Go 对照向量与 Rust 单元测试核对。裸 `system` 使用宿主机解析，`SYSTEM`、`system#DIRECT` 和带空片段的裸名称按普通 UDP 上游解析。`system://` 的显式形式允许占位 authority、路径、查询和片段，仍使用宿主机解析。三入口共通过 54 项实机对照。OpenVPN 的 TCP、UDP 外层也可通过 `ts://<节点名>` 使用私有 Headscale 的命名 DNS。固定版、可选独立版和可选 Front Door 的 TCP、UDP 应用流量均通过回放，OpenVPN 对端和宿主引导解析器没有收到相关 DNS 查询。[Tailscale 实机对照](app-cases/tailscale-private-parity.py) · [EasyTier DNS 对照](app-cases/openvpn-easytier-dns-parity.py) · [真实 DHCP 对照](app-cases/openvpn-dhcp-dns-parity.py) · [合成 DNS 对照](app-cases/openvpn-rcode-parity.py) · [明文 DoH 对照](app-cases/openvpn-http-doh-parity.py)[系统 DNS 隔离回放](app-cases/openvpn-system-dns-parity.py)[OpenVPN 远程 DNS 对照](app-cases/openvpn-remote-dns-parity.py)
- 内核升级使用发行构建通过 Linux 本地发布源验证。固定版、独立版和 Front Door 均完成强制替换、下载大小检查、备份和重启。两套 Rust 入口安装相同的独立发行物。默认发布源为 [Mahoro Releases](https://github.com/VOD-Studio/mahoro/releases)，正式通道使用 `latest/download/`，Alpha 通道使用 `download/Prerelease-Alpha/`。每个通道需要 `version.txt` 和对应平台的 `mahoro-<平台>-<架构>-<版本>.gz`（Windows 为 `.zip`，包含同平台和架构的 `.exe`）。分发者可在编译时通过 `MAHORO_UPDATE_RELEASE_ROOT` 指定其他发布根地址。正式发行物和 Windows、macOS 实际安装仍待验证。
- macOS 和 FreeBSD 的 REDIR 原始目的地址查询及其他自定义协议入站仍待迁移。Android 的 REDIR、TPROXY 和入站 TFO 仍待实机验证。日志流覆盖 Rust 守护进程发出的配置事件、面板与 Geo 更新错误、存储错误和 EasyTier 运行事件。
- MASQUE 的 `network: h2` 已接入 Rust 出站，复用用户态 IP 栈处理 IPv4 和 IPv6。固定版 Mihomo、独立版与 Front Door 实测覆盖两种地址族的 TCP 和 UDP、半关闭、隧道内 DNS、`dialer-proxy`、重连、P-256/P-384 双向 TLS、公钥固定失败及 CONNECT 拒绝。CONNECT authority 对照覆盖显式端口（含前导零）、域名大小写、IDNA 和 IPv6。IPv6 显式端口保留方括号，省略端口或端口为空时按固定版发送去掉方括号的原始地址并补上 443。本地 h2 0.4.21 补丁把该值写入普通 CONNECT 的伪首部。[HTTP/2 实机对照](app-cases/masque-h2-parity.py)
- MASQUE 的 `network: h3-l4proxy` 通过普通 HTTP/3 CONNECT 代理已解析的 IPv4、IPv6 目标。实机对照覆盖同一 QUIC 会话内的并发 TCP 流、SOCKS5 UDP `dialer-proxy`、隧道内 TCP DNS、gzip 响应、UDP 规则跳过 L4 后直连、P-256/P-384 双向 TLS、证书公钥固定、拒绝单个 CONNECT 后复用和连接被关闭后的重连。[L4 实机对照](app-cases/masque-l4-parity.py) · [普通 HTTP/3 CONNECT 规范](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4)
- MASQUE 的默认 IP 模式和 `network: h3` 通过 Cloudflare 的 `cf-connect-ip` 扩展 CONNECT 承载原始 IP 包。客户端同时发送现行与旧版 HTTP/3 DATAGRAM 设置，并通告完整的 IPv4、IPv6 路由范围。实机对照覆盖双栈 TCP、UDP、隧道内 DNS、SOCKS5 `dialer-proxy`、P-256/P-384 双向 TLS、证书固定失败、对端缺少数据报支持、CONNECT 拒绝和断线重连。经 SOCKS5 的 CONNECT-IP 隧道启用 QUIC 路径 MTU 探测，IPv4、IPv6 的 ICMP Packet Too Big 响应与固定版 Go 的报文字节一致。[CONNECT-IP 实机对照](app-cases/masque-h3-parity.py) · [HTTP IP 代理规范](https://www.rfc-editor.org/rfc/rfc9484.html)
- 固定版 Mihomo、独立 Mahoro 和 Front Door 的三种 MASQUE 模式均通过 P-521 双向 TLS，并覆盖对端公钥固定及流量转发。HTTP/2 强制 TLS 1.2 时也通过双向认证，覆盖服务端使用 ECDSA SHA-256、SHA-384 和 SHA-512 签名。Front Door 回退日志为空。P-224 在 HTTP/2 TLS 1.2 下也通过三种服务端签名的双向认证。HTTP/2 和 HTTP/3 的 TLS 1.3 对端请求可选客户端证书时连接成功，要求证书时拒绝 P-224 客户端。P-224 对端公钥可配置，开启公钥固定时拒绝不匹配的证书，跳过校验时允许连接。[曲线对照用例](app-cases/masque-curves-parity.py)
- MASQUE 密钥交换实机对照覆盖 HTTP/2 TLS 1.2 的四种经典曲线，以及 HTTP/2 与 HTTP/3 TLS 1.3 的四种经典曲线和三种 ECDHE/ML-KEM 混合组。每次握手由对端强制指定组并核对实际选择，随后经隧道转发 TCP。固定版、独立版和 Front Door 各通过 **18/18**。[对照脚本](app-cases/masque-curves-parity.py) · [混合组规范](https://www.rfc-editor.org/rfc/rfc10024.html)
- TLS 1.2 客户端证书请求只接受一种哈希时，固定版、独立版和 Front Door 均通过 P-256 搭配 SHA-384、SHA-512 和 P-384 搭配 SHA-256、SHA-512。OpenSSL 对端逐项核对 CertificateVerify 并完成握手。[对照脚本](app-cases/masque-client-signatures-parity.py)
- HTTP/2 TLS 1.2 已接入固定版默认启用的四种 ECDHE AES-CBC 套件。实机对端分别强制 ECDHE-ECDSA 和 ECDHE-RSA 的 AES-128/256-CBC，核对协商套件后实际转发 TCP，固定版、独立版与 Front Door 各通过 **4/4**。[对照脚本](app-cases/masque-curves-parity.py)
- HTTP/2 authority 实机对照补齐了作用域 IPv6 和超出 65535 的端口文本。五组边界输入覆盖显式、空和省略端口，保留地址原始拼写和端口前导零，并解码接口名中的转义。此字段与实际拨号端口独立。[HTTP/2 实机对照](app-cases/masque-h2-parity.py)
- HTTP/3 扩展 CONNECT 与固定版对照通过 **9/9** 组 URI 字段验证。覆盖 Unicode 路径、IDNA、作用域地址、端口文本、默认路径、点段、查询与百分号编码，以及发送 authority 时去掉 URI 用户信息。固定版、独立 Mahoro 和 Front Door 的 HTTP/2、HTTP/3 CONNECT-IP 与 HTTP/3 L4 主路径均已实机验证，MASQUE 整单元已完成。[HTTP/3 实机对照](app-cases/masque-h3-parity.py)
- Sudoku 的共享种子派生已通过固定版 Go 的客户端和服务端向量。覆盖公开点、分片私钥、主私钥、原样使用的口令，以及同时可解释为点和标量时优先使用点的规则。现有密钥生成器测试也验证分片私钥可以恢复对应的公开点。ChaCha20-Poly1305 和 AES-128-GCM 记录跨 epoch 与固定版逐字节一致。流测试覆盖明文模式、拆帧、认证与序号检查、双向重设密钥以及半关闭，三种模式均已通过独立版及 Front Door 的代理互通。
- Sudoku 的初始 PSK 密钥和 X25519/HKDF 会话密钥已与固定版对照。三组种子覆盖空字符串、Unicode 口令和从主私钥恢复的种子，客户端与服务端分别验证两个方向的密钥。低阶 X25519 对端会被拒绝。
- Sudoku HTTPMask 早期 KIP 的客户端和服务端已原生实现。明文、AES-128-GCM 和 ChaCha20-Poly1305 在 Go 和 Rust 互换端点的 **6/6** 个会话通过，覆盖方向表轮换、压缩下行、早期响应鉴权和升级后使用新密钥收发。Rust 回归验证 nonce 重放和响应不匹配。[固定版夹具](app-cases/fixtures/sudoku-early-peer_test.go)
- Sudoku KIP 的握手帧、原始密钥用户哈希、能力协商与表提示已通过固定版字节对照。明文、AES-128-GCM 和 ChaCha20-Poly1305 各通过 Rust 客户端对 Go 服务端及 Go 客户端对 Rust 服务端的记录层握手，统一验证重设密钥后继续传输。互通可用 [Go 对端夹具](app-cases/fixtures/sudoku-kip-peer_test.go) 覆盖固定版 `transport/sudoku/mahoro_kip_peer_test.go`，编译 `go test -c ./transport/sudoku`，再将测试二进制路径通过 `MAHORO_KIP_GO_PEER` 传给 `cargo test -p mahoro-transport --lib connects_to_pinned_go_kip_peer_in_both_directions -- --ignored`。
- Sudoku 多路复用层已通过固定版帧字节、半关闭、PING/PONG、并发顺序和 4 MiB 慢流隔离测试。Go 和 Rust 互换角色的 **16/16** 个 TCP 回环会话每个包含六条并发逻辑流，覆盖建流元数据、请求和响应及半关闭。代理入口和 Front Door 的复用、半关闭和预热重连对照均已通过。
- Sudoku 已能识别握手后的 TCP、多路复用和 UDP-over-TCP 会话请求。UDP 封包的七组固定版字节覆盖 IPv4、IPv6、IPv4 映射地址、区域名和域名。测试核对半途取消发送后的帧完整性、短缓冲区丢包、忽略域名来源、地址填充和 65535 字节上限。
- Sudoku 混淆层与固定版核对了六组表、36 组纯模式与压缩模式字节向量，以及两组 65,537 字节记录。Rust 实测覆盖方向表提示切换、部分读写、半关闭，以及回落需转发的原始字节捕获。
- Sudoku 的原始 TCP 承载已将表探测、KIP、会话换钥和目标请求串联起来。通过固定版 `ClientHandshake` 和 `ServerHandshake` 双向互通 **6/6**，覆盖三种加密、方向表轮换、压缩下行和非零填充。未通过握手的原始字节可完整重放。用上述 Go 夹具构建后，可通过 `cargo test -p mahoro-transport --lib interoperability_with_full_pinned_raw_sudoku_handshake -- --ignored` 复测，原生出入站和 Front Door 已通过流量对照。
- Sudoku 的 legacy HTTPMask 覆盖 POST 和 WebSocket 样式的 GET 头部、Host、路径前缀、可选识别及回落。Go 和 Rust 在三种加密模式下共通过 **6/6** 个混合 TCP 会话。五组固定版监听器回落样本覆盖完整报文、畸形请求、截断和超长行，保留参考的转发边界。
- 独立 Mahoro 已原生处理 Sudoku 的 raw 和默认 legacy HTTPMask 出站。固定版监听器对照通过三种加密下的 TCP、UDP-over-TCP、表轮换、`dialer-proxy`、多流复用和底层连接断开后的预热重连。现有配置的路径前缀、嵌套字段优先级和控制面 `Sudoku`、`udp`、`uot` 字段也通过对照。
- 命名 Sudoku 入站已接入 raw 和默认 legacy HTTPMask。独立版、Front Door 和固定版互换客户端及监听器通过 TCP、UDP、复用、回落、路由元数据和密钥热重载。同一 mux 承载上的已建立子流在规则重载期间继续传输，新子流即时采用更新后的策略。上述原生用例的 Front Door 回退日志为空。[守护进程对照](app-cases/sudoku-parity.py) · [复用重载对照](app-cases/sudoku-mux-reload-parity.py)
- Sudoku 的 WebSocket HTTPMask 已接入原生出站和命名入站。固定版、独立 Mahoro 和 Front Door 互通覆盖 TCP、UDP-over-TCP、复用、路径前缀、WSS 系统证书信任、Host、拨号端口与 SNI 覆盖，以及鉴权失败时的原始字节回落。WSS 实测也验证了省略早期数据后在升级流上完成 KIP 握手。原生用例的 Front Door 回退日志为空。[WebSocket 守护进程对照](app-cases/sudoku-parity.py) · [固定版 HTTP 握手夹具](app-cases/fixtures/sudoku-ws-oracle_test.go)
- Sudoku HTTPMask 的 `stream` 与 `poll` 共用载荷格式已移植。固定版对照覆盖流式字节、轮询 Base64 行、上传序号、HTTP 分块、空闲轮询和 EOF 尾部。Rust 测试同时核对大小边界、异常输入和读取顺序。[固定版分流编解码夹具](app-cases/fixtures/sudoku-split-codec-peer_test.go)
- Sudoku HTTPMask 的分流服务端会话已移植。固定版对照覆盖重复上传的确认、跳号拒绝、上下行独立半关闭、抢占旧拉流及连接重置后的待发数据。Rust 测试还核对上传阻塞、取消时的数据完整性和会话空闲回收。[固定版分流会话夹具](app-cases/fixtures/sudoku-split-session-peer_test.go)
- Sudoku 原生出入站已支持 HTTPMask 的 `stream`、`poll` 和 `auto`。固定版、独立 Mahoro 和 Front Door 实机通过六种分流配置，覆盖 TCP、UDP、半关闭、预热重连、路径前缀及回落。强制复用共享同一个会话，`multiplex: auto` 复用 HTTP 客户端并省略早期 KIP。实测 `auto` 收到 HTTP 403 后切换到 `poll`。TLS HTTP/2 对照分别验证系统证书与配置证书、Host、拨号端口和 SNI 覆盖。[分流实机对照](app-cases/sudoku-parity.py) · [TLS HTTP/2 对照](app-cases/sudoku-split-tls-parity.py)
- 分流出站按固定版处理 `HTTP_PROXY`、`HTTPS_PROXY` 与 `NO_PROXY`。七组实机对照涵盖带认证的 HTTP 转发、HTTPS CONNECT、SOCKS5h 远端域名、排除规则和嵌套 TLS SNI。HTTP 转发和 HTTPS CONNECT 均验证原始端口文本 65536，代理凭据仅出现在代理连接。[环境代理实机对照](app-cases/sudoku-env-proxy-parity.py)
- 分流的直连共享客户端在授权前预连接，单池最多三条，进程最多 64 条，套接字租期四秒。对照覆盖按完成顺序取连接、取消授权、回收空闲连接及传输失败后淘汰缓存。重复使用和环境代理的实机矩阵均已通过。[固定版预连接夹具](app-cases/fixtures/sudoku-preconnect-peer_test.go)
- HTTPMask 响应头的 20 秒计时从完整请求写出时开始。固定版与 Rust 测试覆盖阻塞写入、HTTP/2 并发流、100 与 103 中间响应、响应体读取以及 HTTP/1.1 和 HTTP/2 各自的重试行为。[固定版超时夹具](app-cases/fixtures/sudoku-header-timeout-peer_test.go)
- HTTPMask 分流实现重定向后的拨号和代理选择。stream 与 poll 实机验证 302 改用 GET、307 与 308 保留上传、空 URL 路径、UTF-8 查询、Referer、路径转义及代理凭据边界。三组实机覆盖斜杠和点段解析、转发代理保留重定向目标端口 65536，以及 TCP 与 UDP 转发。[重定向实机对照](app-cases/sudoku-redirect-parity.py)
- HTTPMask 分开处理 DNS 查询用的 IDNA、HTTP 线上 Host 及 TLS 证书校验。八个实机配置覆盖国际化域名、带区域名的 IPv6 及 HTTP/1.1、HTTP/2、WSS 的 authority。[Authority 实机对照](app-cases/sudoku-authority-parity.py)
- stream、poll 与 WSS 在 TLS 1.2 和 1.3 的六个实机用例中发送原始非 ASCII SNI，并与固定版一样对 Punycode SAN 返回 `bad_certificate`。[原始 SNI 实机对照](app-cases/sudoku-raw-sni-parity.py)
- IPv4 映射 IPv6 地址按 IPv4 SAN 校验证书。固定版、独立 Mahoro 与 Front Door 通过 stream、poll、WSS 和 HTTPS 环境代理的四个新增实机用例，HTTP 线上仍保留原有地址写法。HTTP/2 对端验证请求只使用 `:authority`，HTTP/1.1 则发送对应的 `Host`。[Authority 实机对照](app-cases/sudoku-authority-parity.py)
- HTTPMask 的 HTTP/1.1 请求行、HTTP/2 `:path` 和重定向 `Referer` 保留非 UTF-8 查询字节、空格与引号。固定版、独立 Mahoro 和 Front Door 各通过四项抓包对照，覆盖查询控制字符拒绝及片段制表符的 `%09` 转义。[原始查询实机对照](app-cases/sudoku-raw-query-parity.py)
- HTTPMask 保留封面名中的字面 `%`，并按固定版处理非法 Host。18 项实机对照覆盖直连、相对与跨域请求所用的地址、正向代理、CONNECT 和 HTTP/2。CONNECT 保留原始目标，直连 HTTP/1.1 发空 Host，正向代理与 HTTP/2 拒绝该 Host。[地址实机对照](app-cases/sudoku-wire-authority-parity.py)
- VMess、VLESS 与 TUIC 已按固定版识别六种 UUID 文本格式。VMess 和 VLESS 按原始字节映射其他文本，TUIC 在解析失败时使用零 UUID。固定版、独立 Mahoro 和 Front Door 各通过两个连接方向的 29 项凭据往返，回退日志为空。带宽转换另通过 11,400 项直接对照。[UUID 凭据实机对照](app-cases/uuid-credential-parity.py)
- 封面名含字面 `%` 或 `<` 时，客户端保留原始 ASCII SNI，并校验证书链及与固定版匹配的 DNS SAN。固定版、独立 Mahoro 和 Front Door 各通过十项实测，覆盖 HTTP/1.1、HTTP/2、WSS、CONNECT 和允许或排除 DNS 子树。不匹配的通配符 SAN、未受信任的 CA 及排除的 DNS 名称均返回 `bad_certificate`。27 组参考证书对照还验证了证书链签名、有效期、用途、中间 CA 及 IP 名称约束。[原始 ASCII TLS 实机对照](app-cases/sudoku-raw-authority-tls-parity.py)
- 固定版、独立 Mahoro 与 Front Door 各通过 24 个 Hosts 配置对照。Front Door 的 `-t` 快速路径也校验 Hosts，无效配置和流量测试的回退日志为空。回环实测覆盖 `lan` 地址筛选、映射 IPv4 的应答顺序、保留大小写与 UTF-8 的 CNAME、带作用域的 IPv6 的 AAAA 应答、TCP/UDP 转发和无效重载保留旧配置。固定版对单个 `null` 值会 panic，Rust 返回配置错误。带作用域的 IPv6 另用两个具有相同链路本地地址的对端验证出站选路。固定版和独立 Mahoro 均按接口名或数字索引选择正确的 TCP 对端，单一 UDP 关联按 A/B/A 顺序切换链路，AAAA 和 SOCKS 应答字节保持一致。控制器的 REST 与 WebSocket 快照均保留 `destinationIP` 的接口名或数字作用域后缀，固定版与独立 Mahoro 对照通过。[带作用域 IPv6 实机对照](app-cases/scoped-hosts-parity.py)[Hosts 配置与流量对照](app-cases/hosts-config-parity.py)
- 端口、DSCP、UID 规则和代理提供者的探测状态共用无符号区间解析。固定版、独立 Mahoro 与 Front Door 通过 19 个配置用例和九个实机路由用例，覆盖并集、反向区间、截断规则及配置错误。代理组探测通过四个回归场景。[区间规则实机对照](app-cases/integer-range-rules-parity.py)
- `unified-delay` 在连接可复用时发送第二个 HEAD，使用该次请求的耗时和状态。固定版、独立 Mahoro 和 Front Door 各通过十个实机用例，覆盖 HTTP、HTTPS、代理组、提供者、连接关闭、无效状态行及超时。两套 Rust 入口均通过 134 项控制面和 12 项提供者回归。[统一延迟实机对照](app-cases/unified-delay-parity.py)
- 两个 Rust 入口都使用本地的 `h3 0.0.8`，已合入普通 HTTP/3 CONNECT 的上游修复。QUIC 回环测试用严格的 HTTP/3 服务端验证只使用 `:method` 和 `:authority` 建立隧道，并验证双向数据传输。[上游修复](https://github.com/hyperium/h3/pull/322)
- TrustTunnel TCP 出站通过 TLS 上的 HTTP/2 CONNECT 接入。固定版、独立 Mahoro 和 Front Door 使用同一固定版服务端，验证证书和 SNI、无 ALPN 时直接发送 HTTP/2 前言、按认证用户选路、IPv4 字面量、域名和 IPv6、服务端先发、双向各 128 KiB，以及两条并发流复用同一 TLS 连接。七项配置检查验证 h2 和 h3 的 ALPN 要求及两个载体的健康探测开关。[TrustTunnel TCP 出站对照](app-cases/trusttunnel-outbound-parity.py)
- TrustTunnel 的 HTTP/2 载体空闲 30 秒后关闭。独立 HTTP/2 对端保留空闲连接，三套客户端分别在 30.02、30.04 和 30.09 秒完成清理。实机还验证超时前重新租用会取消回收、现有流继续传输、下次拨号建立新载体。[空闲载体对照](app-cases/trusttunnel-idle-parity.py)
- TrustTunnel UDP 出站通过 HTTP/2 的 `_udp2` CONNECT 转发。标准和低内存构建的三个入口各通过 38 项检查，覆盖 IPv4、域名和 IPv6 目的地址、16 KiB 和 8 KiB 的接收边界、已建立会话的空包及首个空包无回包后的恢复。两种原生入口的回退日志均为空。[TrustTunnel UDP 出站对照](app-cases/trusttunnel-udp-parity.py)
- TrustTunnel 的 HTTP/2 和 HTTP/3 在规则重载后保留 sing-mux 存量 TCP 和 UDP 流的路由，并让新 TCP 流、首次收到数据的旧 UDP 流及新 UDP 流使用新规则。固定版、CLI 和 Front Door 共通过六组。 [嵌套流重载回放](app-cases/trusttunnel-mux-routing-reload-parity.py)
- TrustTunnel 命名 TCP 入站在同一 TLS 端口接受 HTTP/1.0、HTTP/1.1 和 HTTP/2。实机对照覆盖认证顺序、健康与 ICMP 响应、HTTP/1 定长和分块请求、HTTP/2 接收窗口与并发上限、双栈 TCP/UDP、现有连接上的空包及规则重载。[TrustTunnel 命名入站对照](app-cases/trusttunnel-inbound-parity.py)
- TrustTunnel 命名入站支持 QUIC v1 和 HTTP/3，可只监听 UDP，也可在同一端口同时监听 TCP 和 UDP。实机对照覆盖双向各 128 KiB、双栈 UDP、显式 BBR Meta v2 与 CUBIC，以及同一端口轮换两种传输后的释放和重绑。三套实现的活动流持续 31 秒后仍可转发，空闲后均在 30.00 秒关闭连接。HTTP/3 在 TLS 认证完成后处理请求，原生 QUIC 单连接允许 1,024 条并发双向流。更高并发和早期请求时序仍待对齐。[QUIC 入站对照](app-cases/trusttunnel-quic-inbound-parity.py) · [HTTP/3 状态与空闲探针](app-cases/fixtures/trusttunnel-quic-probe.go)
- TrustTunnel 出站支持 QUIC v1 和 HTTP/3。固定版互通覆盖直连和经 SOCKS5 拨号代理的双栈 TCP/UDP、同时配置 `h2` 和 `h3`、显式 BBR Meta v2，以及默认池、`max-connections` 和 `max-streams` 三组连接分配。延迟响应的 HTTP/3 对端确认客户端能在收到 CONNECT 响应头前上传应用数据。每种拨号路径各通过 38 项 UDP 检查。[QUIC 出站对照](app-cases/trusttunnel-quic-outbound-parity.py)
- TrustTunnel 在 HTTP/2 和 HTTP/3 原生支持 `health-check`。首次请求后各逻辑客户端发送带认证的 `CONNECT _check`，正常 CONNECT 收到 200 后重置 7 秒计时。固定版、独立 Mahoro 和 Front Door 均实测探测开关、独立计时、收到 503 后继续探测及载体断开后重拨。两套原生入口在配置重载移除节点后停止探测，固定版在同一回放中仍会继续探测。Front Door 回退日志为空。[健康探测实机对照](app-cases/trusttunnel-health-parity.py)
- TrustTunnel 传输层客户端支持 HTTP/2 和 HTTP/3 上的认证 `CONNECT _icmp`。固定版 Go 的进程内回显处理器核对了 IPv4、IPv6、IPv4 映射地址和多条连续请求。原生测试覆盖双向帧、读取消后继续消费同一帧。传输层可注册服务端回调。固定版 HTTP/1.1 和原生服务端通过相同的分帧回显，固定版 H2/H3 客户端与原生服务端通过认证、错误凭据拒绝和双栈帧对照。固定版、独立版和 Front Door 的命名入站回归通过，默认配置仍返回 501。[ICMP 对照](../crates/mahoro-transport/tests/trusttunnel_icmp.rs)
- 选择组在本次重载时按新配置的 `profile.store-selected` 决定是否恢复持久化节点。重新开启时恢复上次保存的节点，关闭时使用组默认节点。关闭期间的手动切换仍立即影响路由。固定版、独立 Mahoro 和 Front Door 各通过 7 项，均核对控制器视图和真实 TCP 回显，覆盖两种开关转换及重启。[选择持久化对照](app-cases/profile-store-selected-parity.py)
- Linux 出站 TCP 套接字在省略或显式设为零时使用 15 秒的空闲时间和探测间隔。正值应用配置，负值保留内核参数。固定版、独立 Mahoro 和 Front Door 各通过六组回环对照，使用 `ss` 读取实际计时器并验证持续回显。当前测试机继承的空闲时间和间隔分别为 120 和 75 秒。[出站 keepalive 对照](app-cases/outbound-keepalive-parity.py)
- Linux 出站连接在目的地址为回环等非全局单播地址时跳过套接字标记，有符号的全局 `routing-mark` 保留完整 32 位。固定版、独立 Mahoro 和 Front Door 各通过 12 项本地 TCP 对照，覆盖普通用户回环回显、私有单播的 SYN 标记，以及代理级覆盖全局标记。TUN Provider 的 14 项实机回归也通过。[出站路由标记对照](app-cases/outbound-routing-mark-parity.py)
- Linux 出站 UDP 套接字按显式绑定的本地地址决定是否标记。省略地址或绑定私有单播时应用标记，显式绑定通配或回环地址时跳过。隔离网络命名空间内的 IPv4 和 IPv6 共 **8/8** 组与固定版 Go 的实际 `SO_MARK` 和 UDP 回显一致。[Go 监听标记探针](app-cases/fixtures/udp-listener-mark-probe.go)
- 完整配置重载等待 HTTP Provider 时，已有 TCP 继续转发，新 TCP 和外部收到的 UDP 暂停转发，内部 Provider 请求继续。固定版、独立 Mahoro 和 Front Door 都通过了同步保持 Provider 响应的回放，并验证释放响应后新 TCP 和 UDP 恢复。无效配置返回 400 并保留原路由。配置有效且端口被占用时三入口均应用新路由，对应服务报告端口 0，释放端口后可用 PATCH 重新绑定。[重载转发对照](app-cases/config-reload-forwarding-parity.py)
- Provider 初始化的并发度与固定版的目标架构选择一致。x86 和 AArch64 不设上限，MIPS32 逐个加载，其余架构最多并发 5 个。原生单测核对了三种限额和空闲槽位补充。amd64 上三套实现各三轮通过 8 个代理 Provider、8 个规则 Provider 的分阶段并行加载和重载后 TCP 选路。有限额架构尚待运行验证。[Provider 初始化对照](app-cases/provider-loading-parity.py)
- 尚未迁移的出站类型 `ssh`、`tailscale`、`zerotier`，以及关闭 `proto-wireguard` 时的 `wireguard` 和关闭 `proto-easytier` 时的 `easytier`，在独立 Mahoro 中返回 `<类型> outbound is unavailable`，Front Door 的 `-t` 和守护进程启动交给参考实现。
- Linux TUN 会把从接口地址推导出的 IPv4 和 IPv6 DNS 端点排除在系统 DNS 的新发现流程之外。固定版和独立 Mahoro 在隔离网络内验证了重载、停止、失败启动、已知系统 DNS 复用及显式劫持地址仍可作为上游。[TUN 系统 DNS 实机对照](app-cases/tun-system-dns-parity.py)
- Linux TUN 的 `auto-detect-interface` 已在关闭 `auto-route` 时接入。固定版、独立 Mahoro 与 Front Door 验证了 IPv4 和 IPv6 的 TCP/UDP 选接口、显式接口优先、排除 TUN 自身、默认路由变更和丢失、DoT 连接重建及 DNS 缓存。EasyTier 的宿主机绑定策略通过套接字对照，混合对端互通另经常规回放验证。[TUN 自动选接口实机对照](app-cases/tun-auto-detect-parity.py)
- Linux TUN 默认 `auto-route` 使用路由表 2022 和 9000 起始优先级。私有网络命名空间对照覆盖 IPv4 和 IPv6 透明 TCP/UDP、LAN 和 DNS 端口选路、相同配置重载、变更后重建、部分路由或规则插入失败后回滚、PATCH 关闭与退出清理。关闭自动选接口时，自动路由仍监控默认接口，显式接口继续控制出站。DNS 设置和清理由 `resolvectl` 录制桩验证，命令返回非零时仍能启动和清理路由。Rust 只移除本次安装的规则，保留预留优先级内的外部规则，并同步完成当前接口的 DNS 设置后再处理撤销。固定版会清扫整段预留优先级，其异步 DNS 设置命令也可能在重载或停止后继续执行。[默认自动路由实机对照](app-cases/tun-auto-route-parity.py)
- Linux TUN 自动路由支持自定义 `iproute2-table-index` 和 `iproute2-rule-index`。0 分别使用 2022 和 9000。实机对照覆盖 IPv4/IPv6、低位与高位索引、重载换表、冲突回滚以及保留外部规则。路由表允许 1–252 和 256–4294967295，规则起始优先级允许 1–32755 和 32768–4294967285。超界值、Linux 保留表和与内建规则重叠的优先级会在启动或重载前被拒绝，Front Door 也会直接报告错误。固定版会截断越界整数，并可能改写主表或删除内建规则。[自定义路由索引对照](app-cases/tun-auto-route-indices-parity.py)
- Linux TUN 自动路由支持 `route-address`、`route-exclude-address` 及旧版 IPv4、IPv6 别名。路由按 CIDR 的实际地址族归类，每个启用的地址族单独补全缺省路由或计算排除差集。私有网络命名空间对照覆盖双栈 TCP 和 UDP 透明代理与绕过、重载复用、错误配置保留活动设备、插入冲突回滚及退出清理。[静态路由和排除项对照](app-cases/tun-route-prefixes-parity.py)
- Linux TUN 自动路由支持 `strict-route`。缺少 IPv6 接口地址时，会在指定优先级安装 IPv6 不可达规则。规则按内核优先顺序生效，排在其前的路由表仍可先处理流量。已配置 IPv6 接口但静态路由全部排除时，IPv6 流量仍按系统路由转发。私有网络命名空间对照覆盖默认及自定义规则优先级、双栈、原配置重载复用、失败回滚、PATCH 关闭和退出清理。[严格路由实机对照](app-cases/tun-strict-route-parity.py)
- Linux TUN 在 `auto-route: false` 且配置 IPv6 地址时安装专用表的 IPv6 路由和按出口接口匹配的策略，并支持静态前缀和排除项。规则使用最小正 IPv6 优先级减一，没有正优先级时使用 0。实机对照覆盖绑定和未绑定流量、动态优先级、重载及回滚。Rust 只清理内核确认由本次安装的精确规则，并在变更前拒绝保留或溢出的表号。固定版可能按优先级清除已有系统规则，也可能将路由写入主表。[手动 IPv6 路由实机对照](app-cases/tun-manual-ipv6-parity.py)
- Linux 手动 TUN 的 `dns-mode: native` 和 `hijack` 会设置本接口的系统 DNS 并在关闭时撤销。省略、留空及 `disabled` 不调用 `resolvectl`。私有命名空间录制桩验证了地址族选择、相同配置重载、命令失败、缺少程序、PATCH、退出及重载并发。Rust 在撤销前等待上一组命令完成，并在无法推导 DNS 地址时清理启动途中已安装的 IPv6 策略。固定版异步执行设置，推导地址失败后可能留下脱离接口的规则。[手动 TUN 系统 DNS 对照](app-cases/tun-manual-dns-parity.py)
- Linux 自动路由支持 `include-interface` 和 `exclude-interface`，同时配置时优先使用包含列表。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 18 项私有命名空间对照，覆盖 IPv4/IPv6 本机 TCP 和 UDP、不同入接口的内核转发查询、严格路由、同配置重载、失败回滚、PATCH 和退出。原生实现遇到冲突时保留已有的外部规则。[TUN 入接口对照](app-cases/tun-interface-selectors-parity.py)
- Linux 自动路由支持排除源端口和目的端口，以及包含两端的端口范围。仅修改端口排除项时保留已安装的规则，控制面继续显示生效配置。修改其他参与重建的设置后，新端口规则才会应用。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 18 项隔离对照，覆盖双栈 TCP/UDP、接口筛选优先级、范围解析、失败清理和恢复。[TUN 端口排除对照](app-cases/tun-port-exclusions-parity.py)
- Linux 自动路由支持 UID 和 UID 范围的包含、排除及合并。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 18 项对照，使用有 subordinate UID/GID 映射的私有命名空间验证不同 UID 的 IPv4/IPv6 TCP、UDP、规则顺序、重载与回滚。Rust 的区间运算在一段排除范围跨多个包含区间时逐段推进。[TUN UID 对照](app-cases/tun-uid-selectors-parity.py)
- Linux MIPS TUN 的 `congestion-controller` 支持 Reno、CUBIC、BBR v1 和 BBR v3。gVisor、Mixed 和 System 沿用固定版忽略该字段的行为。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 15 项隔离对照，覆盖双栈 TCP/UDP、大小写、热重载、失败恢复和启动。[TUN 拥塞控制对照](app-cases/tun-mips-congestion-parity.py)
- Linux 控制器 `PATCH /configs` 支持启用、关闭及更新 TUN。缺省配置字段保留现值，类型错误的请求在修改监听器前返回 400。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 27 项隔离对照，覆盖实际 TCP/UDP、规则更新、MAC 字段、启用失败、清理和恢复。两个 Rust 入口还验证了请求保留路由表时会保留活动设备，以及并发修改不同字段时保留两项变更。[TUN 控制面 PATCH 对照](app-cases/tun-controller-patch-parity.py)
- 关闭 `auto-redirect` 时，`route-address-set` 和 `route-exclude-address-set` 保留在配置中，静态路由照常生效。三套实现通过 27 项静态路由和排除项对照，新增用例同时覆盖已定义和未定义的规则 Provider，并验证双栈 TCP/UDP。[路由集合实机对照](app-cases/tun-route-prefixes-parity.py)
- Linux TUN 支持接管调用方预先配置的 `file-descriptor`。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过三组双栈 TCP/UDP，覆盖启动、相同配置重载、PATCH 启停、接口名和路由状态。Rust 仅持有描述符的副本，原描述符继续由调用方管理，因此关闭后可以用同一描述符再次启动。无效描述符会让监听保持关闭。[继承 TUN 描述符实机对照](app-cases/tun-inherited-fd-parity.py)
- 关闭 `auto-redirect` 时，Linux TUN 校验 `include-mac-address` 和 `exclude-mac-address` 并按常规策略选路。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 27 项 PATCH 对照，包括多种合法地址格式、非法值的诊断与恢复。[MAC 字段与控制面对照](app-cases/tun-controller-patch-parity.py)
- Linux TUN 对 `loopback-address` 中的目的地址交换 TCP 包源和目的地址后交回内核。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过十组对照，覆盖四种栈、GSO 开关、双栈大块 TCP 数据、普通 UDP，以及只更新回环地址时复用接口、修改 MTU 后应用新设置。[TUN 回环地址实机对照](app-cases/tun-loopback-parity.py)
- Linux TUN 在 `DISABLE_NFTABLES=true` 时支持 iptables 自动重定向。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过六组实机对照，覆盖双栈规则、TCP 转发和原始目的地址、普通 UDP、DNS DNAT 规则、重载与退出清理。Rust 在已有同名链时回滚本次创建的规则并保留原链。[iptables 自动重定向对照](app-cases/tun-auto-redirect-iptables-parity.py)
- Linux TUN 的自动重定向依次尝试 `nft`、系统 `libnftables.so.1` 和内核 Netlink。两项用户空间依赖均不可用时，固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 37 项静态规则、14 项 Provider 规则和 7 项 firewall4 对照。覆盖双栈 TCP 重定向、原始目的地址、入接口、静态前缀、真实 TCP 和 UDP DNS DNAT、重载及退出清理。firewall4 使用测试命令，规则由隔离环境中的真实 Linux 内核执行。本地网段集合随 TUN 重建刷新，和固定版一致。Rust 事务式安装规则，并在同名表冲突时保留已有表。[nftables 自动重定向对照](app-cases/tun-auto-redirect-nft-parity.py)
- nftables 自动重定向在入接口规则之后处理以太网源 MAC。三套实现的五组新增对照验证了单地址、多地址集合、不同写法、筛选优先级，以及独立入站网络中的实际重定向和直通流量。八字节和二十字节地址的 nftables 表达仍由参考后端处理。[MAC 流量对照](app-cases/tun-auto-redirect-nft-parity.py)
- nftables 单栈配置按已启用的地址族重定向 TCP，`strict-route` 为缺失的地址族添加 prerouting 拒绝规则。三套实现新增五项实机对照，验证 IPv4 单栈宽松与严格模式、IPv6 入站探针命中拒绝计数器、双栈严格模式，以及 IPv6 单栈命名监听重载清理。[单栈与严格路由对照](app-cases/tun-auto-redirect-nft-parity.py)
- nftables 自动重定向按地址族排除 `loopback-address`，让匹配的 TCP 继续由 TUN 反射。三套实现的四组新增对照覆盖单族筛选、双栈反射、含 zone 的 IPv6 集合元素、普通 UDP、仅修改 loopback 的 PATCH，以及下次重建时清除旧集合。[loopback 与自动重定向对照](app-cases/tun-auto-redirect-nft-parity.py)
- 自动重定向在创建设备前校验自动路由开关和规则 Provider 依赖。三套实现对缺失的包含与排除 Provider 给出同样的诊断，保持原有路由和防火墙状态，并在修正配置后恢复 TCP 转发。Rust 单元测试覆盖自动路由前置条件。[依赖诊断对照](app-cases/tun-auto-redirect-nft-parity.py)
- iptables 后端配置规则 Provider 后启用标记路由，集合内容由 nftables 后端消费。三套实现各通过十一组实机对照，其中五组新增用例核对双栈默认与自定义标记、兜底优先级、全局标记冲突后的恢复和停用清理。测试通过防火墙计数器确认了实际出站 TCP 套接字标记。[iptables 标记路由对照](app-cases/tun-auto-redirect-iptables-parity.py)
- nftables 后端将规则 Provider 的 IP CIDR 写入双栈地址集合，刷新时以事务更新已有集合，保留 TUN 接口和策略路由。三套实现各通过七组隔离网络对照，验证双栈 TCP/UDP、包含与排除规则更新、单地址族为空时的默认行为、配置重载后的继续更新、DNS DNAT 规则和停用清理。[nftables Provider 对照](app-cases/tun-provider-redirect-parity.py)
- Provider 标记模式支持 `loopback-address`。两组新增对照覆盖仅 IPv4 配置和双栈配置，核对 output 与 prerouting 路由规则，用内核计数器确认真实 TCP 流量进入反射路径，并验证 UDP 继续按 Provider 规则选路。[Provider 与 loopback 对照](app-cases/tun-provider-redirect-parity.py)
- Provider 标记模式支持 UID 包含和排除筛选。三套实现各通过五组新增用例，覆盖单 UID、范围、固定版的区间字节序、重叠范围启动失败后恢复，以及真实双栈 TCP/UDP 的转发和绕过。[Provider 与 UID 对照](app-cases/tun-provider-redirect-parity.py)
- OpenWrt firewall4 集成会写入自有 TUN include 并重载规则。三套实现各通过七组对照，以隔离网络和挂载命名空间、模拟 fw4 命令及真实 nftables 规则验证双栈流量、重建、重载失败回滚、停用和退出。Rust 在同名 include 已存在时保留原文件。验证环境使用模拟 fw4，尚未覆盖实体 OpenWrt 路由器。[firewall4 对照](app-cases/tun-fw4-parity.py)
- 移除进程 `PATH` 中的 `nft` 后，Mahoro 和 Front Door 通过系统 libnftables 执行同一组 JSON 事务。三套实现各通过 14 项 Provider 和 7 项 firewall4 实机对照，普通 TUN 回归还验证了两个依赖均不可用时的 Front Door 回退。[Provider 对照](app-cases/tun-provider-redirect-parity.py) · [firewall4 对照](app-cases/tun-fw4-parity.py)
- Linux nftables 自动重定向支持六字节与单项八字节 MAC 选择器。三入口各通过 37 项对照。17 项 MAC 检查还在进程找不到 `nft` 时通过，覆盖实际代理、绕过和诊断，验证活动配置替换失败后无规则残留且能恢复。八字节规则使用等价的以太网匹配，验证以数据面的结果为准。nftables 程序和系统库均缺失的环境，以及 macOS、Windows、FreeBSD 和 Android 设备仍在迁移。[nftables 自动重定向对照](app-cases/tun-auto-redirect-nft-parity.py)
- 默认 `rustls` 构建的服务端 ECH 仍待支持。Unix socket 使用 `0600`，仅供进程所属用户访问。
- Windows GNU 构建通过严格 Clippy。独立二进制和 Front Door 在 Wine 11.23 通过管道 REST、WebSocket、ACL、CLI 覆盖及冲突对照，Front Door 回退日志为空。Wine 中的参考构建启用了 NT 命名空间的大小写无关查找与参考实现原有的首管道连接兼容分支。原生 Windows 对照仍待验证。
- 随机种子哈希的活跃用途已使用原生集合验证。VLESS XUDP 抓包对照覆盖首个数据帧携带八字节来源 ID、同源重连保留 ID、不同来源区分及进程重启后重新生成。代理组通过一致性、黏性和轮询回归。[XUDP 实机对照](app-cases/xudp-global-id-parity.py)
- `common/utils` 的活跃调用已完成原生验证。固定版 Go 单测通过，三个入口重新核对 Hosts 和 DNS 策略、UUID 凭据、XUDP 来源标识、Hysteria 2 端口跳跃和 TUN Provider 刷新。规则与代理 Provider 的 HTTP 对照验证 MD5 缓存路径、内容比较及 ETag，Geo 更新验证相同内容跳过写入和更新失败回滚。文本与字节借用由 Rust 切片处理。[Hosts 对照](app-cases/hosts-config-parity.py) · [UUID 对照](app-cases/uuid-credential-parity.py) · [规则 Provider 对照](app-cases/rule-provider-parity.py) · [Geo 更新对照](app-cases/controller-geo-parity.py)
- TUIC v4 的错误 token 回放先确认守护进程已能路由真实 TCP 请求，再对照拒绝和握手次数。三端各两轮严格对照均通过。隧道在选路和拨号期间最多预读 200 毫秒。固定版与独立 Mahoro 在无负载或立即发送负载时均返回 EOF，延后 650 毫秒发送时均返回 TCP reset。回放同时核对负载没有出现在对端。[TUIC 出站实机对照](app-cases/tuic-outbound-parity.py)
- TUIC v5 错误密码的完整回放仍有握手计数波动。控制时序后，固定版在认证关闭先于打开连接流时会重拨一次。先打开连接流时，两端各九次对照均只握手一次，均以 `0xfffffff1` 拒绝认证，服务端未收到应用负载。
- 每次 Delay 探测在总体历史和该 URL 的历史中使用同一时间戳。期望状态码不匹配时，总体仍记录实测延迟，该 URL 记录为 0。固定版和独立 Mahoro 各通过十个用例。[探测实机对照](app-cases/unified-delay-parity.py)
- UDP 入站按来源或协议关联分片，共用 64 槽分派队列。空闲分派任务直接接收首包，满队列丢弃新到的数据包，后续每关联队列仍为 128 槽。固定版、独立 Mahoro 与 Front Door 各通过五轮饱和突发对照，从 100 包中按序转发前 65 包。已复验 SOCKS、TUN、TProxy、命名隧道、TUIC、Snell、Trojan、Shadowsocks 2022 与 XUDP。[UDP 突发实机对照](app-cases/udp-dispatch-parity.py)
- 命名监听类型拼错、为空或缺失时，`-t` 返回固定版诊断。固定版、独立 Mahoro 与 Front Door 各通过 21 项文件、标准输入和 Base64 对照，其中包括合法 HTTP、已知命名 TUN 与无效类型。
- 命名 TUN 的字段和重名校验已接入。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过 72 项 `-t` 对照，覆盖三种输入形式、弱类型数值转换、网段、字段缺失和诊断顺序。[命名 TUN 配置对照](app-cases/named-tun-config-parity.py)
- Linux 命名 TUN 支持独立接口和地址、连接入站名、`proxy` 和 `rule` 路由覆盖。固定版 Mihomo、独立 Mahoro 和 Front Door 各通过七组实机对照，验证双栈 TCP/UDP、两个命名接口共存、原配置重载、顶层 PATCH、按名称替换和移除以及退出清理。命名接口先于顶层 TUN 应用，同一时间只有一个接口持有自动选接口权，持有者关闭后可重新启用。两个 Rust 入口另核对了保留路由表导致的 400 响应和活动接口保护。[命名 TUN 实机对照](app-cases/named-tun-parity.py)
- 命名 Snell v3 至 v6 在省略 `udp` 时默认开启 UDP，并接受显式开启和关闭。固定版、独立 Mahoro 与 Front Door 各通过 20 项 UDP 和 15 项 TCP 实机对照。[Snell UDP 实机对照](app-cases/snell-udp-parity.py)
- 共用的套接字测试通过实际 TCP 探测确认监听就绪，并保留系统分配端口上的 TCP 和 UDP 套接字。固定版、独立 Mahoro 与 Front Door 在 DIRECT、Shadowsocks、Trojan、VMess 和 Snell 上共通过 15 项，验证 TCP 大流量的字节完整性、UDP 双向报文和 16 KiB 块传输。[套接字流量对照](app-cases/test-socket-workloads-parity.py)
- 完整迁移和切流以 [迁移地图](MAP.md)、[架构决议](DECISIONS.md) 与 obligations 门禁为准。后续继续使用 `rust-anything`，每个通过验证的功能点各提交一次。
