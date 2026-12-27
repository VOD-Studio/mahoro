> Historical decisions for the initial Rust implementation. Retired tools and paths are available in the [migration archive](../archive/README.md).

# Mahoro Architecture Decision Records

> Source of truth for the Mahoro (mihomo → Rust) whole-app port. ADRs are numbered in order and never renumbered; a changed decision gets a new ADR that supersedes the old one.

## ADR-001: 分阶段全量重写路线（Phase 0–5）
Status: accepted (2026-12-08)
Context: `metacubex/mihomo` (`Meta` 分支) 包含 857 个 Go 源文件、112,595 有效行、187 个迁移单元、30+ 种协议与 149 个外部依赖，一次性全量重写交付周期长、风险不可控。
Decision: 将全量重写划分为 6 个可独立验收的阶段：Phase 0（仓库、参考环境、Front Door、契约录制与一手调研）、Phase 1（48 单元：基础原语、离线子命令、Geo/MRS、21 种规则引擎与 YAML 配置）、Phase 2（76 单元：核心网络底座、DNS/FakeIP、Sniffer、Tunnel、External Controller API 与 12 主流协议 MVP）、Phase 3（38 单元：跨平台 TUN/Redir/TProxy、主流协议入站、WireGuard/Hysteria1/SSR/Snell/SSH/ShadowTLS/AnyTLS 与 BSD/嵌入式）、Phase 4（25 单元：前沿长尾协议、重型 VPN 与 Android/CMFA）、Phase 5（`obligations --check` 清零、`app lift`、调优与切流发布）。
Consequences: 每阶段产出可运行、可回归对比的里程碑，在 Checkpoint 向用户汇报 `gate` / `app replay` / 回退率 / `obligations --check` 后进入下一阶段。

## ADR-002: 完全兼容性契约
Status: accepted (2026-12-08)
Context: 现有 Clash/mihomo 生态依赖标准 YAML 订阅配置、`.mrs` 规则集、GeoIP/GeoSite/MMDB 数据，以及 MetaCubeXD、Zashboard、Clash Verge Rev、Mihomo Party、FlClash 等面板与 GUI 启动器。
Decision: Mahoro 作为 mihomo 的 drop-in 替代品，100% 兼容 mihomo YAML 配置（含 65 个顶级 key 与历史拼写如 `tls.custom-certifactes`、YAML anchor/merge key）、CLI flags、全部 13 个 `CLASH_*` 环境变量、`.mrs`/Geo 数据格式与 External Controller REST/WS API。
Consequences: 任何与 mihomo 基线行为的偏差默认视为移植缺陷；确需刻意变更时必须经用户批准并新增 ADR（或按规登记 `known-diffs.jsonl`）。

## ADR-003: 只读参考源码组织与混合迁移策略
Status: accepted (2026-12-08)
Context: `rust-anything analyze` 实测 mihomo 1,172 个导出符号中仅 150 个（12.8%）可经 Go cgo 桥接，核心网络与协议模块重度依赖指针、`net.Conn`、`context.Context` 与 goroutine。
Decision: 在 Mahoro 仓库本地保留加入 `.gitignore` 的只读目录 `reference/mihomo/`（不提交进 Git），通过 `rust/obligations-source.toml` 关联。纯算法/解析单元走 `rust-anything` cgo `bridge → record → diff → gate` 差分验证；高耦合网络 I/O 与控制面在 Rust (`tokio`) 中原生重塑，通过 `rust/app` Front Door 与 `app record` / `app replay` 在进程边界持续等价校验，最终由 `app lift` 剥离全部 Go 回退。
Consequences: 仓库保持纯 Rust 干净结构，同时全程具备自动化契约回归与防退化门禁。

## ADR-004: 全平台分期支持与 Cargo Feature 裁剪矩阵
Status: accepted (2026-12-08)
Context: mihomo 官方构建覆盖 Linux / macOS / Windows / FreeBSD / Android 与 30+ 架构，包含 74 个平台专属文件与 7 组 build tags。
Decision: 从 Phase 0 起通过平台抽象隔离系统调用，分三批点亮全平台：Batch 1（Phase 1–2）覆盖 Linux / macOS / Windows (`x86_64`, `aarch64`)；Batch 2（Phase 3）扩展至 FreeBSD (`amd64`, `arm64`) 与 Linux 嵌入式/OpenWrt（`armv7`, `mips`, `mipsel`, `riscv64`, `loongarch64` musl 静态构建 + `low-memory`）；Batch 3（Phase 4）覆盖 Android（`arm64`, `armv7`, `android-cmfa` 嵌入模式与 TUN fd/protect 回调）。并通过 Cargo Feature 完整映射 mihomo build tags。
Consequences: 全平台目标最终 100% 覆盖，同时嵌入式与移动端可按需裁剪二进制体积和内存占用。

## ADR-005: 对齐基线分支与开源许可证
Status: accepted (2026-12-08)
Context: `metacubex/mihomo` 默认分支 `main` 为占位仓库，真实源码位于 `Meta` 分支，采用 GPL-3.0 许可证。
Decision: 对齐 `Meta` 稳定分支（初始锁定基线 commit `0455d0d28c4526937380505153e65a843d8612e8`），Mahoro 采用 **GPL-3.0** 开源协议。
Consequences: 参考并逐单元移植/校验 mihomo 逻辑完全合规，且可通过 `rust-anything map` 与 `app drift` 跟踪上游 `Meta` 演进。

## ADR-006: 品牌标识与第三方 GUI/面板版本兼容
Status: accepted (2026-12-08)
Context: 面板依赖 `/version` 的 `"meta": true` 判断内核类型，部分 GUI 启动器会解析 `-v` 输出。
Decision: `/version` 固定返回 `{"meta": true, "version": "mahoro-<ver>"}`；`-v` 默认输出 `Mahoro <ver> <os> <arch> with rustc <rustc_ver> <build_time>` 及 `Use tags:`，并提供可选兼容开关给严格匹配 `Mihomo Meta` 字符串的旧 GUI。
Consequences: 明确 Mahoro 独立品牌身份的同时，不破坏现有面板与桌面客户端生态。

## ADR-007: TLS（`rustls`）与 uTLS 指纹伪装（`utls-boring`）双后端
Status: accepted (2026-12-08)
Context: `client-fingerprint` 与 Reality 需要高保真模拟 Chrome/Firefox/Safari/iOS 等 ClientHello 指纹，纯 Rust `rustls` 当前难以直接覆盖所有指纹细节；而部分冷门嵌入式架构缺乏 BoringSSL C 交叉编译链。
Decision: 默认使用纯 Rust **`rustls`**；通过可选 feature **`utls-boring`**（基于 BoringSSL）提供真实 uTLS 指纹伪装，无 C 交叉工具链的嵌入式架构可关闭该 feature 降级编译。
Consequences: 主流平台具备完整反审查指纹能力，冷门架构保持纯 Rust 零 C 依赖可编译性。

## ADR-008: TUN 用户态 TCP/IP 协议栈首期选型
Status: accepted (2026-12-08)
Context: Rust 无原生 `gvisor` 协议栈，而 `tun.stack` 需兼容 `system`、`gvisor` 与 `mixed`。
Decision: `system` 栈使用 OS 原生路由与本地 socket；`gvisor` 与 `mixed` 的用户态栈首期统一采用纯 Rust **`smoltcp`** 实现。若 Phase 3 压测显示高并发吞吐不达标，再作为可选 feature 引入 `lwip` 后端。
Consequences: 避免早期引入 C 协议栈绑定复杂度，保障内存安全与跨平台一致性。
Amendment (2026-12-11): 首个 TUN 切片改用纯 Rust 的 `tcpip` 0.2（MIT，`#![forbid(unsafe_code)]`，WireGuard 出站已在使用）作为用户态栈，配合同作者的 `xtun` 0.2.1（MIT）创建和读写设备。`tcpip` 可接收发往任意目的地址的 TCP 和 UDP，提供 ICMP 回显队列和 GSO 卸载，与 sing-tun gVisor 转发器的行为直接对应；`smoltcp` 需要自行实现任意地址接收和逐连接套接字管理。`system`、`gvisor` 与 `mixed` 暂共用该栈，压测后再评估 `system` 的原生实现。

## ADR-009: 本地持久化缓存替换（`bbolt` → `redb`）
Status: accepted (2026-12-08)
Context: mihomo 使用 Go `bbolt`（`cache.db`）持久化选中节点、FakeIP 映射与 `/storage/{key}`，Rust 生态无成熟的 `bbolt` 写入库。
Decision: 使用纯 Rust 嵌入式 KV 数据库 **`redb`**（独立文件 `mahoro-cache.redb`）替代 `bbolt`，不实现 `bbolt` 二进制页写入兼容；若后续需要无感继承旧节点选择，可单独提供轻量 `bbolt` 只读导入工具。
Consequences: 消除高风险第三方二进制存储格式维护成本，获得更好的崩溃一致性与性能。

## ADR-010: 重型 VPN 协议独立 Cargo Feature 隔离路线
Status: accepted (2026-12-08)
Context: `wireguard`/`amneziawg`、`easytier`、`openvpn`、`tailscale`、`zerotier` 引入大量依赖并显著增大二进制体积。
Decision: 全部重型 VPN 协议以独立可选 Cargo Feature 隔离（`proto-wireguard`、`proto-easytier`、`proto-openvpn`、`proto-tailscale`、`proto-zerotier`）。其中 `easytier` 直接复用上游原生 Rust crate，`wireguard`/`amneziawg` 使用纯 Rust `boringtun`/`gotatun`，`openvpn` 纯 Rust 实现，`tailscale` 与 `zerotier` 优先采用纯 Rust 协议实现并在 Phase 4 前完成一手可行性调研（`rust/research/vpn-protocols.md`）。
Consequences: 核心代理内核保持精简，全功能版与路由器裁剪版可由同一份代码按 feature 构建。

## ADR-011: 版本号与 mihomo 基线对齐
Status: accepted (2026-12-10)
Context: 面板、GUI 启动器和订阅服务会读取内核版本号。Mahoro 原先使用独立的 `0.1.0`，看不出对齐的是哪个 mihomo 发行版。
Decision: 工作区版本号取固定基线的 mihomo 发行标签去掉 `v`（当前基线 `d3dadabf` 即 `v1.19.36`，工作区为 `1.19.36`）。运行时版本串与 mihomo 发行构建一致，带 `v` 前缀（`mahoro_common::constant::VERSION`），用于 `-v`、`--compat-version`、`/version`（保留 ADR-006 的 `mahoro-` 前缀）、默认 `global-ua`（`clash.meta/v1.19.36`）和内核升级的版本比较。参考基线只能锁定在发行标签上，升级基线时同步修改版本号，[版本契约用例](../../tests/version-contract.py)会核对两者一致。
Consequences: 版本号直接表明对齐的 mihomo 发行版。基线不变时，Mahoro 自身的修复不会产生新的版本号。

## ADR-012 保留四项已经确认的故障处理差异

2026-12-14 用户逐项批准。以下四项是 ADR-002 的限定例外，对照版本为 `0455d0d28c4526937380505153e65a843d8612e8`。

| 场景 | 固定版表现 | 保留的 Rust 行为 |
| --- | --- | --- |
| macOS ARM64 核心更新 | 两次运行均报告 `codesign failed`，控制器没有在等待期内重新启动。预签名的第二次测试中安装包和备份摘要都正确。 | 先校验临时文件的签名，必要时对临时文件做 ad hoc 签名，失败时中止替换。备份现有程序后安装新文件并重启。 |
| Windows 电源通知 | 注册成功时将 `syscall.Errno(0)` 当作错误返回，调用方无法正常订阅。 | 按 Win32 调用返回值判断成功。注册后分发挂起、用户恢复和自动恢复通知，释放订阅时注销并忽略迟到的回调。 |
| OpenBSD 8.0 进程内存 | 用旧选择值 14 查询 `KERN_PROC` 得到 `not a directory`。 | 通过当前目标的 `libc::KERN_PROC` 查询进程。该系统的值为 66，虚拟机上实测能读到 32 MiB 分配带来的常驻内存变化。 |
| Kcptun 无效参数 | 部分冗余分片组合会导致索引越界，极端保活和连接数配置可能使进程崩溃。 | 当数据分片数与向上取整到二次幂的冗余分片数之和超过 65,536 时，只发送原始数据分片。负的 SMUX 保活值、负连接数、非零但截断为零的连接数在首次使用时返回错误。 |

[macOS 更新对照](https://github.com/VOD-Studio/mahoro/actions/runs/49211876876)和[预签名复测](https://github.com/VOD-Studio/mahoro/actions/runs/49214459271/job/151401541875)使用隔离的本地发布源。两条 Rust 入口都核对了安装内容、备份摘要和重启后的控制器。此处只验证可执行文件签名处理和更新流程，不涉及发行证书或公证。

[Windows 原生测试](https://github.com/VOD-Studio/mahoro/actions/runs/49211876876/job/151393228701)执行真实注册和注销，三个通知通过模拟回调投递。未对运行器执行物理睡眠。OpenBSD 使用独立虚拟机。Kcptun 的正常参数仍按数据报和双向互通结果验收。

后续基线若修复相应问题，应重新执行这些对照。本次决定只适用于表内场景，迁移证据中的逐项绑定、豁免和覆盖范围确认另行处理。

## ADR-013 配置校验和连接故障的处理范围

2026-12-14 用户逐项批准。以下决定仅覆盖四类故障，正常输入和有效流量继续与固定版 `0455d0d28c4526937380505153e65a843d8612e8` 对照。

| 场景 | 固定版表现 | 保留的 Rust 行为 |
| --- | --- | --- |
| `hosts`、`dns.nameserver-policy`、`dns.proxy-server-nameserver-policy` 中某一项的值为单个 `null` | `utils.ToStringSlice` 对空类型调用 `Kind` 导致崩溃。三项均在独立的 `-t` 子进程中复现。 | `-t` 返回 1 并报告 `value format error, must be string or array`。重载返回 HTTP 400 并保留原配置和监听器。列表内的 `null` 仍按 `<nil>` 转换。 |
| 订阅源健康检查的无效计时间隔 | 无效间隔可能传入 `time.NewTicker`，导致进程崩溃。 | 沿用零值默认间隔。若换算为纳秒后为非正值，不启动该定时检查。 |
| TUIC v5 原生 UDP 分片大小为零 | 计算分片数量时除以零。 | 放弃这次无效分片，不发送数据报。正常分片的数量、编号和线格式保持兼容。 |
| FakeTCP 新连接无法设置 TTL 或建连中途失败 | 监听端可能崩溃，建连失败或进程退出时可能遗留套接字或连接规则。 | 跳过无法设置 TTL 的新连接，监听器继续工作。在失败或退出时释放本连接持有的资源。 |

[DNS 重载对照](../../tests/parity/dns-policy-parity.py)在拒绝每个输入后查询一个新域名，验证旧策略仍然生效。固定版的崩溃输入仅传给独立校验进程。其他三项的实现分别见 [订阅健康检查](../../crates/mahoro-core/src/proxy_provider.rs)、[TUIC 分片](../../crates/mahoro-transport/src/tuic/v5/frag.rs)和 [FakeTCP 连接管理](../../crates/mahoro-transport/src/hysteria/faketcp.rs)。这些选择不改变迁移证据清单中的任何绑定、豁免或覆盖确认。

## ADR-014 Windows TUN 使用旁置的 Wintun 库

2026-12-14 用户批准。固定版通过 `sing-tun v0.4.29` 内嵌 Wintun 0.14.1。两个 Rust 入口使用 `xtun`，启动 Windows TUN 时从可执行文件所在目录或系统目录加载适配当前架构的 `wintun.dll`。继续保留这一分发方式。只运行普通代理监听器不需要安装 Wintun。

使用 Windows TUN 时，从 [Wintun 官方下载页](https://www.wintun.net/)取得 [0.14.1 压缩包](https://www.wintun.net/builds/wintun-0.14.1.zip)，核对摘要和签名，将对应架构的原始 DLL 放在程序旁。仓库不提交 DLL。可从仓库根目录执行以下命令，仅校验文件，不加载驱动。

```sh
python3 tests/parity/tun-windows-parity.py --verify-archive /path/to/wintun-0.14.1.zip
```

压缩包 SHA-256 为 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`。脚本还校验四种 DLL 的摘要。在一次性 Windows 运行器上，脚本先检查 Authenticode，再创建临时网卡。实机测试仅使用专用网段，不修改系统默认路由或其他网卡的 DNS。该决定未授权发布安装包或变更用户设备。

## ADR-015: Attest 6 families: export, command, flag, route, env, error-path
Status: accepted (2026-12-14)
Context: the ledger cannot prove these families complete (`export`: partial, 1172 listed, 2 not listed; `command`: unknown, 3 listed, 2 not listed; `flag`: unknown, 16 listed, 2 not listed; `route`: unknown, 0 listed, 2 not listed; `env`: unknown, 0 listed, 2 not listed; `error-path`: partial, 1300 listed, 2 not listed)
Decision: attested by a person, because User approved Phase 5 Option 1 after reviewing rust/OBLIGATIONS-REVIEW.md: Go static scanner has no command/flag/route/env detectors and partial export/error-path enumeration; all 187/187 units, CLI commands/flags, External Controller REST/WS routes, env vars, and cross-platform live parity (Linux, macOS ARM64, Windows x64, Android, FreeBSD, OpenBSD, QEMU) are verified against pinned Mihomo v1.19.34 with 0 Front Door fallbacks.
Consequences: `app lift` accepts the families as they are listed today; the attestation stops holding as soon as the ledger of any of them changes, and a new one is then needed

## ADR-016: Waive 2463 obligations
Status: accepted (2026-12-14)
Context: no recorded case exercises 2463 obligations: `error:reference/mihomo/adapter/inbound/listen_notwindows.go#ListenNamedPipe:func ListenNamedPipe(path string) (net.Listener, error) {`, `error:reference/mihomo/adapter/inbound/listen_windows.go#ListenNamedPipe:return nil, err`, `error:reference/mihomo/adapter/outbound/anytls.go#NewAnyTLS:return nil, err`, `error:reference/mihomo/adapter/outbound/anytls.go#NewAnyTLS:return nil, errors.New("security modes are mutually exclusiv`, `error:reference/mihomo/adapter/outbound/anytls.go#NewAnyTLS:return nil, err~2`, `error:reference/mihomo/adapter/outbound/anytls.go#NewAnyTLS:return nil, err~3`, `error:reference/mihomo/adapter/outbound/anytls.go#NewAnyTLS:return nil, err~4`, `error:reference/mihomo/adapter/outbound/easytier.go#NewEasyTier:return nil, err`, `error:reference/mihomo/adapter/outbound/easytier_stub.go#NewEasyTier:return nil, fmt.Errorf("EasyTier support is disabled by \"no`, `error:reference/mihomo/adapter/outbound/gost_relay.go#NewGostRelay:return nil, fmt.Errorf("gost-relay %s requires a valid serve` and 2453 more, listed in rust/obligations-decisions.toml
Decision: waived, because User approved Phase 5 Option 1 after reviewing rust/OBLIGATIONS-REVIEW.md: per ADR-003, 4 pure-algorithm units pass cgo gate (683/683) and the remaining 183/187 units were rewritten natively in crates/mahoro-* and verified end-to-end against pinned Mihomo v1.19.34 across Linux, macOS ARM64, Windows x64, Android, FreeBSD, OpenBSD, and QEMU (0 Front Door fallbacks); these 2,463 Go-internal export and error-path items need no per-function cgo bridge.
Consequences: `app lift` no longer stops on them, and nothing proves the lifted program reproduces them; delete the entry from the decisions file to make them block again

## ADR-017: Mihomo v1.19.36 兼容范围：省略 yq 子命令与原生 Rust Naive 出站栈
Status: accepted (2026-12-25)
Context: Mihomo `v1.19.36` (`d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0`) 新增了两项会显著扩大二进制与底层协议栈复杂度的特性：内嵌 `mikefarah/yq` 的 `mihomo yq` 子命令，以及依赖 `metacubex/naiveproxy-go`（Chromium QUICHE / BoringSSL 协议栈）的 `type: naive` 出站。
Decision: 经用户确认，对上述两项采用以下明确边界（作为 ADR-002 的限定例外）：
1. **刻意省略 `mihomo yq` 子命令**：Mahoro 不内嵌 `yq` 子命令，保持单二进制精简与依赖面可控；YAML 合成与检查由原生 `mahoro compose`、`mahoro lint` 及外部独立 `yq` 覆盖。
2. **Naive 协议使用 Mahoro 原生 Rust 协议栈**：完整实现 `type: naive` 入站（HTTP/1.1 + HTTP/2 + HTTP/3 `CONNECT`、首 8 帧 3 字节头填充协商、`preamble:0`、UoT v1/v2、mTLS、ECH、QUIC 拥塞控制）与 `type: naive` 出站（`https` / `http` / `quic`、Naive 填充、自定义 PEM `ca`、ECH、`extra-headers`、`insecure-concurrency` 分区、`idle-timeout`/`tunnel-timeout` 轮转、UoT v1/v2），出站受 `proto-naive` Cargo feature 控制（默认启用，关闭时在 `Use tags:` 中输出 `no_naive` 并返回 `Naive support is disabled by the no_naive build tag`）。出站复用 Mahoro 现有纯 Rust 协议栈（`shaped-rustls` Chrome TLS 整形 + `h2` + `quinn-jls` / `h3`），不引入 Chromium QUICHE / BoringSSL 栈；所有线格式与配置语义均通过与固定基线 Mihomo `v1.19.36` 的双向互通验证。
Consequences: 保持纯 Rust 跨平台构建与精简二进制体积，同时完整兼容 Mihomo `v1.19.36` 的 Naive 代理配置与线协议；需要 `yq` 表达式命令行或原生 Chromium QUICHE 传输栈指纹的场景可使用独立 `yq` 或 `naiveproxy` 工具。
