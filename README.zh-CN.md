# Mahoro

[English](README.md) · [下载](https://github.com/VOD-Studio/mahoro/releases/latest) · [性能基准](docs/benchmarks/mihomo.md) · [更新记录](CHANGELOG.md)

Mahoro 是用 Rust 编写的代理内核，面向使用 Mihomo 配置文件和控制器 API 的客户端。单个可执行文件提供 HTTP 和 SOCKS 监听、DNS、规则分流及 TUN。版本号与 [Mihomo 兼容基线](https://github.com/MetaCubeX/mihomo/tree/v1.19.36) 对齐。

## 安装

在 [v1.19.36 发布页](https://github.com/VOD-Studio/mahoro/releases/tag/v1.19.36) 下载对应压缩包和 `SHA256SUMS.txt`，先核对 SHA-256 再解压。

| 系统 | 文件名中的平台标记 | 架构 |
| --- | --- | --- |
| Linux glibc | `linux`，不带 `musl` | amd64、arm64 |
| Linux musl | `linux`、`musl` | amd64、arm64 |
| Linux 精简版 | `linux`、`musl-low-memory` | armv7 硬浮点、riscv64 |
| macOS | `darwin` | arm64（Apple Silicon）、amd64（Intel） |
| Windows | `windows` | amd64-v1、arm64 |

Linux 和 macOS 手动安装请选择 `.tar.gz`。单独的 `.gz` 供控制器在线升级使用。Windows 请选择 `.zip`，解压后可将程序改名为 `mahoro.exe`。Windows 开启 TUN 时，还需把对应架构的 [wintun.dll](https://www.wintun.net/) 放在程序旁。

以 x86-64 Linux glibc 为例，将压缩包和校验文件放在同一目录，执行以下命令。

```sh
grep '  mahoro-linux-amd64-v1.19.36.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf mahoro-linux-amd64-v1.19.36.tar.gz
./mahoro -v
./mahoro --compat-version
```

## 运行

将程序放入空目录，在同一目录新建 `config.yaml`。以下示例只在本机 7890 端口接收 HTTP 和 SOCKS 请求，所有流量直连。需要经过代理时，请添加自己的节点和分流规则。

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - MATCH,DIRECT
```

先校验配置，通过后再前台启动。

```sh
./mahoro -d . -f ./config.yaml -t
./mahoro -d . -f ./config.yaml
```

从 Mihomo 切换时，建议使用独立数据目录。Mahoro 使用 redb 保存缓存，请保留原配置和数据以便回退。错误处理、系统支持及升级行为的已知差异见[架构决策](docs/architecture/DECISIONS.md)。

## Mahoro 扩展

HTTP(S) 的 `/mahoro/` 接口需要设置非空 Controller `secret` 并发送 `Authorization: Bearer <secret>`；本地套接字和命名管道由系统权限控制。无鉴权的 TCP 监听器不开放这些接口。

设置 `connection-notes: true` 后，`GET /mahoro/notes` 列出近期真实连接及未建连的拨号失败；`GET /mahoro/notes/{id}` 按记录 ID 或连接 ID 查询。从接入起按单调时钟计微秒，规则序号从 1 开始，脚本耗时单位为微秒。内存中最多保留 256 条流，每条自接入起最长 120 秒、48 个事件、每个代理标签最多 96 字节，重载清空。`omitted`、`evicted` 分别统计省略的事件和淘汰的流，结束原因单独保留。不记录 URL、报文、凭据或 HTTP 内容。

列表的 `udp_drops` 统计本次加载以来的准入和排队丢包。单条流的 `udp` 计数区分目标解析失败、发送失败、已接受发送（含空包 `empty_sends`）、来源过滤、接收错误与超时、已收到的回复及回写结果。`incompatible_family` 在 Fake-IP 还原后判断。零回复只表示未观察到回复；适配器或本地回写队列接受了报文，也不代表对端已收到。嵌入端可通过 `TunFdOptions.health` 按单次挂载查看完整写入、短写、读写错误、背压和读 EOF，不将设备故障归给某条流。

需要详细记录时，可独立开启 `connection-trace: {enable: true}`，通过 `GET /mahoro/traces` 和 `GET /mahoro/traces/{id}` 查询。详细记录可包含来源、目的地址、匹配规则和流量。两项同时开启时，连接建立后可用简要记录的 `tracker` 查询对应详细记录。两项默认均关闭。

### 自动组与链式代理

```yaml
proxy-groups:
  - {name: front, type: url-test, proxies: [A, B], chain-health: true}
  - {name: adaptive, type: smart, proxies: [A, B], tolerance: 15}
```

`url-test` 和 `fallback` 开启 `chain-health` 后，使用 `dialer-proxy: front` 的代理
按“前置成员 + 落地服务器”隔离故障。15 秒内两次失败触发 1–60 秒指数退避，
到期只放行一次试用。经过落地的完整测速可提前恢复，只测前置不能解除隔离。
两个不同前置都失败时，暂停该落地 2 秒，不逐个剔除全组。手动固定后不会换到
其他成员。每组最多 128 个落地，每个保留 32 条前置记录，5 分钟过期。

`type: smart` 自带链路健康，冷启动按测速和配置顺序选择，之后结合拨号耗时、
首次上传到首个响应的耗时和站点偏好。只在内存保留最近 512 个站点（低内存 128），
每站最多 16 个成员样本，延迟样本在 120 秒内衰减。选定后至少保持 1 秒，优势
需超过 `tolerance`（毫秒）、8 毫秒下限及相对抖动余量。连续两次未收到首包时
仅对该站点暂停该成员 3 秒；取消不算失败。UDP 只按探测选择支持 UDP 的成员。
`PUT /proxies/{name}` 固定，`DELETE` 解锁。无可用成员时拨号失败，不隐式直连。
全部不可用时每 15 秒最多额外触发一次提供方检查，不探测用户站点。
`now` 展示不考虑站点时的首选。

经认证的 `GET /mahoro/groups/{name}/health` 返回故障原因、剩余冷却与过期时间、
最近一次 Smart 选路原因，不返回站点历史。单次选择可查连接记录。
不启用扩展时保留原有 Mihomo 组行为。

### DNS 应答规则

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  response-rules:
    - {domain: '+.video.test', types: [AAAA, HTTPS, SVCB, 65401], action: nodata}
    - {domain: local.test, action: fixed, address: 192.0.2.8, ttl: 37}
    - {domain: leased.test, types: [A], action: fake-ip}
    - {geosite: cn, action: forward}
    - {rule-set: blocked, action: refused}
```

客户端 IN 类查询先查 Hosts（别名继续匹配目标），再按顺序取第一条应答规则，最后才走原有的 FakeIP 过滤、上游策略和缓存。本地应答不写入上游缓存。`forward` 跳过 FakeIP，`fake-ip` 强制使用现有地址池和租期。省略 `types` 表示匹配兼容类型；固定地址只回答对应地址族，TTL 默认 60 秒。每条仅用一种匹配条件，引用的 domain/classical 规则提供者须已定义。代理、引导、路由、ECH 和控制器 `/dns/query` 内部查询不走应答规则。

### 按 HTTP 请求选路

```yaml
http-engine:
  enable: true
  hostname: [example.org]
  request-rules:
    - 'URL-REGEX,^https?://example\.org/private/,REJECT'
    - 'USER-AGENT,Player/*,Media'
```

`Media` 须是已定义的代理或组。监听器强制策略优先，否则在重写和脚本后按顺序匹配最终 URL（Rust 正则）和 User-Agent（忽略大小写，`*`、`?` 匹配整个值），无匹配时回到连接规则。`REJECT` 返回 403，`REJECT-DROP` 关闭 H1 或重置 H2 流。可变代理链不复用旧上游连接。已授权的 TLS 拦截也可使用请求规则，无须开启明文 HTTP；不检查透传、原始回退或内部拨号。需要 MITM 功能。

### 离线检查、选路预演和配置更新

```sh
mahoro --lint -f config.yaml --json
mahoro route test -f config.yaml '{"host":"example.org","port":443,"explain":true}'
mahoro compose preview recipe.yaml incoming.yaml
mahoro compose apply recipe.yaml incoming.yaml
```

需要详细解释、关联位置或严格模式时，使用 [`mahoro lint`](docs/config-lint.md)，JSON 含 `schema_version`、`summary` 和 `findings`。两种形式都接受位置文件名或 `-f -`，不联网、不启动监听、不执行脚本、不写缓存。

精简版 `--lint` 或 `lint --compact` 的 JSON v1 含 `version`、`truncated` 和最多 1024 条 `diagnostics`，每项有代码、严重性、路径、消息、行列号和适用的 `rule`/`previous_rule`。路径下标从 0 开始，行列号和规则号从 1 开始，位置未知为 null。远端内容不可用仅提示。退出码 0 含警告，1 是配置错误，2 是输入或用法错误；完整校验仍用 `-t`。

同一 JSON 可发给 `POST /mahoro/route/test`。必须提供 `host` 或 `ip` 之一及 `port`，可传 `network`（tcp/udp）、`source`（地址:端口）、`inbound`、`listener`、`process`、`process-path`、`uid`、`policy` 或 `sub-rules`（后二者互斥）。默认缺少 DNS、FakeIP 或进程信息时返回 `unknown`，不猜测直连。只有 `lookup: true` 才允许 DNS 和系统进程查询。不连接目标、不建跟踪、不计命中、不反馈选路。CLI 使用本地提供者，控制器可看到在线租约和当前选择。序号按最终规则表从 1 开始，含禁用和跳过项，0 表示无匹配。解释有上限，不逐一列出索引排除的候选，预演不保证实际拨号结果。

从完整订阅中只替换选定段的本地配方：

```yaml
base: config.yaml
home: .
allow: [proxies, proxy-groups, rules]
patches:
  - {op: prepend, path: [rules], value: ['DOMAIN,local.example,DIRECT']}
```

每次刷新都从可信 `base` 开始，其余远程字段不导入；危险嵌套、缺段、解析或校验失败时不提交。授权、补丁和限制见 `mahoro compose --help`。请先成功下载到文件；标准输入 `-` 无法识别上游在输出合法 YAML 后失败。预览显示脱敏差异，应用只向基础配置中需鉴权的回环控制器发送一次已验证的文档，仅改变运行态；响应丢失时结果未知。

### 可选的资源治理与历史记录

```yaml
memory-watchdog: {enable: true, budget-bytes: 134217728, sample-interval-ms: 2000, host-ttl-ms: 30000, critical-jobs: 1, report-only: false}
logbook: {enable: true, max-age-secs: 604800, max-bytes: 1048576}
traffic-ledger: {enable: true, track-host: false, track-application: false, utc-offset-minutes: 0, retention-days: 30, max-keys-per-day: 64, flush-interval-secs: 30}
```

三项默认关闭。内存监控取 RSS/预算、Linux 有限 cgroup 使用率、有效宿主信号中的最高等级；读数缺失不参与。70/85/95% 进入各级，连续三次低于 65/80/90% 才回退一级。空闲缓冲上限依次为 16 KiB、4 KiB、0；先淘汰过期 DNS，再把缓存和捕获预算降到一半、四分之一。危急时暂停新增捕获、可选 DNS 重试并限制定时任务，不改变已有流、FakeIP 租约、TLS 校验和拦截策略。`GET /mahoro/memory-watchdog` 返回预算和最近 32 次转换。嵌入端只在生效的隧道启动监控，调用 `notify_host(Level::Critical)` 后须在 TTL 到期前续期或用 `Normal` 解除，重载时停止旧实例并重新取得句柄。

`GET /mahoro/logbook?kind=dns-outage&limit=50` 按新到旧返回事件，下一页用 `cursor` 传入 `next_cursor`，每页 1–200 条。只保存事件代码、时间和次数，不存消息。重复故障在 60 秒内合并；默认保留 7 天、逻辑数据 1 MiB（低内存 256 KiB），队列容量分别 256、64，可查丢弃和写入失败计数。异常退出在下次启动时由未闭合会话标识。

`GET /mahoro/traffic-ledger?from=2026-01-01&to=2026-01-07&group-by=front-hop` 按固定 UTC 偏移划日，不跟随夏令时。默认今天，两端均含，最多 31 天。`total`、`policy`、`leaf`、`front-hop`、`interface`、`host`、`application` 分别聚合。连接数归入建立日，字节跟随传输日和接口。空串表示未知，null 表示溢出。保留 1–90 天，每组每天 1–512 个键，乘积不超过 4096；刷盘间隔 1–3600 秒，崩溃可能丢失未刷盘的增量。域名和应用须分别授权，仅存规范 ASCII 域名和进程文件名。关闭对应维度后隐藏历史并丢弃待写入的私密增量，已落盘记录仍受保留期约束。启用期间可对任一历史接口发送无参数 `DELETE`，不影响其他缓存。

[OpenWrt 软件包、安全部署与 LuCI](openwrt/README.md)

没有实际监听的 Controller（包括 TLS、Unix 套接字和命名管道），且未启用决策记录、
事件簿或流量账本时，守护进程对新连接省去展示字段。中途启用 Controller 后，
能查看新连接及仍存活的完整记录，不补造旧连接详情。总流量和全部关闭仍覆盖所有
连接。嵌入模式始终保留完整跟踪。

## 性能与资源对比

在 Linux x86-64（Ryzen 7 5800，本机回环）上对比同版本 Mihomo `v1.19.35`（`with_gvisor`）与 Mahoro 默认 Release 构建：

| 指标 | Mihomo v1.19.35 | Mahoro v1.19.35 | 对比 |
| --- | ---: | ---: | --- |
| 二进制体积（stripped / `gzip -9`） | 58.35 / 21.45 MiB | **35.37 / 15.62 MiB** | **-39.4% / -27.2%**（对齐 Go tags：**-29.6%**） |
| 空闲内存（`VmRSS`） | 44.0 MiB | **18.9 MiB** | **-57.1%** |
| 1 万条规则内存（`VmRSS` / 私有脏页） | 49.3 / 15.9 MiB | **23.3 / 6.1 MiB** | **-52.7% / -61.9%** |
| 全程压测峰值内存（`VmHWM` / 末期私有脏页） | 54.9 / 19.4 MiB | **34.7 / 10.4 MiB** | **-36.8% / -46.3%** |
| 1 万条规则启动 / 热重载 | 31.9 / 15.8 ms | **17.6 / 13.3 ms** | **快 1.81× / -16.1%** |
| 1 万条规则穿透建连 RTT（IP / 域名 p50） | 0.812 / 0.920 ms | **0.198 / 0.201 ms** | **快 4.10–4.58×（CPU -84–93%）** |
| SOCKS5 建连 + 1B RTT（p50 / p99） | 0.252 / 0.327 ms | **0.196 / 0.268 ms** | **-22.2% / -18.0%** |
| DNS 缓存 / 未命中 QPS（16 并发） | 25.0k / 17.6k | **27.0k / 19.0k** | **+7.8%（CPU -50–71%）** |
| DIRECT TCP 单流（SOCKS5 / HTTP） | 6,463 / 6,364 MiB/s | **6,820 / 6,576 MiB/s** | **+5.5% / +3.3%** |
| DIRECT TCP 64 并发流（共 1 GiB） | 5,132 MiB/s | **6,348 MiB/s** | **+23.7%（CPU -62.0%）** |
| Shadowsocks AES-256-GCM 单流上行 / 下载 | 1,195 / 944 MiB/s | **1,300 / 1,223 MiB/s** | **+8.8% / +29.6%** |
| Shadowsocks AES-256-GCM 16 并发上行 / 下载 | 3,776 / 2,866 MiB/s | **4,303 / 4,179 MiB/s** | **+14.0% / +45.8%（CPU -36–47%）** |
| VMess AES-128-GCM 单流上行 / 下载 | 964 / 1,103 MiB/s | **1,172 / 1,134 MiB/s** | **+21.5% / +2.7%** |
| Trojan TLS 单流上行 / 下载 | 1,199 / 1,211 MiB/s | **1,248 / 1,285 MiB/s** | **+4.1% / +6.1%**（16 流 CPU **-18.2%**） |
| VLESS 明文 TCP 单流上行 / 下载 | 5,862 / 2,443 MiB/s | **5,970 / 2,545 MiB/s** | **+1.9% / +4.2%** |

> 全套压测（1 万条规则、5 次连续热重载、多流 DIRECT/SS/Trojan TLS 与 7,000 次 DNS 查询）中，Mahoro 总 CPU 耗时降低 **51.8%**（1,320 vs 2,740 ms），峰值内存降低 **36.8%**（34.7 vs 54.9 MiB），末期私有脏页降低 **46.3%**（10.4 vs 19.4 MiB），同时默认构建二进制体积缩小 **39.4%**（35.37 vs 58.35 MiB；`low-memory` 精简版为 **29.82 MiB**）。完整数据见[性能基准报告](docs/benchmarks/mihomo.md)。

## 编译和测试

安装稳定版 Rust、C/C++ 编译工具链和 Protocol Buffers 编译器 `protoc`，在项目根目录执行以下命令。

```sh
cargo build --release --locked -p mahoro-cli
cargo test --workspace --locked
```

标准版默认包含用户态 TUN、FakeTCP、WireGuard、EasyTier、MASQUE 和 OpenVPN。精简版关闭默认特性。SSH、Tailscale、ZeroTier 等协议可通过 [Cargo 特性](crates/mahoro-cli/Cargo.toml) 选配，例如 `cargo build --release --locked -p mahoro-cli --features proto-ssh`。控制器在线升级会安装对应平台的发行包，自定义构建请从源码重新编译升级。

`proto-tailscale` 使用[官方 Tailscale Rust SDK](https://github.com/tailscale/tailscale-rs)，由 Mahoro 接管网络拨号和登录。嵌入式客户端在 `mahoro-outbound` 上启用 `embed` 和 `proto-tailscale` 即可，无需在宿主工作区复制 Tailscale 补丁或设置实验环境变量。该出站可访问对端，不会向 Tailnet 开放本机端口，不支持要求启用 Tailnet Lock 的网络。

[测试指南](tests/README.md)介绍了如何验证与 Mihomo 的互通性。[开发指南](AGENTS.md)列出了工作区结构和提交规范。

## 许可

Mahoro 采用 [GPL-3.0-only](LICENSE) 许可证。感谢 [Mihomo](https://github.com/MetaCubeX/mihomo) 和各上游协议项目。各组件沿用其各自的许可声明。
