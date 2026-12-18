# Mahoro

[English](README.md) · [下载](https://github.com/VOD-Studio/mahoro/releases/latest) · [性能基准](docs/benchmarks/mihomo.md) · [更新记录](CHANGELOG.md)

Mahoro 是用 Rust 编写的代理内核，面向使用 Mihomo 配置文件和控制器 API 的客户端。单个可执行文件提供 HTTP 和 SOCKS 监听、DNS、规则分流及 TUN。版本号与 [Mihomo 兼容基线](https://github.com/MetaCubeX/mihomo/tree/v1.19.35) 对齐。

## 安装

在 [v1.19.35 发布页](https://github.com/VOD-Studio/mahoro/releases/tag/v1.19.35) 下载对应压缩包和 `SHA256SUMS.txt`，先核对 SHA-256 再解压。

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
grep '  mahoro-linux-amd64-v1.19.35.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf mahoro-linux-amd64-v1.19.35.tar.gz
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

## 性能与资源对比

在 Linux x86-64（Ryzen 7 5800，本机回环）上对比同版本 Mihomo `v1.19.34`（`with_gvisor`）与 Mahoro 默认 Release 构建：

| 指标 | Mihomo v1.19.34 | Mahoro v1.19.34 | 对比 |
| --- | ---: | ---: | --- |
| 二进制体积（stripped / `gzip -9`） | 58.3 / 21.4 MiB | **39.2 / 17.2 MiB** | **-32.7% / -19.7%**（对齐 Go tags：**-21.9%**） |
| 空闲内存（`VmRSS`） | 44.6 MiB | **17.6 MiB** | **-60.5%** |
| 1 万条规则内存（`VmRSS` / 私有脏页） | 48.6 / 15.1 MiB | **22.1 / 6.2 MiB** | **-54.6% / -59.2%** |
| 全程压测峰值内存（`VmHWM`） | 58.8 MiB | **42.2 MiB** | **-28.2%** |
| 1 万条规则启动 / 热重载 | 53.1 / 16.8 ms | **27.3 / 16.0 ms** | **快 1.95× / -4.3%** |
| 1 万条规则穿透建连 RTT（p50 / CPU） | 0.776 ms / 240 ms | **0.221 ms / 30 ms** | **快 3.51× / CPU -87.5%** |
| SOCKS5 建连 + 1B RTT（p50 / p95） | 0.251 / 0.282 ms | **0.213 / 0.263 ms** | **-15.1% / -6.7%** |
| DNS 缓存 / 未命中 QPS（16 并发） | 25.2k / 16.9k | **26.6k / 19.0k** | **+5.8–12.1%（CPU -50–54%）** |
| DIRECT TCP 单流（SOCKS5 / HTTP） | 6,341 / 6,326 MiB/s | **6,346 / 6,556 MiB/s** | **+0.1% / +3.6%** |
| DIRECT TCP 64 并发流（共 1 GiB） | 6,909 MiB/s | **7,210 MiB/s** | **+4.4%（CPU -61.2%）** |
| VMess AES-128-GCM 单流 | 959 MiB/s | **1,143 MiB/s** | **+19.2%** |
| Shadowsocks AES-256-GCM 16 并发（256 MiB） | 3,717 MiB/s | **4,363 MiB/s** | **+17.4%（CPU -46.2%）** |
| Shadowsocks AES-256-GCM 单流上行 / 下载 | 1,225 / 973 MiB/s | **1,293 / 1,199 MiB/s** | **+5.6% / +23.2%** |

> 全套压测（1 万条规则、热重载、多流 TCP/SS 与 7,000 次 DNS 查询）中，Mahoro 总 CPU 耗时降低 **58.2%**（640 vs 1,530 ms），峰值内存降低 **28.2%**（42.2 vs 58.8 MiB），同时默认构建二进制体积缩小 **32.7%**（39.2 vs 58.3 MiB；`low-memory` 精简版为 31.5 MiB）。完整数据见[性能基准报告](docs/benchmarks/mihomo.md)。

## 编译和测试

安装稳定版 Rust、C/C++ 编译工具链和 Protocol Buffers 编译器 `protoc`，在项目根目录执行以下命令。

```sh
cargo build --release --locked -p mahoro-cli
cargo test --workspace --locked
```

标准版默认包含用户态 TUN、FakeTCP、WireGuard、EasyTier、MASQUE 和 OpenVPN。精简版关闭默认特性。SSH、Tailscale、ZeroTier 等协议可通过 [Cargo 特性](crates/mahoro-cli/Cargo.toml) 选配，例如 `cargo build --release --locked -p mahoro-cli --features proto-ssh`。控制器在线升级会安装对应平台的发行包，自定义构建请从源码重新编译升级。

[测试指南](tests/README.md)介绍了如何验证与 Mihomo 的互通性。[开发指南](AGENTS.md)列出了工作区结构和提交规范。

## 许可

Mahoro 采用 [GPL-3.0-only](LICENSE) 许可证。感谢 [Mihomo](https://github.com/MetaCubeX/mihomo) 和各上游协议项目。各组件沿用其各自的许可声明。
