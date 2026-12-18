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

[测试指南](tests/README.md)介绍了如何验证与 Mihomo 的互通性。[开发指南](AGENTS.md)列出了工作区结构和提交规范。

## 许可

Mahoro 采用 [GPL-3.0-only](LICENSE) 许可证。感谢 [Mihomo](https://github.com/MetaCubeX/mihomo) 和各上游协议项目。各组件沿用其各自的许可声明。
