# Mahoro

[简体中文](README.zh-CN.md) · [Downloads](https://github.com/VOD-Studio/mahoro/releases/latest) · [Benchmarks](docs/benchmarks/mihomo.md) · [Changelog](CHANGELOG.md)

Mahoro is a Rust proxy kernel for clients that use Mihomo configuration files
and the Mihomo controller API. It combines HTTP and SOCKS listeners, DNS,
rule-based routing and TUN in one executable. The version tracks the
[Mihomo compatibility baseline](https://github.com/MetaCubeX/mihomo/tree/v1.19.34).

## Install

Choose a package from the [v1.19.34 release](https://github.com/VOD-Studio/mahoro/releases/tag/v1.19.34).
Check its SHA-256 against `SHA256SUMS.txt` before extracting it.

| Platform | Archive | Architectures |
| --- | --- | --- |
| Linux (glibc) | `linux-*.tar.gz` without `musl` | amd64, arm64 |
| Linux (musl) | `linux-*-musl-v*.tar.gz` | amd64, arm64 |
| Linux (reduced feature set) | `linux-*-musl-low-memory-*.tar.gz` | armv7 hard-float, riscv64 |
| macOS | `darwin-*.tar.gz` | arm64 (Apple Silicon), amd64 (Intel) |
| Windows | `windows-*.zip` | amd64-v1, arm64 |

All filenames start with `mahoro-`. The standalone `.gz` files are for the
controller updater. Windows users can rename the extracted executable to
`mahoro.exe`. Windows TUN also needs the matching
[Wintun DLL](https://www.wintun.net/) beside the executable.

For example, on x86-64 Linux with glibc, download the archive and checksum file
into the same directory and run the following commands.

```sh
grep '  mahoro-linux-amd64-v1.19.34.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf mahoro-linux-amd64-v1.19.34.tar.gz
./mahoro -v
./mahoro --compat-version
```

## Run

Save this example as `config.yaml` in a new directory alongside the executable.
It accepts HTTP and SOCKS on loopback port 7890 and sends traffic directly to
the destination. To route through a proxy, supply your own proxies and rules.

```yaml
mixed-port: 7890
allow-lan: false
mode: rule
rules:
  - MATCH,DIRECT
```

Validate the configuration, then start Mahoro in the foreground.

```sh
./mahoro -d . -f ./config.yaml -t
./mahoro -d . -f ./config.yaml
```

When switching from Mihomo, use a separate data directory. Mahoro stores its
cache in redb. Keep your original configuration and data for rollback.
Review the [compatibility decisions](docs/architecture/DECISIONS.md) for
differences in error handling, platform support and updates.

## Benchmarks

Measured on Linux x86-64 (Ryzen 7 5800, loopback) against Mihomo `v1.19.34`
(`with_gvisor`) using default release builds.

| Metric | Mihomo v1.19.34 | Mahoro v1.19.34 | Delta |
| --- | ---: | ---: | --- |
| Idle memory (`VmRSS`) | 44.0 MiB | **25.5 MiB** | **-42.1%** |
| 10k-rule memory (`VmRSS` / private) | 47.4 / 14.3 MiB | **29.6 / 6.6 MiB** | **-37.6% / -53.9%** |
| Peak memory under load (`VmHWM`) | 54.5 MiB | **44.1 MiB** | **-19.2%** |
| 10k-rule boot / hot reload | 52.9 / 15.8 ms | **27.3 / 11.9 ms** | **1.9× / 1.3× faster** |
| 10k-rule miss connect RTT (p50 / CPU) | 0.801 ms / 240 ms | **0.226 ms / 40 ms** | **3.5× faster / -83% CPU** |
| SOCKS5 connect + 1B RTT (p50 / p99) | 0.251 / 0.309 ms | **0.208 / 0.275 ms** | **-17.1% / -11.0%** |
| DNS cached / uncached (16w QPS) | 25.3k / 17.8k | **26.6k / 19.2k** | **+5–8% QPS (-43–45% CPU)** |
| DIRECT TCP, single stream (SOCKS5 / HTTP) | 6,455 / 6,554 MiB/s | **6,566 / 6,720 MiB/s** | **+1.7% / +2.5%** |
| DIRECT TCP, 64 streams (1 GiB) | 6,319 MiB/s | **7,466 MiB/s** | **+18.1% (-57.5% CPU)** |
| VMess AES-128-GCM, single stream | 1,052 MiB/s | **1,225 MiB/s** | **+16.4%** |
| Shadowsocks AES-256-GCM, 16 streams (256 MiB) | 3,354 MiB/s | **4,024 MiB/s** | **+20.0% (-53.6% CPU)** |
| Shadowsocks AES-256-GCM, single download | 928 MiB/s | **1,198 MiB/s** | **+29.1%** |
| Binary size (stripped) | **58.3 MiB** | 73.1 MiB | +25.4% |

> Across the full stress suite (10k rules, hot reload, multi-stream TCP/SS, and
> 7k DNS queries), Mahoro uses **60.5% less total CPU** (340 vs 860 ms) and
> **19.2% less peak memory** (44.1 vs 54.5 MiB). Single-stream Shadowsocks
> upload is at parity (1,224 vs 1,245 MiB/s). See the
> [full benchmark report](docs/benchmarks/mihomo.md) for details.

## Build and test

Install stable Rust, a native C/C++ toolchain and the Protocol Buffers compiler
(`protoc`). Run from the project root.

```sh
cargo build --release --locked -p mahoro-cli
cargo test --workspace --locked
```

The standard build includes userspace TUN, FakeTCP, WireGuard, EasyTier,
MASQUE and OpenVPN. The low-memory builds disable default features.
To add SSH, Tailscale or ZeroTier, select the corresponding
[Cargo features](crates/mahoro-cli/Cargo.toml), for example
`cargo build --release --locked -p mahoro-cli --features proto-ssh`.
Rebuild custom variants from source when updating them. The controller
downloads the published build for your platform.

See the [test guide](tests/README.md) for interoperability checks and
[contributor guide](AGENTS.md) for workspace conventions.

## License

Mahoro is licensed under [GPL-3.0-only](LICENSE). Thanks to
[Mihomo](https://github.com/MetaCubeX/mihomo) and the upstream protocol
implementations. Individual components retain their own license notices.
