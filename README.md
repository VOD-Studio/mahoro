# Mahoro

[简体中文](README.zh-CN.md) · [Downloads](https://github.com/VOD-Studio/mahoro/releases/latest) · [Benchmarks](docs/benchmarks/mihomo.md) · [Changelog](CHANGELOG.md)

Mahoro is a Rust proxy kernel for clients that use Mihomo configuration files
and the Mihomo controller API. It combines HTTP and SOCKS listeners, DNS,
rule-based routing and TUN in one executable. The version tracks the
[Mihomo compatibility baseline](https://github.com/MetaCubeX/mihomo/tree/v1.19.35).

## Install

Choose a package from the [v1.19.35 release](https://github.com/VOD-Studio/mahoro/releases/tag/v1.19.35).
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
grep '  mahoro-linux-amd64-v1.19.35.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf mahoro-linux-amd64-v1.19.35.tar.gz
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
| Binary size (stripped / `gzip -9`) | 58.3 / 21.4 MiB | **39.2 / 17.2 MiB** | **-32.7% / -19.7%** (vs matched Go tags: **-21.9%**) |
| Idle memory (`VmRSS`) | 44.6 MiB | **17.6 MiB** | **-60.5%** |
| 10k-rule memory (`VmRSS` / private) | 48.6 / 15.1 MiB | **22.1 / 6.2 MiB** | **-54.6% / -59.2%** |
| Peak memory under load (`VmHWM`) | 58.8 MiB | **42.2 MiB** | **-28.2%** |
| 10k-rule boot / hot reload | 53.1 / 16.8 ms | **27.3 / 16.0 ms** | **1.95× faster / -4.3%** |
| 10k-rule miss connect RTT (p50 / CPU) | 0.776 ms / 240 ms | **0.221 ms / 30 ms** | **3.51× faster / -87.5% CPU** |
| SOCKS5 connect + 1B RTT (p50 / p95) | 0.251 / 0.282 ms | **0.213 / 0.263 ms** | **-15.1% / -6.7%** |
| DNS cached / uncached (16w QPS) | 25.2k / 16.9k | **26.6k / 19.0k** | **+5.8–12.1% QPS (-50–54% CPU)** |
| DIRECT TCP, single stream (SOCKS5 / HTTP) | 6,341 / 6,326 MiB/s | **6,346 / 6,556 MiB/s** | **+0.1% / +3.6%** |
| DIRECT TCP, 64 streams (1 GiB) | 6,909 MiB/s | **7,210 MiB/s** | **+4.4% (-61.2% CPU)** |
| VMess AES-128-GCM, single stream | 959 MiB/s | **1,143 MiB/s** | **+19.2%** |
| Shadowsocks AES-256-GCM, 16 streams (256 MiB) | 3,717 MiB/s | **4,363 MiB/s** | **+17.4% (-46.2% CPU)** |
| Shadowsocks AES-256-GCM, single up / down | 1,225 / 973 MiB/s | **1,293 / 1,199 MiB/s** | **+5.6% / +23.2%** |

> Across the full stress suite (10k rules, hot reload, multi-stream TCP/SS, and
> 7k DNS queries), Mahoro uses **58.2% less total CPU** (640 vs 1,530 ms) and
> **28.2% less peak memory** (42.2 vs 58.8 MiB), while shipping a **32.7%
> smaller** default binary (39.2 vs 58.3 MiB; `low-memory` build is 31.5 MiB).
> See the [full benchmark report](docs/benchmarks/mihomo.md) for details.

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
