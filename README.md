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

Measured on Linux x86-64 (Ryzen 7 5800, loopback) against Mihomo `v1.19.35`
(`with_gvisor`) using default release builds.

| Metric | Mihomo v1.19.35 | Mahoro v1.19.35 | Delta |
| --- | ---: | ---: | --- |
| Binary size (stripped / `gzip -9`) | 58.35 / 21.45 MiB | **35.37 / 15.62 MiB** | **-39.4% / -27.2%** (vs matched Go tags: **-29.6%**) |
| Idle memory (`VmRSS`) | 44.0 MiB | **18.9 MiB** | **-57.1%** |
| 10k-rule memory (`VmRSS` / private) | 49.3 / 15.9 MiB | **23.3 / 6.1 MiB** | **-52.7% / -61.9%** |
| Peak stress memory (`VmHWM` / final private) | 54.9 / 19.4 MiB | **34.7 / 10.4 MiB** | **-36.8% / -46.3%** |
| 10k-rule boot / hot reload | 31.9 / 15.8 ms | **17.6 / 13.3 ms** | **1.81× faster / -16.1%** |
| 10k-rule miss connect RTT (IP / domain p50) | 0.812 / 0.920 ms | **0.198 / 0.201 ms** | **4.10–4.58× faster (-84–93% CPU)** |
| SOCKS5 connect + 1B RTT (p50 / p99) | 0.252 / 0.327 ms | **0.196 / 0.268 ms** | **-22.2% / -18.0%** |
| DNS cached / uncached (16w QPS) | 25.0k / 17.6k | **27.0k / 19.0k** | **+7.8% QPS (-50–71% CPU)** |
| DIRECT TCP, single stream (SOCKS5 / HTTP) | 6,463 / 6,364 MiB/s | **6,820 / 6,576 MiB/s** | **+5.5% / +3.3%** |
| DIRECT TCP, 64 streams (1 GiB) | 5,132 MiB/s | **6,348 MiB/s** | **+23.7% (-62.0% CPU)** |
| Shadowsocks AES-256-GCM, single up / down | 1,195 / 944 MiB/s | **1,300 / 1,223 MiB/s** | **+8.8% / +29.6%** |
| Shadowsocks AES-256-GCM, 16 streams up / down | 3,776 / 2,866 MiB/s | **4,303 / 4,179 MiB/s** | **+14.0% / +45.8% (-36–47% CPU)** |
| VMess AES-128-GCM, single up / down | 964 / 1,103 MiB/s | **1,172 / 1,134 MiB/s** | **+21.5% / +2.7%** |
| Trojan TLS, single up / down | 1,199 / 1,211 MiB/s | **1,248 / 1,285 MiB/s** | **+4.1% / +6.1%** (16w CPU **-18.2%**) |
| VLESS plain TCP, single up / down | 5,862 / 2,443 MiB/s | **5,970 / 2,545 MiB/s** | **+1.9% / +4.2%** |

> Across the full stress suite (10k rules, 5× consecutive hot reloads,
> multi-stream DIRECT/SS/Trojan TLS, and 7k DNS queries), Mahoro uses **51.8%
> less total CPU** (1,320 vs 2,740 ms), **36.8% less peak memory** (34.7 vs
> 54.9 MiB), and **46.3% less private dirty memory** (10.4 vs 19.4 MiB), while
> shipping a **39.4% smaller** default binary (35.37 vs 58.35 MiB; `low-memory`
> build is **29.82 MiB**).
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
