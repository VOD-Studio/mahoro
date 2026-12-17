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
| Idle memory (`VmRSS`) | 44.1 MiB | **25.3 MiB** | **-42.5%** |
| 10k-rule memory (`VmRSS` / private) | 47.4 / 14.4 MiB | **27.3 / 5.8 MiB** | **-42.4% / -59.7%** |
| Peak memory under load (`VmHWM`) | 53.6 MiB | **43.1 MiB** | **-19.6%** |
| 10k-rule boot / hot reload | 54.3 / 15.9 ms | **27.3 / 10.4 ms** | **2.0× / 1.5× faster** |
| SOCKS5 connect + 1B RTT (p50 / p99) | 0.243 / 0.303 ms | **0.198 / 0.246 ms** | **-18.5% / -18.8%** |
| DNS cached QPS / CPU per 1k (16w) | 24.9k / 30.0 ms | **26.5k / 14.0 ms** | **+6.2% / -53.3% CPU** |
| DNS uncached QPS / CPU per 1k (16w) | 17.6k / 115.0 ms | **18.9k / 65.0 ms** | **+7.4% / -43.5% CPU** |
| DIRECT TCP, 64 streams (1 GiB) | 6,058 MiB/s | **7,007 MiB/s** | **+15.7% (-34.6% CPU)** |
| Shadowsocks AEAD, 16 streams (256 MiB) | **3,463 MiB/s** | 3,073 MiB/s | -11.3% (-3.4% CPU) |
| Binary size (stripped) | **58.3 MiB** | 72.7 MiB | +24.7% |

> Mihomo leads on single-stream loopback `DIRECT` TCP via Linux `splice(2)`
> (6,538 vs 3,108 MiB/s) and single-stream Shadowsocks AEAD (1,222 vs 862 MiB/s).
> Mahoro leads on memory, CPU efficiency, startup/reload, connection latency,
> DNS and multi-stream `DIRECT` throughput. See the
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
