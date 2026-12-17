# Mahoro

[简体中文](README.zh-CN.md) · [Downloads](https://github.com/VOD-Studio/mahoro/releases/latest) · [Changelog](CHANGELOG.md)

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
