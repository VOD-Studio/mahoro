# Mahoro Benchmark Report (Mahoro Release vs Pinned Go Mihomo)

These are historical measurements of the builds below. See the [benchmark guide](../../tests/README.md#performance-benchmarks) for current workloads, regression thresholds and reproducible comparisons.

Measured on Linux x86_64 (AMD Ryzen 7 5800 8C/16T, kernel 7.3.6) via [benchmark-vs-mihomo.py](../../tests/parity/benchmark-vs-mihomo.py) and an extended 10k-rule / multi-stream stress run comparing:
- **Pinned Go Mihomo**: `reference/mihomo` (`v1.19.35` @ `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0`, Go `1.27.5`, `CGO_ENABLED=0`, `-tags with_gvisor -trimpath -ldflags '-w -s -buildid='`)
- **Mahoro Release**: `cargo build --release --locked -p mahoro-cli` (`v1.19.35` @ `71e9d19`, `rustc 1.100.1`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`, tiered `opt-level = 3` hot crates + `s` handshake crates + `z` cold crates)

## 1. Binary Size

| Build | Raw (MiB) | `gzip -9` (MiB) | Notes |
| --- | ---: | ---: | --- |
| Pinned Go Mihomo (`with_gvisor`) | 58.35 | 21.45 | Default release Go binary (includes Tailscale/ZeroTier) |
| Go Mihomo (`with_gvisor,no_tailscale,no_zerotier`) | 50.27 | 18.41 | Feature-matched Go build (`-trimpath -ldflags '-w -s -buildid='`) |
| **Mahoro Release (default features)** | **35.37** | **15.62** | **-39.4% vs `with_gvisor` / -29.6% vs feature-matched Go** (`gzip -9`: **-27.2% / -15.2%**); includes `tun-userspace`, FakeTCP, WireGuard, EasyTier, MASQUE, OpenVPN |
| **Mahoro Release (`--no-default-features --features low-memory`)** | **29.82** | **13.21** | Sub-30 MiB trimmed low-memory build without optional heavy VPNs |

## 2. CLI Cold Start & Memory Footprint

| Metric | Pinned Go Mihomo | Mahoro Release | Delta |
| --- | ---: | ---: | --- |
| `-v` version banner (p50 / p95) | 5.18 / 5.72 ms | **1.37 / 1.45 ms** | **3.78× faster** |
| `-t` config test, 100 rules + 10 proxies (p50 / p95) | 6.15 / 6.39 ms | **2.72 / 2.92 ms** | **2.26× faster** |
| Daemon boot to controller ready (25 ms poll) | 26.18 ms | **25.90 ms** | Parity (~1.1% faster) |
| Idle `VmRSS` | 44.00 MiB | **18.88 MiB** | **-57.1% RSS** |
| Post-load `VmRSS` (after TCP + DNS workload) | 44.88 MiB | **24.60 MiB** | **-45.2% RSS** |

## 3. Single-Stream Data Plane, Latency & DNS (Loopback)

All proxy-outbound tests connect both clients to the same pinned Go Mihomo v1.19.35 inbound listener on `127.0.0.1` for an apples-to-apples client comparison.

| Workload | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| SOCKS5 connect + 1-byte RTT (p50 / p95 / p99) | 0.252 / 0.292 / 0.327 ms | **0.196 / 0.236 / 0.268 ms** | **-22.2% p50 / -18.0% p99** |
| DNS cached Hosts (8 workers, 2,000 queries) | 23,856 QPS (p50 0.275 / p99 0.616 ms) | **27,860 QPS (p50 0.239 / p99 0.465 ms)** | **+16.8% QPS / -24.5% p99** |
| DNS uncached UDP forward (8 workers, 600 queries) | 17,670 QPS (p50 0.402 / p99 2.266 ms) | **19,316 QPS (p50 0.368 / p99 2.134 ms)** | **+9.3% QPS / -8.5% p50** |
| SOCKS5 DIRECT TCP upload (64 MiB × 3) | 6,463.3 MiB/s | **6,819.8 MiB/s** | **+5.5%** (Linux `splice(2)` zero-copy) |
| HTTP CONNECT DIRECT TCP upload (64 MiB × 3) | 6,364.0 MiB/s | **6,575.6 MiB/s** | **+3.3%** (Linux `splice(2)` zero-copy) |
| DIRECT TCP upload / download (extended, 64 MiB × 3) | 5,784.6 / 6,144.1 MiB/s | **6,534.2 / 6,659.1 MiB/s** | **+13.0% / +8.4%** (Linux `splice(2)`) |
| Shadowsocks AES-256-GCM upload (32 MiB × 3) | 1,195.3 MiB/s | **1,300.1 MiB/s** | **+8.8%** (`ring::aead` + batched in-place framing) |
| Shadowsocks AES-256-GCM download (32 MiB × 3) | 943.6 MiB/s | **1,222.9 MiB/s** | **+29.6%** (64 KiB cursor read + in-place `ring::aead`) |
| VMess AES-128-GCM upload / download (32 MiB × 3) | 963.9 / 1,103.4 MiB/s | **1,171.5 / 1,133.7 MiB/s** | **+21.5% / +2.7%** (`ring::aead` + batched framing) |
| Trojan TLS upload / download (32 MiB × 3) | 1,199.1 / 1,210.9 MiB/s | **1,247.8 / 1,285.0 MiB/s** | **+4.1% / +6.1%** (`writev` + cached `ClientConfig` + TLS 1.3 AES-128-GCM) |
| VLESS plain TCP upload / download (32 MiB × 3) | 5,861.6 / 2,443.0 MiB/s | **5,970.1 / 2,545.0 MiB/s** | **+1.9% / +4.2%** (bidirectional `splice(2)` with response header prelude) |

## 4. 10,000 Rules, Multi-Stream Concurrency & Resource Efficiency

Tested with a 10,000-rule set (5,000 `DOMAIN-SUFFIX`, 3,000 `DOMAIN`, 2,000 `IP-CIDR,no-resolve`, `MATCH`), 5× consecutive hot reloads via `PUT /configs`, concurrent multi-stream transfers, and 16-worker DNS stress. CPU time is measured from `/proc/<pid>/stat` (`utime + stime`), memory from `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`.

| Workload / Resource | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| `-t` validation (10k rules, p50) | 18.55 ms | **15.29 ms** | **1.21× faster (-17.6%)** |
| Daemon boot ready (10k rules, 2 ms poll) | 31.93 ms | **17.62 ms** | **1.81× faster (-44.8%)** |
| Hot reload `PUT /configs` (10k rules, 5× median) | 15.84 ms | **13.29 ms** | **1.19× faster (-16.1%)** |
| 10k-rule idle `VmRSS` / `Private_Dirty` | 49.30 / 15.94 MiB | **23.33 / 6.07 MiB** | **-52.7% RSS / -61.9% private** |
| Post-reload (1×) `VmRSS` / `Private_Dirty` | 51.77 / 14.07 MiB | **27.88 / 10.37 MiB** | **-46.1% RSS / -26.3% private** |
| Post-reload (5× consecutive) `VmRSS` / `Private_Dirty` | 52.25 / 18.64 MiB | **29.98 / 12.10 MiB** | **-42.6% RSS / -35.1% private** (30× reloads flat at `29.53 / 12.41 MiB`) |
| 300× 10k-rule IP fallthrough connect RTT (p50 / p99) | 0.812 / 0.971 ms (250 ms CPU) | **0.198 / 0.251 ms (40 ms CPU)** | **4.10× faster / -84.0% CPU** |
| 300× 10k-rule domain fallthrough connect RTT (p50 / p99) | 0.920 / 1.171 ms (280 ms CPU) | **0.201 / 0.244 ms (20 ms CPU)** | **4.58× faster / -92.9% CPU** |
| DIRECT TCP, 64 streams × 16 MiB (1 GiB) | 5,131.8 MiB/s (56.6 ms CPU/100 MiB) | **6,347.9 MiB/s (21.5 ms CPU/100 MiB)** | **+23.7% throughput / -62.0% CPU** |
| Shadowsocks AEAD upload, 16 streams × 16 MiB (256 MiB) | 3,775.5 MiB/s (97.7 ms CPU/100 MiB) | **4,303.3 MiB/s (62.5 ms CPU/100 MiB)** | **+14.0% throughput / -36.0% CPU** |
| Shadowsocks AEAD download, 16 streams × 16 MiB (256 MiB) | 2,866.0 MiB/s (125.0 ms CPU/100 MiB) | **4,179.2 MiB/s (66.4 ms CPU/100 MiB)** | **+45.8% throughput / -46.9% CPU** |
| Trojan TLS upload, 16 streams × 16 MiB (256 MiB) | **4,216.2 MiB/s** (85.9 ms CPU/100 MiB) | 4,080.7 MiB/s (**70.3 ms CPU/100 MiB**) | Parity throughput / **-18.2% CPU** |
| DNS cached, 16 workers × 5,000 queries | 25,038 QPS (28.0 ms CPU/1k) | **26,984 QPS (8.0 ms CPU/1k)** | **+7.8% QPS / -71.4% CPU / -12.0% p99** |
| DNS uncached, 16 workers × 2,000 queries | 17,611 QPS (110.0 ms CPU/1k) | **18,986 QPS (55.0 ms CPU/1k)** | **+7.8% QPS / -50.0% CPU / -27.6% p99** |
| Full-stress peak `VmHWM` / final `Private_Dirty` | 54.94 / 19.42 MiB | **34.71 / 10.43 MiB** | **-36.8% peak RSS / -46.3% private** |
| Peak OS threads / total daemon CPU time | 22 threads / 2,740 ms | **17 threads / 1,320 ms** | Fixed Tokio worker pool, **-51.8% total CPU** |

## 5. Architecture Notes

- **Order-preserving O(1) rule index** (`mahoro-rules`): `DOMAIN`, `DOMAIN-SUFFIX`, and `no-resolve` `IP-CIDR`/`SRC-IP-CIDR` rules are compiled into hash/radix indexes while preserving exact rule priority and `GET /rules` hit/miss counters via O(1) lazy suffix accumulation.
- **Linux `splice(2)` zero-copy relay** (`mahoro-net`, `mahoro-core`, `mahoro-outbound`): `DIRECT`, plain `SOCKS5`, unbuffered plain `HTTP CONNECT`, and plain TCP `VLESS` connections unwrap raw `TcpStream` across inbounds and outbounds and splice directly between kernel socket buffers using pooled non-blocking pipes (plain VLESS strips the 2-byte + optional addons response header via a download prelude before entering zero-copy splicing). Non-TCP streams use a single-task lock-free bidirectional relay with lazy flushing.
- **Hardware-accelerated AEAD & vectored TLS** (`mahoro-transport`, `mahoro-tls`, `mahoro-net`): Shadowsocks and VMess use `ring::aead` in-place framing with chunk-aligned batched writes and 64 KiB cursor reads. `TcpConnection`, `ShapedStream`, and `RecordTlsStream` forward vectored `writev(2)` writes; `TlsClient::cached` reuses `ClientConfig` and TLS 1.3 session resumption with a 128 KiB TLS write buffer limit and `TLS_AES_128_GCM_SHA256` default preference (matching Go `crypto/tls`).
- **Low-overhead UDP DNS dispatch** (`mahoro-dns`): Direct Hosts queries answer inline without spawning tasks or copying packet buffers, while uncached upstream queries send replies directly in parallel from worker tasks.
- **Compact binary & bounded Linux glibc arenas** (`mahoro-cli`, `Cargo.toml`): Type-erased inbound/transport/DNS carriers, runtime-dispatched RFC 9180 ECH HPKE, unified `quinn-jls` QUIC/HTTP3 stack, decompression-only Brotli in `shaped-rustls`, and tiered `fat` LTO (`opt-level = 3` for hot data-plane crates, `"s"` for handshake/setup crates, `"z"` workspace default for cold crates) reduce the stripped release binary to **35.37 MiB** (`29.82 MiB` for `low-memory`). On Linux glibc, `mallopt(M_ARENA_MAX, 2)` at startup (when `MALLOC_ARENA_MAX` is unset) and `malloc_trim(0)` after config reloads keep peak stress memory at `34.71 MiB` (`10.43 MiB` `Private_Dirty`) with zero RSS creep across 30+ consecutive 10k-rule reloads.
