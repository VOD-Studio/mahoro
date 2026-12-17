# Mahoro Benchmark Report (Mahoro Release vs Pinned Go Mihomo)

Measured on Linux x86_64 (AMD Ryzen 7 5800 8C/16T, kernel 7.3.6) via [benchmark-vs-mihomo.py](../../tests/parity/benchmark-vs-mihomo.py) and an extended 10k-rule / multi-stream stress run comparing:
- **Pinned Go Mihomo**: `reference/mihomo/bin/mihomo` (`v1.19.34` @ `0455d0d28c4526937380505153e65a843d8612e8`, Go `1.27.4`, `CGO_ENABLED=0`, `-tags with_gvisor`)
- **Mahoro Release**: `cargo build --release --locked -p mahoro-cli` (`v1.19.34`, `rustc 1.100.1`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`)

## 1. Binary Size

| Build | Size (MiB) | Notes |
| --- | ---: | --- |
| Pinned Go Mihomo (`with_gvisor`) | **58.29** | Baseline Go binary |
| Mahoro Release (default features) | 73.10 | Includes `tun-userspace`, FakeTCP, WireGuard, EasyTier, MASQUE, OpenVPN |
| Mahoro Release (`--no-default-features --features low-memory`) | 62.03 | Trimmed low-memory build without optional heavy VPNs (previously measured baseline) |

## 2. CLI Cold Start & Memory Footprint

| Metric | Pinned Go Mihomo | Mahoro Release | Delta |
| --- | ---: | ---: | --- |
| `-v` version banner (p50 / p95) | 5.56 / 6.00 ms | **1.81 / 2.11 ms** | **3.07× faster** |
| `-t` config test, 100 rules + 10 proxies (p50 / p95) | 6.45 / 6.59 ms | **3.20 / 3.27 ms** | **2.02× faster** |
| Daemon boot to controller ready | 26.14 ms | **25.97 ms** | Parity (~0.7% faster) |
| Idle `VmRSS` | 43.98 MiB | **25.45 MiB** | **-42.1% RSS** |
| Post-load `VmRSS` (after TCP + DNS workload) | 45.16 MiB | **34.27 MiB** | **-24.1% RSS** |

## 3. Single-Stream Data Plane, Latency & DNS (Loopback)

All encrypted-outbound tests connect both clients to the same pinned Go Mihomo inbound listener on `127.0.0.1` for an apples-to-apples client comparison.

| Workload | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| SOCKS5 connect + 1-byte RTT (p50 / p95 / p99) | 0.251 / 0.290 / 0.309 ms | **0.208 / 0.241 / 0.275 ms** | **-17.1% p50 / -11.0% p99** |
| DNS cached Hosts (8 workers, 2,000 queries) | 25,643 QPS (p50 0.259 / p99 0.541 ms) | **26,785 QPS (p50 0.248 / p99 0.497 ms)** | **+4.5% QPS / -8.1% p99** |
| DNS uncached UDP forward (8 workers, 600 queries) | 17,692 QPS (p50 0.396 / p99 2.119 ms) | **19,267 QPS (p50 0.366 / p99 2.215 ms)** | **+8.9% QPS / -7.6% p50** |
| SOCKS5 DIRECT TCP throughput (64 MiB × 3) | 6,454.6 MiB/s | **6,566.3 MiB/s** | **+1.7%** (Linux `splice(2)` zero-copy) |
| HTTP CONNECT DIRECT TCP throughput (64 MiB × 3) | 6,554.1 MiB/s | **6,719.8 MiB/s** | **+2.5%** (Linux `splice(2)` zero-copy) |
| VMess AES-128-GCM TCP throughput (32 MiB × 3) | 1,052.0 MiB/s | **1,225.0 MiB/s** | **+16.4%** (`ring::aead` + batched in-place framing) |
| Shadowsocks AES-256-GCM upload (32 MiB × 3) | **1,244.8 MiB/s** | 1,224.3 MiB/s | 98.4% parity (server-side Go decode bound) |
| Shadowsocks AES-256-GCM download (32 MiB × 3) | 927.8 MiB/s | **1,197.7 MiB/s** | **+29.1%** (64 KiB cursor read + in-place `ring::aead`) |

## 4. 10,000 Rules, Multi-Stream Concurrency & Resource Efficiency

Tested with a 10,000-rule set (5,000 `DOMAIN-SUFFIX`, 3,000 `DOMAIN`, 2,000 `IP-CIDR`, `MATCH`), hot reload via `PUT /configs`, concurrent multi-stream transfers, and 16-worker DNS stress. CPU time is measured from `/proc/<pid>/stat` (`utime + stime`), memory from `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`.

| Workload / Resource | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| `-t` validation (10k rules, p50) | 18.45 ms | **11.29 ms** | **1.63× faster** |
| Daemon boot ready (10k rules) | 52.90 ms | **27.27 ms** | **1.94× faster** |
| Hot reload `PUT /configs` (10k rules) | 15.80 ms | **11.89 ms** | **1.33× faster** |
| 10k-rule idle `VmRSS` / `Private_Dirty` | 47.41 / 14.31 MiB | **29.59 / 6.59 MiB** | **-37.6% RSS / -53.9% private** |
| Post-reload `VmRSS` (`VmHWM`) | 48.52 (51.69) MiB | **36.59 (36.59) MiB** | **-29.2% peak RSS** |
| 300× 10k-rule fallthrough connect RTT (p50 / p99) | 0.801 / 0.961 ms | **0.226 / 0.277 ms** | **3.54× faster / -83.3% CPU** (40 vs 240 ms) |
| DIRECT TCP, 64 streams × 16 MiB (1 GiB) | 6,319.2 MiB/s (45.9 ms CPU/100 MiB) | **7,466.0 MiB/s (19.5 ms CPU/100 MiB)** | **+18.1% throughput / -57.5% CPU / -38.7% peak RSS / -69.0% private** |
| Shadowsocks AEAD, 16 streams × 16 MiB (256 MiB) | 3,354.1 MiB/s (109.4 ms CPU/100 MiB) | **4,024.4 MiB/s (50.8 ms CPU/100 MiB)** | **+20.0% throughput / -53.6% CPU / -28.5% peak RSS / -42.5% private** |
| DNS cached, 16 workers × 5,000 queries | 25,282 QPS (28.0 ms CPU/1k) | **26,588 QPS (16.0 ms CPU/1k)** | **+5.2% QPS / -42.9% CPU** |
| DNS uncached, 16 workers × 2,000 queries | 17,819 QPS (110.0 ms CPU/1k) | **19,171 QPS (60.0 ms CPU/1k)** | **+7.6% QPS / -45.5% CPU** |
| Full-stress peak `VmHWM` / `Private_Dirty` | 54.53 / 20.13 MiB | **44.06 / 16.99 MiB** | **-19.2% peak RSS / -15.6% private** |
| Peak OS threads / total daemon CPU time | 21 threads / 860 ms | **17 threads / 340 ms** | Fixed Tokio worker pool, **-60.5% total CPU** |

## 5. Architecture Notes

- **Order-preserving O(1) rule index** (`mahoro-rules`): `DOMAIN`, `DOMAIN-SUFFIX`, and `no-resolve` `IP-CIDR`/`SRC-IP-CIDR` rules are compiled into hash/radix indexes while preserving exact rule priority and `GET /rules` hit/miss counters via O(1) lazy suffix accumulation.
- **Linux `splice(2)` zero-copy relay** (`mahoro-net`, `mahoro-core`): `DIRECT` TCP↔TCP connections unwrap raw `TcpStream` across Mixed/SOCKS/HTTP CONNECT inbounds and `DirectStream` outbounds and splice directly between kernel socket buffers using pooled non-blocking pipes. Non-TCP streams use a single-task lock-free bidirectional relay with lazy flushing.
- **Hardware-accelerated AEAD framing** (`mahoro-transport`): Shadowsocks (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) and VMess (`AES-128-GCM`, `ChaCha20-Poly1305`) use `ring::aead` in-place encryption/decryption with chunk-aligned batched writes and 64 KiB cursor reads.
