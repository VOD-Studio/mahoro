# Mahoro Benchmark Report (Mahoro Release vs Pinned Go Mihomo)

Measured on Linux x86_64 (AMD Ryzen 7 5800 8C/16T, kernel 7.3.6) via [benchmark-vs-mihomo.py](../../tests/parity/benchmark-vs-mihomo.py) and an extended 10k-rule / multi-stream stress run comparing:
- **Pinned Go Mihomo**: `reference/mihomo/bin/mihomo` (`v1.19.34` @ `0455d0d28c4526937380505153e65a843d8612e8`, Go `1.27.4`, `CGO_ENABLED=0`, `-tags with_gvisor`)
- **Mahoro Release**: `cargo build --release --locked -p mahoro-cli` (`v1.19.34`, `rustc 1.100.1`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`, tiered `opt-level = 3` hot crates + `s`/`z` cold crates)

## 1. Binary Size

| Build | Raw (MiB) | `gzip -9` (MiB) | Notes |
| --- | ---: | ---: | --- |
| Pinned Go Mihomo (`with_gvisor`) | 58.29 | 21.43 | Default Go binary (includes Tailscale/ZeroTier) |
| Go Mihomo (`with_gvisor,no_tailscale,no_zerotier`) | 50.24 | 18.40 | Feature-matched Go build (`-trimpath -ldflags '-w -s -buildid='`) |
| **Mahoro Release (default features)** | **39.23** | **17.20** | **-32.7% vs `with_gvisor` / -21.9% vs feature-matched Go**; includes `tun-userspace`, FakeTCP, WireGuard, EasyTier, MASQUE, OpenVPN |
| **Mahoro Release (`--no-default-features --features low-memory`)** | **31.51** | **13.92** | Trimmed low-memory build without optional heavy VPNs |

## 2. CLI Cold Start & Memory Footprint

| Metric | Pinned Go Mihomo | Mahoro Release | Delta |
| --- | ---: | ---: | --- |
| `-v` version banner (p50 / p95) | 5.60 / 6.06 ms | **1.31 / 1.45 ms** | **4.27× faster** |
| `-t` config test, 100 rules + 10 proxies (p50 / p95) | 6.47 / 6.73 ms | **2.76 / 2.98 ms** | **2.34× faster** |
| Daemon boot to controller ready | 26.18 ms | **25.88 ms** | Parity (~1.1% faster) |
| Idle `VmRSS` | 44.61 MiB | **17.61 MiB** | **-60.5% RSS** |
| Post-load `VmRSS` (after TCP + DNS workload) | 45.68 MiB | **23.31 MiB** | **-49.0% RSS** |

## 3. Single-Stream Data Plane, Latency & DNS (Loopback)

All encrypted-outbound tests connect both clients to the same pinned Go Mihomo inbound listener on `127.0.0.1` for an apples-to-apples client comparison.

| Workload | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| SOCKS5 connect + 1-byte RTT (p50 / p95 / p99) | 0.251 / 0.282 / 0.304 ms | **0.213 / 0.263 / 0.310 ms** | **-15.1% p50 / -6.7% p95** |
| DNS cached Hosts (8 workers, 2,000 queries) | 25,618 QPS (p50 0.259 / p99 0.545 ms) | **27,321 QPS (p50 0.242 / p99 0.498 ms)** | **+6.6% QPS / -8.6% p99** |
| DNS uncached UDP forward (8 workers, 600 queries) | 17,959 QPS (p50 0.393 / p99 2.237 ms) | **19,151 QPS (p50 0.371 / p99 2.190 ms)** | **+6.6% QPS / -5.6% p50** |
| SOCKS5 DIRECT TCP throughput (64 MiB × 3) | 6,341.1 MiB/s | **6,346.1 MiB/s** | **+0.1%** (Linux `splice(2)` zero-copy) |
| HTTP CONNECT DIRECT TCP throughput (64 MiB × 3) | 6,325.8 MiB/s | **6,556.2 MiB/s** | **+3.6%** (Linux `splice(2)` zero-copy) |
| VMess AES-128-GCM TCP throughput (32 MiB × 3) | 959.2 MiB/s | **1,143.0 MiB/s** | **+19.2%** (`ring::aead` + batched in-place framing) |
| Shadowsocks AES-256-GCM upload (32 MiB × 3) | 1,224.5 MiB/s | **1,293.0 MiB/s** | **+5.6%** (`ring::aead` + batched in-place framing) |
| Shadowsocks AES-256-GCM download (32 MiB × 3) | 973.3 MiB/s | **1,199.4 MiB/s** | **+23.2%** (64 KiB cursor read + in-place `ring::aead`) |

## 4. 10,000 Rules, Multi-Stream Concurrency & Resource Efficiency

Tested with a 10,000-rule set (5,000 `DOMAIN-SUFFIX`, 3,000 `DOMAIN`, 2,000 `IP-CIDR`, `MATCH`), hot reload via `PUT /configs`, concurrent multi-stream transfers, and 16-worker DNS stress. CPU time is measured from `/proc/<pid>/stat` (`utime + stime`), memory from `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`.

| Workload / Resource | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| `-t` validation (10k rules, p50) | 20.90 ms | **14.95 ms** | **1.40× faster** |
| Daemon boot ready (10k rules) | 53.13 ms | **27.28 ms** | **1.95× faster** |
| Hot reload `PUT /configs` (10k rules) | 16.75 ms | **16.03 ms** | **1.04× faster (-4.3%)** |
| 10k-rule idle `VmRSS` / `Private_Dirty` | 48.57 / 15.09 MiB | **22.05 / 6.15 MiB** | **-54.6% RSS / -59.2% private** |
| Post-reload `VmRSS` (`VmHWM`) | 51.91 (51.91) MiB | **27.41 (27.41) MiB** | **-47.2% peak RSS** |
| 300× 10k-rule fallthrough connect RTT (p50 / p99) | 0.776 / 1.012 ms | **0.221 / 0.298 ms** | **3.51× faster / -87.5% CPU** (30 vs 240 ms) |
| DIRECT TCP, 64 streams × 16 MiB (1 GiB) | 6,909.1 MiB/s (47.9 ms CPU/100 MiB) | **7,209.7 MiB/s (18.6 ms CPU/100 MiB)** | **+4.4% throughput / -61.2% CPU / -42.5% peak RSS / -29.4% private** |
| Shadowsocks AEAD, 16 streams × 16 MiB (256 MiB) | 3,716.5 MiB/s (101.6 ms CPU/100 MiB) | **4,362.8 MiB/s (54.7 ms CPU/100 MiB)** | **+17.4% throughput / -46.2% CPU / -28.5% peak RSS** |
| DNS cached, 16 workers × 5,000 queries | 25,167 QPS (28.0 ms CPU/1k) | **26,623 QPS (14.0 ms CPU/1k)** | **+5.8% QPS / -50.0% CPU** |
| DNS uncached, 16 workers × 2,000 queries | 16,941 QPS (120.0 ms CPU/1k) | **18,986 QPS (55.0 ms CPU/1k)** | **+12.1% QPS / -54.2% CPU** |
| Full-stress peak `VmHWM` / `Private_Dirty` | 58.77 / 24.12 MiB | **42.21 / 23.82 MiB** | **-28.2% peak RSS / -1.2% private** |
| Peak OS threads / total daemon CPU time | 22 threads / 1,530 ms | **17 threads / 640 ms** | Fixed Tokio worker pool, **-58.2% total CPU** |

## 5. Architecture Notes

- **Order-preserving O(1) rule index** (`mahoro-rules`): `DOMAIN`, `DOMAIN-SUFFIX`, and `no-resolve` `IP-CIDR`/`SRC-IP-CIDR` rules are compiled into hash/radix indexes while preserving exact rule priority and `GET /rules` hit/miss counters via O(1) lazy suffix accumulation.
- **Linux `splice(2)` zero-copy relay** (`mahoro-net`, `mahoro-core`): `DIRECT` TCP↔TCP connections unwrap raw `TcpStream` across Mixed/SOCKS/HTTP CONNECT inbounds and `DirectStream` outbounds and splice directly between kernel socket buffers using pooled non-blocking pipes. Non-TCP streams use a single-task lock-free bidirectional relay with lazy flushing.
- **Hardware-accelerated AEAD framing** (`mahoro-transport`): Shadowsocks (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) and VMess (`AES-128-GCM`, `ChaCha20-Poly1305`) use `ring::aead` in-place encryption/decryption with chunk-aligned batched writes and 64 KiB cursor reads.
- **Compact binary & low code-page footprint**: Type-erased inbound/transport/DNS carriers (preserving zero-allocation raw `TcpStream` splice paths), runtime-dispatched RFC 9180 ECH HPKE, unified `quinn-jls` QUIC/HTTP3 stack, decompression-only Brotli in `shaped-rustls`, and tiered `fat` LTO (`opt-level = 3` for hot data-plane crates, `s`/`z` for cold control/config/archive crates) cut the stripped release binary from 73.10 MiB to 39.23 MiB and idle `VmRSS` below 18 MiB.
