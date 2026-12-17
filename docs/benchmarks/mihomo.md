# Mahoro Benchmark Report (Mahoro Release vs Pinned Go Mihomo)

Measured on Linux x86_64 (AMD Ryzen 7 5800 8C/16T, kernel 7.3.6) via [benchmark-vs-mihomo.py](../../tests/parity/benchmark-vs-mihomo.py) and an extended 10k-rule / multi-stream stress run comparing:
- **Pinned Go Mihomo**: `reference/mihomo/bin/mihomo` (`v1.19.34` @ `0455d0d28c4526937380505153e65a843d8612e8`, Go `1.27.4`, `CGO_ENABLED=0`, `-tags with_gvisor`)
- **Mahoro Release**: `cargo build --release --locked -p mahoro-cli` (`v1.19.34`, `rustc 1.100.1`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`)

## 1. Binary Size

| Build | Size (MiB) | Notes |
| --- | ---: | --- |
| Pinned Go Mihomo (`with_gvisor`) | **58.29** | Baseline Go binary |
| Mahoro Release (default features) | 72.71 | Includes `tun-userspace`, FakeTCP, WireGuard, EasyTier, MASQUE, OpenVPN |
| Mahoro Release (`--no-default-features --features low-memory`) | 62.03 | Trimmed low-memory build without optional heavy VPNs (previously measured baseline) |

## 2. CLI Cold Start & Memory Footprint

| Metric | Pinned Go Mihomo | Mahoro Release | Delta |
| --- | ---: | ---: | --- |
| `-v` version banner (p50 / p95) | 5.63 / 5.90 ms | **1.78 / 1.90 ms** | **3.16× faster** |
| `-t` config test, 100 rules + 10 proxies (p50 / p95) | 6.37 / 6.64 ms | **2.95 / 3.22 ms** | **2.16× faster** |
| Daemon boot to controller ready | 26.15 ms | **25.96 ms** | Parity (~0.7% faster) |
| Idle `VmRSS` | 44.10 MiB | **25.34 MiB** | **-42.5% RSS** |
| Post-load `VmRSS` (after TCP + DNS workload) | 45.59 MiB | **33.64 MiB** | **-26.2% RSS** |

## 3. Single-Stream Data Plane, Latency & DNS (Loopback)

All encrypted-outbound tests connect both clients to the same pinned Go Mihomo inbound listener on `127.0.0.1` for an apples-to-apples client comparison.

| Workload | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| SOCKS5 connect + 1-byte RTT (p50 / p95 / p99) | 0.243 / 0.284 / 0.303 ms | **0.198 / 0.224 / 0.246 ms** | **-18.5% p50 / -18.8% p99** |
| DNS cached Hosts (8 workers, 2,000 queries) | 25,187 QPS (p50 0.263 / p99 0.535 ms) | **26,924 QPS (p50 0.249 / p99 0.508 ms)** | **+6.9% QPS / -5.0% p99** |
| DNS uncached UDP forward (8 workers, 600 queries) | 17,607 QPS (p50 0.400 / p99 2.221 ms) | **19,287 QPS (p50 0.369 / p99 0.655 ms)** | **+9.5% QPS / -70.5% p99** |
| VMess AES-128-GCM TCP throughput (32 MiB × 3) | **997.8 MiB/s** | 971.4 MiB/s | 97.4% parity |
| Shadowsocks AES-256-GCM TCP throughput (32 MiB × 3) | **1,222.4 MiB/s** | 861.6 MiB/s | 70.5% (room to optimize AEAD framing/buffer copies) |
| SOCKS5 DIRECT TCP throughput (64 MiB × 3) | **6,538.1 MiB/s** | 3,108.1 MiB/s | Go uses Linux `splice(2)` zero-copy for TCP↔TCP; Mahoro uses userspace copy (~25 Gbps) |
| HTTP CONNECT DIRECT TCP throughput (64 MiB × 3) | **6,501.3 MiB/s** | 3,424.4 MiB/s | Same Linux `splice(2)` vs userspace copy distinction (~27 Gbps) |

## 4. 10,000 Rules, Multi-Stream Concurrency & Resource Efficiency

Tested with a 10,000-rule set (5,000 `DOMAIN-SUFFIX`, 3,000 `DOMAIN`, 2,000 `IP-CIDR`, `MATCH`), hot reload via `PUT /configs`, concurrent multi-stream transfers, and 16-worker DNS stress. CPU time is measured from `/proc/<pid>/stat` (`utime + stime`), memory from `/proc/<pid>/status` and `/proc/<pid>/smaps_rollup`.

| Workload / Resource | Pinned Go Mihomo | Mahoro Release | Comparison |
| --- | ---: | ---: | --- |
| `-t` validation (10k rules, p50) | 18.16 ms | **10.78 ms** | **1.68× faster** |
| Daemon boot ready (10k rules) | 54.26 ms | **27.33 ms** | **1.99× faster** |
| Hot reload `PUT /configs` (10k rules) | 15.87 ms | **10.35 ms** | **1.53× faster** |
| 10k-rule idle `VmRSS` / `Private_Dirty` | 47.39 / 14.36 MiB | **27.32 / 5.79 MiB** | **-42.4% RSS / -59.7% private** |
| Post-reload `VmRSS` (`VmHWM`) | 47.46 (51.63) MiB | **34.25 (34.25) MiB** | **-33.7% peak RSS** |
| 300× 10k-rule fallthrough connect RTT (p50 / p95 / p99) | 0.788 / 0.935 / 0.955 ms | **0.797 / 0.868 / 0.951 ms** | Parity latency, **-16.7% CPU** (200 vs 240 ms) |
| DIRECT TCP, 64 streams × 16 MiB (1 GiB) | 6,058.1 MiB/s (50.8 ms CPU/100 MiB) | **7,007.1 MiB/s (33.2 ms CPU/100 MiB)** | **+15.7% throughput / -34.6% CPU / -33.2% peak RSS** |
| Shadowsocks AEAD, 16 streams × 16 MiB (256 MiB) | **3,462.9 MiB/s** (113.3 ms CPU/100 MiB) | 3,073.0 MiB/s (**109.4 ms CPU/100 MiB**) | 88.7% throughput / **-3.4% CPU / -28.4% peak RSS** |
| DNS cached, 16 workers × 5,000 queries | 24,917 QPS (30.0 ms CPU/1k) | **26,451 QPS (14.0 ms CPU/1k)** | **+6.2% QPS / -53.3% CPU** |
| DNS uncached, 16 workers × 2,000 queries | 17,624 QPS (115.0 ms CPU/1k) | **18,934 QPS (65.0 ms CPU/1k)** | **+7.4% QPS / -43.5% CPU** |
| Full-stress peak `VmHWM` / `Private_Dirty` | 53.63 / 19.30 MiB | **43.11 / 16.92 MiB** | **-19.6% peak RSS / -12.3% private** |
| Peak OS threads / total daemon CPU time | 22 threads / 850 ms | **17 threads / 590 ms** | Fixed Tokio worker pool, **-30.6% total CPU** |

## 5. Key Takeaways & Future Optimization Targets

- **Wins**: Mahoro uses substantially less RAM (**-42.5% idle RSS**, **-59.7% private dirty** with 10k rules, **-19.6% to -33.2% peak RSS** under load) and less CPU (**-30.6% total CPU** across the stress suite, **-43% to -53%** on DNS, **-34.6%** on 64-stream `DIRECT`), starts and reloads **1.5–3.2× faster**, has **19% lower** SOCKS5 setup latency, and outperforms Mihomo by **+15.7%** on 64-stream `DIRECT` TCP.
- **Optimization targets**:
  1. Optional Linux `splice(2)` fast path for single-stream `DIRECT` TCP↔TCP bidirectional copy (currently userspace buffer copy; `unsafe_code = "deny"` in workspace crates requires isolating any `splice` wrapper cleanly in `mahoro-net`).
  2. Single-stream Shadowsocks AEAD chunk framing & buffer reuse (`862 MiB/s` vs `1,222 MiB/s`).
  3. Optional `opt-level = "z"` / `lto = "fat"` release profile for size-constrained router/embedded artifacts.
