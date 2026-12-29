# Testing Mahoro

Run `cargo test --workspace --locked` from the repository root. The CLI suite in
`crates/mahoro-cli/tests` runs the native binary. Shared inputs in `tests/fixtures`
include recorded wire data and Go programs used as peers. Normal Rust builds and
tests do not require Go.

## Compare against Mihomo

Use an isolated checkout of the reference at tag `v1.19.36`. The following commands
prepare a new checkout on Linux and run the CLI and controller suites.

```sh
git clone --branch v1.19.36 --depth 1 https://github.com/MetaCubeX/mihomo.git reference/mihomo
test "$(git -C reference/mihomo rev-parse HEAD)" = d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0
CGO_ENABLED=0 go -C reference/mihomo build -tags with_gvisor -o bin/mihomo .
cargo build --locked -p mahoro-cli
python3 tests/version-contract.py target/debug/mahoro
python3 tests/parity/cli-flags-parity.py
python3 tests/parity/config-diagnostics-parity.py --build target/debug/mahoro
python3 tests/parity/provider-options-parity.py --build target/debug/mahoro
```

Use Python 3.11 or later. The version check skips the reference tag check when
the checkout is absent. Feature-specific builds require the matching options
shown by `python3 tests/version-contract.py --help`.

## Performance benchmarks

`cargo bench --locked -p mahoro-dns --bench hot_paths` reports median ns/op for
10k mixed indexed rules, DNS hosts and SOCKS5 UDP decoding. It warms each case
and checks its result outside the timed loop. For a portable smoke check use
`cargo bench --locked --profile dev -p mahoro-dns --bench hot_paths -- --quick`.
Do not compare debug timings with release results.

For end-to-end numbers use a quiet Linux machine with IPv6 loopback, `/proc`,
OpenSSL, Go 1.22+ and the pinned Mihomo binary above. Build both Mahoro releases
with the same Rust toolchain and features in **separate target directories**.
For example, compare the current tree to its first parent:

```sh
git worktree add --detach reference/mahoro-base HEAD^
(cd reference/mahoro-base && cargo build --release --locked -p mahoro-cli)
cargo build --release --locked -p mahoro-cli
python3 tests/parity/benchmark-resources.py \
  --baseline reference/mahoro-base/target/release/mahoro \
  --baseline-rev "$(git -C reference/mahoro-base rev-parse HEAD)" \
  --build-rev "$(git rev-parse HEAD)" --json-out target/bench/run.json
```

The runner rotates the two releases and Mihomo through six rounds. It measures
CLI startup, validation and reload of 10k rules, connection latency and bursts,
DNS hosts/cache/forwarding, UDP echo, and single/multi-stream TCP upload and
download over DIRECT, Shadowsocks, Trojan, VMess, VLESS, TUIC v5 and Hysteria2.
The common relay is pinned Mihomo. CPU time is for the measured daemon, not the
relay or load generator. Keep CPU allocation, build profile and workload flags
fixed across runs. Loopback throughput is not WAN throughput.

- `--quick` reduces the load and defaults to one round. It checks workload
  integrity only. `--report-only` runs the comparison without failing on budget
  breaches. Failed or incomplete workloads never produce a score in either mode.
- `--mitm` adds fresh HTTPS CONNECT handshakes and a verified Map Local response
  using a temporary CA. Both Mahoro builds must support MITM; Mihomo is excluded
  from this workload. Omit the flag for `--no-default-features --features low-memory`.
- `--tun` measures verified TCP echo over the system TUN stack. Requires
  `unshare`, `ip`, user/network namespaces, veth and `/dev/net/tun`. The test
  configures networking only inside a disposable namespace. Do not use sudo.
- `--impaired` adds a Hysteria2 single-stream path through a loopback UDP relay
  with 10 ms delay each way and every 100th datagram dropped. This includes
  userspace relay overhead; it does not modify the host's traffic control.
- `--soak-cycles 100` adds 100 reloads per daemon with a 32-worker connection
  burst after each. Raw samples include burst latency, rate, RSS and private
  dirty memory. Growth is the positive change from the first to last cycle,
  not proof of a leak. Use `--rounds 1 --report-only` for a long exploratory run.

### Three or four kernels on one host

Use `--concord` instead of `--baseline` to rotate Mahoro, Mihomo and the
[Concord](https://github.com/concord-net/concord) desktop executable. Build the
Rust binaries with the same compiler. For comparable file sizes, strip Mihomo
as in the benchmark workflow. Sizes exclude optional shared libraries.

```sh
cargo +stable build --release --locked -p mahoro-cli
(cd ../concord && cargo +stable build --release --locked -p concord-desktop)
CGO_ENABLED=0 go -C reference/mihomo build -tags with_gvisor -trimpath -ldflags '-w -s -buildid=' -o bin/mihomo .
unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 tests/parity/benchmark-resources.py --concord ../concord/target/release/concord \
  --build-rev "$(git rev-parse HEAD)" --concord-rev "$(git -C ../concord rev-parse HEAD)" \
  --impaired --soak-cycles 10 --json-out target/bench/kernels.json
python3 tests/parity/benchmark-report.py --markdown target/bench/kernels.summary.json
```

For a four-way comparison build the full [meow-rs](https://github.com/meow-rs/meow-rs)
daemon with `(cd ../meow-rs && cargo +stable build --release --locked -p meow-app)`.
Add `--meow ../meow-rs/target/release/meow --meow-rev "$(git -C ../meow-rs rev-parse HEAD)"`
to the `--concord` command. This rotates all four engines through eight rounds
by default, dropping TUIC from **every** profile because meow-rs lacks it.
Don't compare total CPU or memory with a run containing TUIC. The CLI, DNS
and TCP smoke runner `benchmark-vs-mihomo.py` also accepts `--meow PATH`.

Run long bursts in a fresh loopback-only network namespace as above to avoid
filling the host's connection tracking table. This needs unprivileged user
namespaces, `unshare` and `ip`, not sudo. For a short smoke run you can omit
the `unshare` line and replace `--impaired --soak-cycles 10` with `--quick`.

This reports medians, not a regression verdict. Use separate trend exports
for kernel comparisons and baseline runs. `--impaired` and `--soak-cycles`
work in both modes. The Mahoro MITM and system TUN loopback workloads have no
equivalent three-way configuration. UDP echo negotiates a SOCKS5 association
per worker before timing and uses the returned relay port on every kernel.
Short TCP probes time through the verified echo, then close with zero linger
so the load generator does not exhaust source ports during repeated bursts.
Bulk transfers still use normal TCP shutdown.

### Proxy group recovery

```sh
python3 tests/parity/test-group-faults.py
python3 tests/parity/benchmark-group-faults.py --quick --json-out target/bench/faults.json
python3 tests/parity/benchmark-group-faults.py --report target/bench/faults.json
python3 tests/parity/benchmark-group-faults.py --compare target/bench/base.json target/bench/cand.json --markdown
```

This replays a warm-up, fault and restoration against `url-test` and `fallback`
(pass `--allow-smart` to include `smart` when the binary supports it, or
`--group` and `--scenario` repeatedly to select cases; omit `--quick` for 50
samples per site at 10 requests/s via `--samples` and `--rate`). All proxies,
health checks and independent per-site HTTP origins are on loopback (`127.0.0.1`).
No traffic-control changes, routes or root privileges are needed, and failed or
interrupted runs clean up daemon processes and temporary directories. Each
successful response is cross-checked against actual egress recorded at the
origin listener, alongside `controller_now` at phase boundaries. The harness
rejects an unhealthy control, invalid replies and faults that never reached the
affected path.

The JSON lines report per-phase request/failure/error/exit/probe counts,
successful request latency percentiles (`p50_ms`, `p95_ms`, `p99_ms`, in ms),
total and per-phase probes (`probe_total`, `probes_by_phase`), per-site
switches, `unaffected_site_failures`, and recovery across both the full
observation window (`sites`) and strictly the active fault phase (`fault_sites`).
The optional `--json-out` file also keeps individual requests in issue order.
`recovery_ms` measures milliseconds from fault injection to the start of the
final run of at least three consecutive successes on that site; `no-failure`
and `not-recovered` both emit `recovery_ms: null`. `--report` and `--compare`
render cross-policy and cross-run differences without failing when policies
diverge. See [the sample report and unit reference](../docs/benchmarks/group-faults.md).
Smoke timings are not performance gates.

Run `python3 -B tests/parity/chain-health.py --build "$CANDIDATE"` to check
passive EOF, probe scope, authenticated diagnostics, pins and replacement.
Add `--group smart` for the Smart path. Compare the same fault schedule with
`--group smart`, or `--chain-health` on the two conventional automatic groups.
Do not use `--chain-health` for the unmodified reference schedule.

[Loopback results](../docs/benchmarks/group-faults.csv), Linux x86-64,
`--rate 8 --samples 32`, 32 impaired + 16 recovery requests per site.
Run `--group url-test --group fallback --group smart`, then `--chain-health
--scenario control --scenario pair --scenario landing --scenario replace`.
Probe and injection counts are per scenario, **not** additive across sites.
Switch rate uses adjacent successful exits including warm-up. Failures and
recovery exclude warm-up. This is one deterministic schedule, not an SLA.

- Healthy control: all groups completed 96/96, no switches, ten probes.
- Dead preferred exit: URLTest lost 64, Fallback 28 and Smart 4. On the
  first site the final successful sequence began at 3,877 / 1,751 / 251 ms.
- Site-only reset: 32 / 32 / 3 failures on the affected site, none on the
  other. Smart switched once there. Intermittent resets still lost 22 per
  group. Throttling after the first reply did not cause Smart to switch.
- Broken carrier/landing pair: each conventional group lost 32 requests;
  enabling chain health or using Smart lost none. Attempts reaching the
  broken pair fell from 320 to four. With both carriers broken Smart still
  lost 32 requests to that landing, never bypassing to DIRECT.

### Reading regressions

Only the candidate vs frozen Mahoro drives the gate. A regression must exceed
the tolerance **both** for the medians and in a strict majority of paired
rounds. Defaults: binary size +1%, memory +5%, CPU +10%, throughput or QPS
−10%, latency +15%, P95/P99 +30%. CPU has a 20 ms minimum allowance for
clock granularity; soak growth has a 1 MiB allowance. Override with repeated
`--limit GROUP=PERCENT`, e.g. `--limit throughput=5 --limit tail=20`.
Zero means strict comparison without an allowance.

`run.json` retains raw rows, including failures. `run.summary.json` records
medians, changes (positive means an increase), paired breaches, thresholds,
host, revision labels and binary SHA-256 hashes. For comparable saved runs:

```sh
python3 tests/parity/benchmark-report.py --metric cpu_ms --metric cache_p99_us \
  target/bench/*.summary.json > target/bench/trend.csv
```

[Benchmarks](../.github/workflows/benchmarks.yml) runs weekly against the
first-parent history from a week ago, or manually against a selected revision.
It records Linux x86-64 default and ARM64 low-memory results for 90 days,
including on regressions. Confirm noisy hosted-runner results on a fixed host.
Regular PR checks run only the scoring tests and portable smoke cases.

For the smaller two-way comparison used in the [historical report](../docs/benchmarks/mihomo.md),
run `python3 tests/parity/benchmark-vs-mihomo.py --original reference/mihomo/bin/mihomo --mahoro target/release/mahoro`.
Append `--concord ../concord/target/release/concord` to include Concord.
Its workloads and units differ from the regression suite.

## Stream relay comparisons (Linux, glibc, Go, cc)

```sh
python3 -B tests/parity/benchmark-streams.py --rounds 3 --resource-check \
  --build "$CANDIDATE" --build-rev "$REV" --baseline "$BASELINE" --baseline-rev "$BASE_REV" \
  --concord "$CONCORD" --concord-rev "$CONCORD_REV" --json-out target/bench/streams.json
```

Use a pinned Mihomo peer and fixed SOCKS5 clients. Each engine gets a
fresh peer; launch order rotates. Timed runs verify the payload, a final
marker and TCP half-close. One stream transfers 64 MiB; concurrent streams
transfer 16 MiB each (DIRECT 64, other routes 16). The original resource
generator is a separate control, not included in medians. Do not combine
throughput timings with the separate glibc profiling and throttled receiver
runs: those count allocations, copies, syscalls, short writes and stalls.
The profiling shim observes libc calls, not inlined copies, kernel queues
or allocations handled within a private allocator. Keep TLS, mux and padding
disabled for this matrix. Use `--quick` for integrity smoke tests only.

### Relay results: Linux x86-64, Ryzen 7 5800, glibc 2.44

[Three rotating rounds](../docs/benchmarks/stream-comparison.csv) compare
`08c3148`, `e6c51f72f926c16e25944c483abaa3b101a0101c` and Concord
`fcd534e14290150415c52bff02509ad330499105`. The reference peer was the
local Mihomo v1.19.35 binary (Go VCS `af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0`,
modified flag set; SHA-256 `1b73f26e074888f68fe67ef5e7ffa2cd1c08a8790214f1aa66d6bef62e0a4c75`).
The relay listens on loopback; VLESS is plain TCP, SS uses AES-256-GCM
and VMess uses AES-128-GCM, alterId 0. Median direct-to-fixture throughput
with the same content checks was 7,725 / 24,641 / 12,264 MiB/s for
1 / 16 / 64 workers. [Interactive samples](../docs/benchmarks/stream-interactive.csv)
cover exact record boundaries, multi-record writes, cancellation and replies
after FIN. [Separate profiles](../docs/benchmarks/stream-profile.csv) include
short writes and backpressure for all three engines in both directions.

- DIRECT single download was 4,886 → 6,008 vs 6,553 MiB/s. The original
  generator gave 2,363 → 2,137 vs 2,584 in a single pass. Both Mahoro builds
  spliced the entire payload through 128 KiB pipes. Concord's pipes exceeded
  128 KiB, with fewer input calls (693 vs 970). Larger pipes consume the
  shared per-user page allowance faster. A private 20 × 32 MiB pressure
  experiment instead found a reproducible small-pipe issue: a pool left with
  an 8 KiB pipe needed a median 8,331 splice calls. After restoring 128 KiB
  on reuse it needed 831. A permanent cap cost only two resize attempts in
  10,000 reuses. This is a recovery fix, **not** a general loopback speedup.
- VLESS single download was 3,024 → 2,741 vs 2,926 MiB/s, with overlapping
  ranges. Mahoro spliced after the response header; Concord used reads and
  vectored writes. The 16-way slowest-stream rate held, but Jain fairness
  was noisy (0.646 → 0.512). A [nine-round short control](../docs/benchmarks/stream-vless-control.csv)
  on CPUs 0–7 showed 0.978 → 0.963 and the opposite single-stream direction.
  These runs don't establish a scheduling win. No bypass was added for
  framed, inspected or unsupported traffic.
- SS already used vectored staging. Single upload was 1,226 → 1,235 vs
  1,132 MiB/s. The count of heap allocations during 4,329 candidate records
  was four, not one per record. No SS framing or batching change was justified.
- VMess single upload was 1,020 → 1,214 vs 1,109 MiB/s. Reading into four
  record slots reduced observed libc copies from 67.1 to 24.6 MB and
  record count from 5,101 to 4,473 per 64 MiB. At 16 streams the rate went
  3,727 → 4,190 vs 3,738, but daemon CPU/GiB rose 9.4% and the one original
  load run fell 4,837 → 3,645. The [short CPU control](../docs/benchmarks/stream-vmess-control.csv)
  had paired median upload gains of 3.7% / 8.6% and CPU changes of −3.5% /
  −1.4%. Treat CPU and original-load throughput as unresolved variability,
  not savings. Both short controls use `taskset -c 0-7`, `--quick --rounds 9
  --no-profile --routes VMess` (or `VLESS`), baseline and candidate only.
  To isolate staging, run `cargo build --release -p mahoro-transport --example
  vmess_staging` then `taskset -c 6 target/release/examples/vmess_staging`.
  [Twelve pairs after warm-up](../docs/benchmarks/stream-staging.csv) timed
  only the socket read and sealing. Compared with copying 65,532 B, the
  65,460 B vector path saved 10.7% / 15.7% (1 / 16 round-robin streams).
  It is not an independent end-to-end benchmark.


## Memory per live session (Linux)

```sh
unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 -B tests/parity/benchmark-connection-memory.py --baseline "$BASE" \
  --build "$CAND" --profile default --levels 32 128 256 --rounds 2 \
  --json-out target/bench/sessions.json
```

Use `--allocations` with a distinct JSON path for the separate glibc counters
(requires `cc`). Repeat both with `--profile low-memory` and corresponding
binaries. `--quick --expiry --modes headless --workloads udp` checks the actual
60-second idle deadline. Slopes exclude startup. The headless run temporarily
enables a Controller after measurement to check totals and cancel UDP flows.
Pooled splice pipes and allocator retention after draining are not live flows.

`startup` samples the process when the listeners are ready; `fixed` samples
it after `--idle-ms`. For a sustained test, add `--modes poll --workloads mixed
--levels 64 256 1024 --soak-cycles 120 --rounds 1`. After the normal load
and recovery, each cycle opens 64 flows, polls the Controller, adds and
removes a listener across two reloads, verifies forwarding, then drains.
`soak` records connection setup, polling, the first verified exchange after
each reload, and loaded and recovered samples in the same process.
`socket_scan_ms` counts the generator's `/proc` socket scans, including time
spent on kernel TIME_WAIT rows. Elapsed cycle time also includes settling
and readiness waits; use the individual phases for latency comparisons.
`soak_delta_*` is last minus first recovered sample, not a leak diagnosis.
Peak counters are process lifetime high-water marks. Compare RSS without
instrumentation and use a separate `--allocations` run for the glibc counters.

For a **real 24-hour** test, use a frozen release, a new output directory,
and one private network namespace per run. Keep the machine awake.

```sh
unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 -B tests/parity/benchmark-endurance.py --build "$CAND" \
  --minutes 1440 --flows 64 --output target/bench/day-reload
```

The same process keeps half TCP and half UDP flows live, verifying one exchange
per flow per second. Each two-minute window also half-closes a short TCP flow
and checks a separate UDP mapping before and after its real idle deadline,
reusing the client port in the next window. Every fifth window replaces a
listener via SIGHUP. Run a control with `--reload-every 0` and a separate
`--allocations` run for live heap, not latency. A two-minute smoke with
`--reload-every 1` checks lifecycle and accounting, not long-term stability.

`windows.jsonl` records full windows. `status.json` includes the last heartbeat
(roughly every 30 seconds), completed window count and, on completion, first
and last quarter medians, byte totals and the final drain. Check heartbeat
freshness: a killed runner can leave `running` on disk. Only `complete` means
the full duration and drain passed without missed ticks or detected suspension.
All windows use the same monotonic schedule. Delays between windows, including
slow log writes, count against it. Missed ticks are not replayed; `gapped` is
not a pass. A failure stops the run; do not splice restarts together.
Latency includes the local echo endpoints and scheduler. The offered rate is
fixed, not a throughput benchmark.

To exercise HTTP pool turnover for a day on the **same client connection**:

```sh
unshare -Urn sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 -B tests/parity/benchmark-http-endurance.py --build "$CAND" \
  --cycles 432 --output target/bench/day-http
```

Each 200-second cycle visits 192 origins, reuses the oldest connection before
eviction and checks the exact 100 survivors. It verifies each path and body,
the real idle deadlines, and socket counts before and after expiry. The
`drained` row at 197 seconds is persisted ahead of the next cycle. The
200-second boundary checks sockets again; closing the client must restore
the startup socket count. Use `--cycles 2` for a turnover smoke and a separate
`--allocations` run for glibc heap data. A missed deadline fails the run;
do not combine partial runs into a complete day.

To check a client that stops reading UDP-over-TCP replies, run the following
Linux regression. It keeps a second association active, checks that the
blocked one is released after a real 60-second write timeout and opens a
fresh carrier on the same daemon.

```sh
unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 -B tests/parity/udp-stalled-reader.py --build "$CAND"
```

To deny one large allocation while an established UDP association visits new
domains or IPv4 addresses, use Linux/glibc and a C compiler. This checks the
failed connection trace, continued service on a second association and recovery
on the original client socket. The optional `--baseline` also records an abort
on an unpatched binary. It does not simulate a system-wide OOM kill.
Add `--tproxy` with `ip`, `nft` and at least 2048 available descriptors
to test reply-table growth and temporary descriptor exhaustion. Existing
reply sockets must still work while no new ones can be opened.

```sh
unshare -Urn sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 -B tests/parity/udp-destination-pressure.py --build "$CAND"
```

Use `sniffer-quic-parity.py --build "$CAND" --retention` in the same namespace
to compare live UDP sessions after a single QUIC Initial and after a fragmented
flight with retransmissions. It requires Linux/glibc, Go and a C compiler and
checks replay order, continued forwarding and final socket cleanup.

`shadowsocks-2022-udp-inbound-parity.py --build "$CAND" --retention` adds
375 seconds of real silence after 256 SS2022 clients exchange data. It
checks that forwarding sockets drain first, five-minute session state is
then reclaimed without a new packet, and the listener accepts new traffic.
Run it in the same isolated Linux/glibc environment with the pinned client.

The Linux TPROXY check needs `ip`, `nft`, glibc and a C compiler. It uses
one UDP association and 256 origin ports, including empty packets. Each
established endpoint must survive listener replacement without retaining
its own receive buffer. The final sample requires all reply sockets to close.

```sh
unshare -Urn python3 -B tests/parity/tproxy-reply-retention.py \
  --build "$CAND" --jsonl target/tproxy-retention.jsonl --expiry
```

Omit `--expiry` for controller-initiated drain. For an hour of paced traffic
before expiry, add `--passes 30 --interval 0.46875`.

For retained state under changing inputs, use the same isolated namespace:

```sh
unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
  python3 -B tests/parity/benchmark-retention.py --baseline "$BASE" --build "$CAND" \
  --windows 12 --rounds 2 --json-out target/bench/retention.json
```

Repeat with `--allocations` and a separate output path. `history` sends
distinct URL probes with an intentional zero timeout and measures the full
`GET /proxies/DIRECT` response, including JSON decoding. Per proxy, `extra`
keeps the 64 most recently tested URLs within 64 KiB of URL text (16 and
16 KiB with `--profile low-memory`), with ten samples per URL. Oversized
URLs still update overall delay and group health. `restls` rotates listener
scripts, passwords and ports. `dns` queries distinct hostnames through
HTTP redirects to fresh loopback addresses, with a 32-entry answer cache.
The fixture uses one thread per open upstream socket; start with the default
192 redirects when comparing a baseline that never evicts idle sockets.
`traffic` holds an unchanged 50:50 TCP/UDP
working set, checks every echo, flow ID and byte count, then verifies drain.
Use `--scenarios traffic --passes 256` to extend the run. Exchange rates
measure sequential round trips, not bandwidth. Compare equal windows after
warm-up and inspect the complete series, not only peak RSS.

[Linux retention measurements](../docs/benchmarks/retention-linux.csv)
use glibc 2.44, rustc 1.100.1 and the default features. Each row is one
quarter of a run. `count`, `elapsed_s` and `history_keys` are end-of-quarter
values; other measurements are medians of window values, not percentiles
of concatenated samples. Blank means not measured. The `heap` pass reports
live usable bytes from intercepted glibc calls, not resident memory.

- The debug comparison (`d74f0cee1b` versus `41d43abb34`) used 12 windows,
  `--probes 160 --reloads 20 --redirects 16`, two timing rounds in opposite
  orders and one heap round. `dns-stress` used `--windows 32 --redirects 64`
  on the candidate only. Do not compare these latencies with release builds.
- Release `traffic` used `--flows 64 --windows 64 --passes 256`;
  `release-inputs-heap` used 24 windows of 160 probes, 20 reloads and 32
  redirects in separate daemons. Release `churn` used the live-session
  command with `--levels 32 128 512 --modes poll --workloads mixed --polls 1
  --idle-ms 5 --recovery-ms 10 --soak-cycles 400`. Memory and FD samples
  for churn are **after** drain. The four median FD counts were 45, including
  32 descriptors for the 16 cached splice pipes.
- Setup and polling slowed in the last quarter of that churn run, including
  the generator's own CPU time. `churn-pair` compares two simultaneous
  release daemons over 80 batches of 32 mixed flows and three polls. Alternate
  which daemon goes first. After both setups and polls, reload one daemon
  ten times with a verified exchange after each, then check and drain both.
  `count` is cumulative reloads on that side. Ratios are medians of matched
  reload/control times, not ratios of medians. The final setup ratio was
  1.01 and the poll ratio 0.98. This control did not reproduce a progressive
  penalty from reloads; it does not rule out occasional latency spikes.

`python3 -B tests/parity/controller-tracking.py --build "$CANDIDATE"`
exercises both Controller transitions and rejected reloads. With no bound
HTTP, TLS, Unix or pipe Controller and no per-flow diagnostics, logbook or
ledger, the daemon admits compact flows. Embedded engines remain detailed.
The admission choice stays with the flow. A later Controller sees old
detailed flows and new ones, not invented records for earlier compact
flows; totals and close-all still include both. A Controller `PUT` does
not by itself replace actual Controller transports.

To isolate per-tracker costs from sockets and tasks, build
`cargo build -p mahoro-core --release --features embed --example observer_memory`.
Run `python3 -B tests/parity/benchmark-observer-memory.py --json-out observer.json`
with a separate `--allocations` pass. Repeat with
`--no-default-features --features embed,low-memory`. This compares no
observer, callbacks and a retained snapshot with equal metadata; it is
not an end-to-end relay measurement.

### Live memory results: Linux x86-64, glibc 2.44, Ryzen 7 5800

[Live flows](../docs/benchmarks/sessions-live.csv) compare release `08c3148`
and `e6c51f72f9`, 64/256/1,024 verified associations. The instrumented pass
reports the slope of glibc usable bytes, **not RSS**. TCP fell from 32,979
to 15,404 B/flow headless and 32,980 to 16,379 with an idle Controller.
UDP fell from 41,477 to 16,986 and 41,478 to 17,927 respectively. Low-memory
headless TCP fell from 32,915 to 8,237 B. The large shared saving comes from
keeping forwarding and resolver futures out of idle tasks; compact admissions
save a further ~950 B and nine setup allocations per flow. Polling still
allocates complete snapshots. CSV latency columns refer to the last growth
step. Poll totals cover three requests at each level. Residual process memory
is measured 500 ms after a second complete drain: sockets are gone, but map
capacity, warmed pools and allocator pages can remain. It excludes kernel
socket/pipe buffers. Separate expiry passes re-opened the same client ports
after 60.005 s in both profiles.

[Embedded breakdown](../docs/benchmarks/sessions-observer.csv): 128/512/2,048
trackers, identical worker and metadata, same revisions except the baseline
tree includes the isolated `-t` change, which this worker does not call.
Default mixed trackers in the snapshot run cost 806 B bare, 905 with labels,
959 with rules, 1,201 with chains. A live snapshot adds ~1,052 B per tracker.
Keeping details out of compact trackers costs **one extra allocation** per
embedded tracker (about 10 B net), not a saving for embedded observers.

`python3 -B tests/parity/benchmark-tracking-throughput.py --baseline "$BASELINE"
--build "$CANDIDATE" --json-out rates.json` uses the same namespace and checks
every byte, including global totals after attaching a Controller. Compare
[shared CPUs](../docs/benchmarks/sessions-throughput.csv) (four rounds, then
eight on CPUs 0–7) with [separate CPUs](../docs/benchmarks/sessions-split-cpu.csv)
(`taskset -c 4-7`, `--rounds 8 --daemon-cpus 0 1 2 3 --single-mib 128`).
A fresh low-memory headless single download breached the 10% gate in the
eight-round schedules (5/8 pairs each; split median 6,619 → 5,377 MiB/s).
It did not reproduce as sustained loss with a warm relay: [24 alternating
pairs](../docs/benchmarks/sessions-warm.csv), one fixed daemon per revision
on CPU 2, client on 4–7, one warm-up then fresh 96 MiB downloads, yielded
6,437 → 6,442 MiB/s and a paired median of −0.37%. Four queue settings
(256/512/1,024 KiB and kernel default) gave no repeatable improvement over
512 KiB. Do not attribute the warm result to a cold daemon or tune the
queue from a single throughput sample.

To isolate startup from CPU placement, keep the split command and use
`--rounds 16 --download-repeats 3` (four rounds for the default control).
Each new process handles one upload before the first download. The same
process then handles two more downloads, each on a new connection.
[Per-pair data](../docs/benchmarks/sessions-order.csv): low-memory headless
paired medians were +7.30%, +0.17% and +7.18% by download order. The first
download crossed −10% in 2/16 pairs, down from 5/8 with the same placement.
The three observations within a process are correlated. Neither a persistent
loss nor a gain was repeatable. All 480 transfers, including the upload and
16-way controls, drained and reconciled exactly.

## Config validation (Linux, glibc and cc)

```sh
python3 -B tests/parity/benchmark-config-validation.py \
  --baseline "$BASE" --baseline-rev 08c3148 \
  --build target/release/mahoro --build-rev "$REV" \
  --rounds 6 --json-out target/bench/config.json
```

[Six release/default pairs](../docs/benchmarks/config-validation.csv) on Linux x86-64,
Ryzen 7 5800, glibc 2.44: `08c3148` vs that revision with only #61 applied
(binary SHA-256 prefixes `f991fa7ce2462c68` / `5287f7a7e4e082e1`).
Each process starts fresh; the reload sample uses a live daemon. Startup,
validation, daemon boot, RSS, allocation probes and optional per-stage timings
are separate measurements. `paired_delta` is candidate minus baseline within
each round; MAD and p95 describe this run, not population bounds.

At 10k mixed rules `-t` p50 fell from 14.84 to 13.87 ms, allocations from
41,225 to 31,206 and peak RSS from 27,706 to 26,560 KiB. The late-error
control isolates the cost of building a live rule index after validation.
Boot/reload medians did not increase on this fixture. Smaller cases were
mixed: provider validation rose from 3.09 to 3.29 ms. Only the candidate
supports stage timing; do not treat absent baseline stages as zero.

## Rule loader memory (Linux)

[Paired index results](../docs/benchmarks/rules-index.csv): five rounds per
profile, `--datasets domain cidr mixed --sizes 100 100000`, on one pinned
CPU (`taskset -c 4`). `baseline` is the loader before #55, `build` with
compact index slots and inline CIDR text. At 100k mixed rules, requested
live bytes per rule fell from 225 to 206, and partial reload peak from
39.88 to 35.81 MiB. Cold domain timings were noisy: the default profile
slowed in this batch, not in a separate seven-pair run (27.73 → 26.85 ms
cold, 22.79 → 24.18 ms partial). Do not infer a domain speedup.

```sh
cargo build --release --locked -p mahoro-rules --example rule_memory
cp target/release/examples/rule_memory target/rule-worker-before
python3 tests/parity/benchmark-rule-memory.py --quick --json-out target/bench/smoke.json
# After rebuilding the worker with the candidate:
python3 tests/parity/benchmark-rule-memory.py --baseline target/rule-worker-before \
  --sizes 100 100000 --rounds 3 --json-out target/bench/rules.json
```

Repeat with `--no-default-features --features low-memory` on both builds.
`--sizes 1000000` exercises the large case. The [baseline CSV](../docs/benchmarks/rules-baseline.csv)
is one measured round per profile on Linux x86-64, glibc 2.44, rustc 1.100.1,
release, seed 42 and 10,000 lookup samples, before rule storage changes.
Heap counts are requested layouts from Rust's System allocator; the peak includes
a reader pinning the previous generation. RSS and private dirty are process
measurements after reclamation; RSS high water is cumulative. The JSON also
preserves per-stage counters, fixture digests and worker identities.

## Cargo feature combinations

[Feature combinations](../.github/workflows/feature-combinations.yml) validates
the generator on relevant PRs. Weekly and manual runs check 323 combinations:
six Linux shards of 43, ECH (20), Android (35), macOS and Windows (5 each).
Allow three waves of up to 60 minutes each plus queue time (four concurrent
shards, two Cargo workers each). The generator uses Python 3.13 and Cargo
metadata. CI logs the exact stable toolchain and pins protoc 23.4, OpenSSL
4.1.1 and Android NDK 27.2.12479018 (API 26). CMFA requires Android JNI;
the two ECH pairs require OpenSSL 4 unavailable in the NDK.

```sh
python3 tests/feature-combinations.py --matrix
python3 tests/feature-combinations.py --shard linux-1
cargo fetch --locked --target x86_64-unknown-linux-gnu
python3 tests/feature-combinations.py --check --case x86_64-unknown-linux-gnu:mahoro-cli:low-memory,mitm
```

Reproduce with the normalized case key or exact command in the job summary.
For Android and ECH first reproduce the workflow's matching toolchain setup.

## Protocol and platform checks

`python3 -B tests/parity/workspace-ignored-parity.py` builds local peers, then
runs the ignored workspace tests serially in a private Linux network namespace.
It needs the pinned source, cached Go dependencies, user namespaces, iproute2
and firewall tools. Platform suites for TUN or system DNS can change routes or
interface settings. Run those in disposable environments.

Use `python3 tests/parity/controller-core-upgrade-parity.py --target-dir target/upgrade-check`
to check forced installation, backup and restart against a loopback server. This
build embeds a temporary update URL. Keep it separate from distributable builds.
