# Testing Mahoro

Run `cargo test --workspace --locked` from the repository root. The CLI suite in
`crates/mahoro-cli/tests` runs the native binary. Shared inputs in `tests/fixtures`
include recorded wire data and Go programs used as peers. Normal Rust builds and
tests do not require Go.

## Compare against Mihomo

Use an isolated checkout of the reference at tag `v1.19.35`. The following commands
prepare a new checkout on Linux and run the CLI and controller suites.

```sh
git clone --branch v1.19.35 --depth 1 https://github.com/MetaCubeX/mihomo.git reference/mihomo
test "$(git -C reference/mihomo rev-parse HEAD)" = af0c8cd6fe314e01cad8bb6bfbe3df717262a1a0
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

### Three kernels on one host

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

## Rule loader memory (Linux)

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

## Protocol and platform checks

`python3 -B tests/parity/workspace-ignored-parity.py` builds local peers, then
runs the ignored workspace tests serially in a private Linux network namespace.
It needs the pinned source, cached Go dependencies, user namespaces, iproute2
and firewall tools. Platform suites for TUN or system DNS can change routes or
interface settings. Run those in disposable environments.

Use `python3 tests/parity/controller-core-upgrade-parity.py --target-dir target/upgrade-check`
to check forced installation, backup and restart against a loopback server. This
build embeds a temporary update URL. Keep it separate from distributable builds.
