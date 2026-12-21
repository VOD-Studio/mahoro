# Proxy Group Fault-Recovery Benchmark — Units & Sample Report

This document describes the isolated loopback fault-recovery harness in
[benchmark-group-faults.py](../../tests/parity/benchmark-group-faults.py),
its metric definitions and units, and a sample measured report for `url-test`
and `fallback`. See [the test guide](../../tests/README.md#proxy-group-recovery)
for CI integration and quick smoke checks.

## Invocation

```sh
# 1. Validate metric calculations, diff formatting and failure cleanup offline
python3 tests/parity/test-group-faults.py

# 2. Deterministic CI smoke mode (~13 s, 6 impaired samples per site)
python3 tests/parity/benchmark-group-faults.py \
  --build target/debug/mahoro --quick --json-out target/bench/faults-quick.json

# 3. Full fixed schedule (50 impaired samples per site at 10 req/s; ~2.5 min)
python3 tests/parity/benchmark-group-faults.py \
  --build target/release/mahoro --allow-smart --json-out target/bench/faults.json

# 4. Render Markdown summary and cross-policy differences (non-gating)
python3 tests/parity/benchmark-group-faults.py --report target/bench/faults.json

# 5. Compare two saved runs (e.g. baseline vs candidate, or Mihomo vs Mahoro)
python3 tests/parity/benchmark-group-faults.py \
  --compare target/bench/baseline.json target/bench/candidate.json --markdown
```

- `--group` (`url-test`, `fallback`, `smart`) and `--scenario` are repeatable.
- `--allow-smart` probes `<build> -t` offline and includes `smart` when the
  binary supports it, skipping with a note on `stderr` otherwise.
- `--chain-health` enables `chain-health: true` on the front proxy group for
  evaluating dialer-proxy pair tracking.
- All listeners bind strictly to `127.0.0.1` on ephemeral ports. No routes,
  interfaces, `tc`/`pfctl` rules or root privileges are used. Temporary config
  directories and daemon processes are cleaned up on failure or `SIGTERM`.

## Scenarios

Every scenario replays three sequential phases across two independent origins
(`alpha.test` on port `18080`, `bravo.test` on port `18081`) behind
distinguishable SOCKS5 exits (`a`, `b`, `c`): `warmup` (3 requests/site),
`fault` (`--samples` requests/site, 6 in `--quick`), and `restored`
(`max(4, samples // 2)` requests/site). Each `(site, exit)` has its own
loopback origin listener that records actual egress independently of the
Controller's reported `now`.

| Scenario | Scope | Injected fault during `fault` phase | Unaffected sites |
| --- | --- | --- | --- |
| `control` | None | Healthy baseline; any failure or injection aborts the run | `alpha.test`, `bravo.test` |
| `death` | Node (`affected`) | Affected exit closes immediately after SOCKS5 connect on both probes and data | — |
| `intermittent` | Node (`affected`) | TCP RST (`abort`) on every 3rd request (`seq % 3 == 0`); probes stay healthy | — |
| `throttle` | Node (`affected`) | Data responses dribbled in 1 KiB chunks with 20 ms pacing; probes stay fast | — |
| `site-reset` | Site (`alpha.test`) | Affected exit resets `alpha.test` flows only; `bravo.test` and probes stay healthy | `bravo.test` |
| `jitter` | Global | +12 ms delay on 2 of every 3 connections across exits and probes | — |
| `drift` | Global | +24 ms constant delay added to all exits and probes | — |
| `pair` | Chain (`affected`, `end0`) | Front hop accepts CONNECT to `end0` (`alpha.test`), then closes after the landing server's first write; other hops and `end1` (`bravo.test`) stay healthy | `bravo.test` |
| `landing` | Landing (`end0`) | All front hops fail to reach `end0` (`alpha.test`); `end1` (`bravo.test`) stays healthy | `bravo.test` |
| `replace` | Provider | `nodes.yaml` swaps `a,b` → `c` during `fault` and back to `a,b` during `restored` via `PUT /providers/proxies/nodes` | — |

## Units & JSON Fields

- **Latency (`ms`, `p50_ms`, `p95_ms`, `p99_ms`)**: milliseconds (`float`,
  rounded to 0.001 ms) measured client-side over successful requests in each
  phase; `null` when a phase has zero successes.
- **Schedule timestamps (`start_ms`, `recovery_ms`)**: milliseconds relative to
  the start of fault injection (`t0 = 0` at the start of `fault`; `warmup`
  events carry negative `start_ms`).
- **Rate (`--rate`)**: requests per second per origin (`req/s`, default `10`).
- **Recovery status (`sites[site]`, `fault_sites[site]`)**:
  - `no-failure`: zero failed requests in the window (`recovery_ms: null`).
  - `recovered`: at least one failure followed by a trailing run of **at least
    three consecutive successes** in issue order (`recovery_ms` is the
    `start_ms` of the first request in that final run).
  - `not-recovered`: at least one failure with fewer than three trailing
    successes before the window ended (`recovery_ms: null`).
  - `fault_sites` scores strictly the `fault` phase (did the group recover
    *while the fault was still active*?), while `sites` scores `fault + restored`
    (overall recovery across injection and restoration).
- **Switches (`switches`)**: integer count of exit changes between consecutive
  successful requests observed at the origin for that site (failed requests do
  not inflate the count).
- **Unaffected-site failures (`unaffected_site_failures`)**: integer sum of
  post-warmup failures on `unaffected_sites`.
- **Probes (`probes`, `probe_total`, `probes_by_phase`, `phases[phase].probes`)**:
  integer count of health-check `HEAD /health` probes observed at each exit.
- **Controller vs egress (`controller_now` vs `phases[phase].exits`)**:
  `controller_now` records `GET /proxies/front`'s `now` at each phase end;
  `phases[phase].exits` and `events[].exit` record actual origin-observed
  egress verified against the origin server table.

## Sample Report

Measured on `Darwin arm64` against `Mahoro v1.19.35` (`dev` profile, baseline
`8716e265`, `rustc 1.100.1`) with the default schedule (`--samples 50 --rate 10`,
`--allow-smart` skipped `smart` as not yet implemented):

```sh
python3 tests/parity/benchmark-group-faults.py \
  --build target/debug/mahoro --allow-smart --json-out target/bench/faults-full.json
python3 tests/parity/benchmark-group-faults.py --report target/bench/faults-full.json
```

| Group | Scenario | Warmup Fail | Fault Fail | Restored Fail | Fault p50 / p95 / p99 (ms) | alpha.test Fault Window | alpha.test Overall | bravo.test Overall | Unaff. Fail | Switches (a/b) | Probes |
|---|---|---:|---:|---:|---:|---|---|---|---:|---:|---:|
| url-test | control | 0 | 0 | 0 | 7.9 / 10.5 / 13.8 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| url-test | death | 0 | 100 | 0 | — / — / — | not-recovered | 4910.0 ms | 4910.3 ms | 0 | 0/0 | 10 |
| url-test | intermittent | 0 | 34 | 0 | 8.1 / 10.6 / 15.4 | not-recovered | 4901.6 ms | 4902.6 ms | 0 | 0/0 | 10 |
| url-test | throttle | 0 | 0 | 0 | 92.9 / 96.8 / 97.8 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| url-test | site-reset | 0 | 50 | 0 | 6.7 / 8.3 / 15.4 | not-recovered | 4911.6 ms | no-failure | 0 | 0/0 | 10 |
| url-test | jitter | 0 | 0 | 0 | 19.8 / 24.1 / 26.0 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| url-test | drift | 0 | 0 | 0 | 33.1 / 38.8 / 42.8 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| url-test | pair | 0 | 50 | 0 | 8.3 / 11.5 / 12.3 | not-recovered | 8932.5 ms | no-failure | 0 | 0/0 | 14 |
| url-test | landing | 0 | 50 | 0 | 8.9 / 12.4 / 21.2 | not-recovered | 8648.1 ms | no-failure | 0 | 0/0 | 14 |
| url-test | replace | 0 | 0 | 0 | 8.9 / 12.9 / 16.0 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| fallback | control | 0 | 0 | 0 | 9.2 / 12.0 / 12.6 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| fallback | death | 0 | 36 | 0 | 19.2 / 23.2 / 29.1 | 1801.4 ms | 1801.4 ms | 1802.2 ms | 0 | 2/2 | 10 |
| fallback | intermittent | 0 | 34 | 0 | 8.6 / 13.7 / 18.2 | not-recovered | 4901.5 ms | 4902.2 ms | 0 | 0/0 | 10 |
| fallback | throttle | 0 | 0 | 0 | 93.7 / 101.7 / 144.5 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| fallback | site-reset | 0 | 50 | 0 | 6.5 / 9.2 / 11.5 | not-recovered | 4911.4 ms | no-failure | 0 | 0/0 | 10 |
| fallback | jitter | 0 | 0 | 0 | 19.4 / 23.4 / 26.5 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| fallback | drift | 0 | 0 | 0 | 32.8 / 35.4 / 36.1 | no-failure | no-failure | no-failure | 0 | 0/0 | 10 |
| fallback | pair | 0 | 50 | 0 | 8.0 / 13.6 / 41.8 | not-recovered | 8080.0 ms | no-failure | 0 | 0/0 | 14 |
| fallback | landing | 0 | 50 | 0 | 7.8 / 9.8 / 14.0 | not-recovered | 8281.3 ms | no-failure | 0 | 0/0 | 14 |
| fallback | replace | 0 | 0 | 0 | 9.4 / 12.4 / 14.1 | no-failure | no-failure | no-failure | 0 | 2/2 | 10 |

### Policy Differences (informational, non-gating)

| Scenario | Ref → Cand | Fault Fail Δ | Unaff. Fail Δ | Fault p95 Δ (ms) | alpha.test Recov. Δ (ms) | alpha.test Switches Δ | Probes Δ |
|---|---|---:|---:|---:|---:|---:|---:|
| control | url-test → fallback | +0 | +0 | +1.5 | — | +0 | +0 |
| death | url-test → fallback | -64 | +0 | — | -3108.6 | +2 | +0 |
| intermittent | url-test → fallback | +0 | +0 | +3.2 | -0.1 | +0 | +0 |
| throttle | url-test → fallback | +0 | +0 | +4.8 | — | +0 | +0 |
| site-reset | url-test → fallback | +0 | +0 | +0.9 | -0.2 | +0 | +0 |
| jitter | url-test → fallback | +0 | +0 | -0.7 | — | +0 | +0 |
| drift | url-test → fallback | +0 | +0 | -3.4 | — | +0 | +0 |
| pair | url-test → fallback | +0 | +0 | +2.1 | -852.5 | +0 | +0 |
| landing | url-test → fallback | +0 | +0 | -2.6 | -366.8 | +0 | +0 |
| replace | url-test → fallback | +0 | +0 | -0.5 | — | +2 | +0 |

### Sample JSON Record (`fallback` / `death`, `events` omitted)

```json
{
  "group": "fallback",
  "scenario": "death",
  "affected_node": "a",
  "injections": 38,
  "controller_now": {
    "warmup": "a",
    "fault": "b",
    "restored": "a"
  },
  "probes": {
    "a": 5,
    "b": 5
  },
  "probe_total": 10,
  "probes_by_phase": {
    "init": { "a": 2, "b": 2 },
    "warmup": {},
    "fault": { "a": 2, "b": 2 },
    "restored": { "a": 1, "b": 1 }
  },
  "phases": {
    "warmup": { "requests": 6, "failures": 0, "errors": {}, "exits": { "a": 6 }, "p50_ms": 9.05, "p95_ms": 10.345, "p99_ms": 10.345, "probes": {} },
    "fault": { "requests": 100, "failures": 36, "errors": { "IncompleteReadError": 36 }, "exits": { "b": 64 }, "p50_ms": 19.233, "p95_ms": 23.205, "p99_ms": 29.084, "probes": { "a": 2, "b": 2 } },
    "restored": { "requests": 50, "failures": 0, "errors": {}, "exits": { "b": 16, "a": 34 }, "p50_ms": 9.167, "p95_ms": 22.364, "p99_ms": 31.317, "probes": { "a": 1, "b": 1 } }
  },
  "sites": {
    "alpha.test": { "status": "recovered", "recovery_ms": 1801.403, "failures": 18, "switches": 2 },
    "bravo.test": { "status": "recovered", "recovery_ms": 1802.192, "failures": 18, "switches": 2 }
  },
  "fault_sites": {
    "alpha.test": { "status": "recovered", "recovery_ms": 1801.403, "failures": 18, "switches": 1 },
    "bravo.test": { "status": "recovered", "recovery_ms": 1802.192, "failures": 18, "switches": 1 }
  },
  "unaffected_sites": [],
  "unaffected_site_failures": 0
}
```

Key observations visible in the baseline:

- On `death`, `fallback` recovers **during the fault window** at `1801.4 ms`
  (`36` failures, `2` switches per site as it fails over to `b` and returns to
  `a` after restoration), whereas `url-test` remains on cached `a` for the full
  5 s fault window (`100` failures, `fault_sites` = `not-recovered`).
- On `site-reset` and `pair`, neither `url-test` nor `fallback` switches away
  because direct `/health` probes keep passing (`fault_sites["alpha.test"]` =
  `not-recovered`, `50/50` failures on `alpha.test`), while `bravo.test` sees
  `0` failures (`unaffected_site_failures: 0`).
- On `replace`, `fallback` immediately shifts traffic to replacement exit `c`
  (`exits: {"c": 100}`, `switches: 2/2`), while `url-test` keeps dialing its
  cached exit `a` across the window.
