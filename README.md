# Mahoro

[简体中文](README.zh-CN.md) · [Downloads](https://github.com/VOD-Studio/mahoro/releases/latest) · [Benchmarks](docs/benchmarks/mihomo.md) · [Changelog](CHANGELOG.md)

Mahoro is a Rust proxy kernel for clients that use Mihomo configuration files
and the Mihomo controller API. It combines HTTP and SOCKS listeners, DNS,
rule-based routing and TUN in one executable. The version tracks the
[Mihomo compatibility baseline](https://github.com/MetaCubeX/mihomo/tree/v1.19.36).

## Install

Choose a package from the [v1.19.36 release](https://github.com/VOD-Studio/mahoro/releases/tag/v1.19.36).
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
grep '  mahoro-linux-amd64-v1.19.36.tar.gz$' SHA256SUMS.txt | sha256sum -c -
tar -xzf mahoro-linux-amd64-v1.19.36.tar.gz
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

## Mahoro extensions

All `/mahoro/` endpoints require an explicit nonempty Controller secret and
`Authorization: Bearer <secret>` on HTTP(S), or permission to use the local
socket/pipe. They are not available on an unauthenticated TCP listener.

Set `connection-notes: true` to diagnose real flows. `GET /mahoro/notes`
lists recent flow IDs, optional tracker IDs and outcomes, including failed
dials. `GET /mahoro/notes/{id}` accepts either ID. Times are monotonic µs
since admission, rule indices start at one and script durations are µs.
The window holds 256 flows for at most 120 seconds from entry, including open
flows, and resets on reload. Each retains 48 events with proxy labels up to
96 bytes; `omitted` and `evicted` report truncation. Terminal outcomes are
separate. No URL, packet, credentials or HTTP content is retained.

For UDP, the index's `udp_drops` counts admission and queue losses since
reload. A flow's `udp` counters separate target lookup and send errors,
accepted sends (including `empty_sends`), filtered peers, receive errors and
timeouts, replies, and write-back results. `incompatible_family` is checked
after Fake-IP restoration. Zero replies means none observed, not proof of
remote loss. Acceptance by an adapter or local reply queue does not prove
delivery. Embedded hosts can pass `TunFdOptions.health` to track complete
writes, short writes, errors, backpressure and read EOF per TUN attachment,
not per flow.

For more detail, `connection-trace: {enable: true}` independently enables
`GET /mahoro/traces` and `GET /mahoro/traces/{id}`. Unlike notes, a trace
can include source, destination, matched rule and byte totals. When both
are enabled, the note's `tracker` identifies the corresponding trace once
a connection has been established. Both diagnostics are off by default.

### Automatic groups and chained servers

```yaml
proxy-groups:
  - {name: front, type: url-test, proxies: [A, B], chain-health: true}
  - {name: adaptive, type: smart, proxies: [A, B], tolerance: 15}
```

With `chain-health: true` on `url-test` or `fallback`, a proxy using
`dialer-proxy: front` can avoid a bad **member / landing server** pair.
Two passive failures within 15 s trigger 1–60 s exponential backoff.
After cooldown only one trial is admitted. A successful URL check through
the landing proxy can recover early; testing A alone cannot. Failure of
two distinct carriers pauses that landing for 2 s instead of ejecting the
group. A manual pin never authorizes substitution. The group keeps up to
128 landing endpoints and 32 carrier records each, expiring after 5 min.

`type: smart` includes chain health. It starts with URL probes (configuration
order on ties), then combines successful dial time and upload-to-first-reply
time with site affinity. It keeps 512 recent sites in memory (128 in low
memory), up to 16 samples by member per site. Latency decays toward probe
cost over 120 s. Switching requires a 1 s hold and an advantage exceeding
`tolerance` in ms, with an 8 ms floor and a relative jitter allowance.
Two failures before reply suspend only that member for that site for 3 s.
Cancellation is not a failure. UDP uses probe order among UDP-capable
members, not TCP response history. `PUT /proxies/{name}` pins a member;
`DELETE` clears the pin. No eligible member means a dial error, never
an implicit DIRECT. When all members are unavailable Smart requests at
most one extra provider check per 15 s, never a probe of the user's site.
The displayed `now` is the non-site preference.

Authenticated `GET /mahoro/groups/{name}/health` returns pair reasons,
remaining cooldown and expiry, and the last Smart decision reason without
site keys. Use connection notes for a particular flow. Omit both extensions
for normal Mihomo group behavior.

### DNS response rules

```yaml
dns:
  enable: true
  enhanced-mode: fake-ip
  response-rules:
    - {domain: '+.video.test', types: [AAAA, HTTPS, SVCB, 65401], action: nodata}
    - {domain: local.test, action: fixed, address: 192.0.2.8, ttl: 37}
    - {domain: leased.test, types: [A], action: fake-ip}
    - {geosite: cn, action: forward}
    - {rule-set: blocked, action: refused}
```

For client IN queries, Hosts wins (aliases continue with their target), then
the first matching response rule, then the usual FakeIP filter and upstream
policy/cache. Local replies bypass that cache. `forward` skips FakeIP;
`fake-ip` uses the existing address pool and TTL even for filtered names.
Omit `types` for compatible records. Fixed answers use their own family
and default to 60 seconds. Specify one selector and define any referenced
domain or classical rule provider. Internal proxy, bootstrap, routing, ECH
and Controller `/dns/query` requests bypass these rules.

### Request routing

```yaml
http-engine:
  enable: true
  hostname: [example.org]
  request-rules:
    - 'URL-REGEX,^https?://example\.org/private/,REJECT'
    - 'USER-AGENT,Player/*,Media'
```

Define `Media` as a proxy or group. The first matching request rule wins
after rewrites and scripts. An explicit listener policy wins over these
rules. Use Rust regex for URLs and case-insensitive whole-value `*` and `?`
globs for User-Agent. `REJECT` returns 403; `REJECT-DROP` closes H1 or
resets the H2 stream. Nonmatches use connection rules. Mutable chains use
fresh upstream connections. Authorized TLS interception can use these rules
without enabling plaintext HTTP. They do not inspect opaque traffic, raw
fallbacks or internal dials. Requires the MITM feature.

### Offline checks, preview and refresh

```sh
mahoro --lint -f config.yaml --json
mahoro route test -f config.yaml '{"host":"example.org","port":443,"explain":true}'
mahoro compose preview recipe.yaml incoming.yaml
mahoro compose apply recipe.yaml incoming.yaml
```

For a detailed offline report with related locations and strict mode,
use [`mahoro lint`](docs/config-lint.md) (`schema_version`, `summary`,
`findings`). Both forms accept a positional file or `-f -`. No downloads,
scripts, cache writes or listeners. Compact output (`--lint` or
`lint --compact`) uses JSON v1 with `version`, `truncated` and up
to 1,024 `diagnostics` with code, severity, path, message, line, column and
applicable `rule`/`previous_rule`. Coordinates and rule numbers start at
one, unknown locations are null, path indices start at zero. Unavailable
remote data is informational. Exit 0 includes warnings, 1 means config
errors, 2 means input/usage errors. Keep `-t` for full validation.

Send the same JSON to `POST /mahoro/route/test` for live state. Specify
`ip` **or** `host` plus `port`; optional `network` (tcp/udp), `source`
(address:port), `inbound`, `listener`, `process`, `process-path`, `uid`
and either `policy` or `sub-rules`. By default missing DNS, FakeIP or
process information can produce `unknown`, not a guessed DIRECT result.
`lookup: true` permits DNS and OS process lookup. No destination dial,
tracker, hit counters or selection feedback. The CLI uses only local
provider data; the Controller can see live leases and selections. Rule
numbers count disabled and skipped slots in the final table, starting at
one; zero means no matching rule. Explanations are bounded, not a log of
every candidate eliminated by an index. This is a prediction, not a guarantee.

Example trusted recipe for replacing selected sections of a whole profile:

```yaml
base: config.yaml
home: .
allow: [proxies, proxy-groups, rules]
patches:
  - {op: prepend, path: [rules], value: ['DOMAIN,local.example,DIRECT']}
```

Each refresh starts from `base`. Other incoming sections are withheld;
unsafe nested imports, missing grants and invalid input abort before apply.
See `mahoro compose --help` for grants, limits and patches. Fetch successfully
to a file first: stdin (`-`) cannot detect an upstream program failing after
writing valid YAML. Preview shows a redacted diff. Apply sends the validated
document once to the trusted base's authenticated loopback Controller and
changes live state only. A lost response leaves the outcome unknown.

### Optional resource and history controls

```yaml
memory-watchdog: {enable: true, budget-bytes: 134217728, sample-interval-ms: 2000, host-ttl-ms: 30000, critical-jobs: 1, report-only: false}
logbook: {enable: true, max-age-secs: 604800, max-bytes: 1048576}
traffic-ledger: {enable: true, track-host: false, track-application: false, utc-offset-minutes: 0, retention-days: 30, max-keys-per-day: 64, flush-interval-secs: 30}
```

All three are off by default. The watchdog takes the highest of RSS/budget,
finite Linux cgroup pressure and a fresh host floor. Missing readings abstain.
Elevated/high/critical enter at 70/85/95%, recover one level after three
samples below 65/80/90%. Idle buffer classes are capped at 16 KiB/4 KiB/0;
expired DNS entries go first, then half/quarter DNS and capture budgets.
Critical pauses new captures and optional DNS retries and limits scheduled
work, not forwarding, FakeIP leases, TLS validation or interception policy.
`GET /mahoro/memory-watchdog` reports budgets and 32 transitions. Embedded
hosts start the watchdog on the committed tunnel, call `notify_host(Level::Critical)`
before the TTL expires to renew, send `Normal` to release and reacquire
after reload. Stop the old watcher on replacement.

`GET /mahoro/logbook?kind=dns-outage&limit=50` returns newest events first;
pass `cursor` from `next_cursor` (1–200 per page). Stores event codes,
timestamps and counts, not messages. Repeated failures coalesce for 60 s.
Default retention is seven days and 1 MiB logical event data (256 KiB in
low-memory); queues hold 256 or 64 events. Inspect drop/write failure counters.
The next startup reports an open previous session after an abnormal stop.

`GET /mahoro/traffic-ledger?from=2026-01-01&to=2026-01-07&group-by=front-hop`
uses inclusive dates (default today, max 31 days) and a fixed UTC offset,
not DST. Independent groups: `total`, `policy`, `leaf`, `front-hop`,
`interface`, `host`, `application`. Opens count on their opening day;
bytes follow transfer day/interface. Empty labels indicate unknown, null
means overflow. Retain 1–90 days, 1–512 keys per group/day (product ≤4096),
flush every 1–3600 s; a crash can lose pending bytes. Host and app consent
are independent: normalized ASCII DNS names and process basenames only.
Disabling a dimension hides history and drops its pending deltas, not
committed rows. Send `DELETE` without filters to either history endpoint
to clear that history while enabled, without clearing other cache data.

[OpenWrt packages, safe rollout and LuCI](openwrt/README.md)

With no listening Controller (including TLS, Unix sockets and named pipes)
and no notes, logbook or ledger, the daemon skips display metadata on new
flows. Enabling a Controller later shows new flows and surviving detailed
ones, not reconstructed records. Totals and close-all still cover every
flow. Embedded hosts always get full tracking.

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

`proto-tailscale` uses the official [Tailscale Rust SDK](https://github.com/tailscale/tailscale-rs)
with Mahoro's networking and sign-in hooks. Embedded clients can enable
`embed` and `proto-tailscale` on `mahoro-outbound` without copying Tailscale
patches into their Cargo workspace or setting an experimental environment
variable. The outbound connects to peers; it does not publish local ports.
Tailnets that require Tailnet Lock are not supported.

See the [test guide](tests/README.md) for interoperability checks and
[contributor guide](AGENTS.md) for workspace conventions.

## License

Mahoro is licensed under [GPL-3.0-only](LICENSE). Thanks to
[Mihomo](https://github.com/MetaCubeX/mihomo) and the upstream protocol
implementations. Individual components retain their own license notices.
