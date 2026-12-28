#!/usr/bin/env python3
"""Measure idle Mahoro connection costs, not throughput (Linux, Python 3.11+).

For large runs use an isolated loopback namespace, without sudo:
  unshare --user --map-root-user --net sh -ec 'ip link set lo up; exec "$@"' sh \
    python3 tests/parity/benchmark-connection-memory.py --baseline /path/to/frozen \
    --build target/release/mahoro --rounds 2 --json-out target/bench/live.json
Repeat with --allocations and a different output path for glibc ABI counters;
these runs do not publish timings. Repeat both with --profile low-memory and
the corresponding pair of low-memory binaries. Use --quick for small smoke
runs. Add --expiry --workloads udp to check the real 60s UDP deadline.
Add --soak-cycles 120 to repeat the smallest level, reload and drain in
the same process, sampling after each recovery interval.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import runpy
import socket
import statistics
import tempfile
import time


CASES = Path(__file__).resolve().parent
probe = runpy.run_path(str(CASES / "benchmark-allocations.py"))
work = runpy.run_path(str(CASES / "connection-workload.py"))
daemon = runpy.run_path(str(CASES / "controller-sighup-parity.py"))["daemon"]
percentile = runpy.run_path(str(CASES / "benchmark-vs-mihomo.py"))["percentile"]
MODES = ("headless", "idle", "poll")
WORKLOADS = ("tcp", "udp", "mixed")


def preflight(args):
    maximum = args.levels[-1]
    limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    # On Linux a DIRECT TCP relay can hold two sockets and two splice pipes
    # (four more descriptors). The generator needs only the two endpoints.
    cost = {"tcp": 6, "udp": 1, "mixed": 3.5}
    required = int(maximum * max(cost[w] for w in args.workloads)) + 128
    if limit != resource.RLIM_INFINITY and limit < required:
        raise ValueError(f"need ulimit -n >= {required}, got {limit}")
    ipv4 = Path("/proc/sys/net/ipv4")
    first, last = map(int, (ipv4 / "ip_local_port_range").read_text().split())
    reserved = 0
    for ports in (ipv4 / "ip_local_reserved_ports").read_text().strip().split(","):
        if ports:
            low, _, high = ports.partition("-")
            reserved += max(0, min(last, int(high or low)) - max(first, int(low)) + 1)
    available = last - first + 1 - reserved
    # One port each for the client and daemon outbound. UDP sockets in
    # particular cannot share an ephemeral port merely by varying the target.
    if available < 2 * maximum + 128:
        raise ValueError(f"need at least {2 * maximum + 128} non-reserved ephemeral ports, got {available}")
    isolated = {name for _, name in socket.if_nameindex()} == {"lo"}
    launches = args.rounds * (1 + bool(args.baseline)) * len(args.modes) * len(args.workloads)
    # Include reopens after expiry, cancellation, churn and HTTP snapshots.
    budget = (6 if args.expiry else 4) * maximum + args.polls * (len(args.levels) + 1) + 32
    budget += args.soak_cycles * (2 * args.levels[0] + args.polls + 12)
    if not isolated and launches * budget > 4096:
        raise ValueError("large run requires a loopback-only namespace; see --help")
    return {"nofile": limit, "ephemeral_ports": available, "loopback_only": isolated,
            "conntrack_per_launch": budget}


def check_conntrack(budget):
    # A private namespace may not track loopback at all. Check actual headroom
    # before each daemon instead of charging past runs against it indefinitely.
    netfilter = Path("/proc/sys/net/netfilter")
    count = netfilter / "nf_conntrack_count"
    if count.exists():
        free = int((netfilter / "nf_conntrack_max").read_text()) - int(count.read_text())
        if budget > free * 0.8:
            raise RuntimeError(f"insufficient conntrack headroom: budget {budget}, free {free}")


def cpu_ms(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return sum(map(int, fields[11:13])) * 1000 / os.sysconf("SC_CLK_TCK")


def sample(pid, counter):
    root = Path("/proc", str(pid))
    mem = {}
    for path in (root / "smaps_rollup", root / "status"):
        for line in path.read_text().splitlines():
            name, _, value = line.partition(":")
            if name in ("Rss", "Private_Clean", "Private_Dirty", "Anonymous", "VmHWM"):
                mem[name] = int(value.split()[0]) * 1024
    fds = Counter(link.partition(":")[0] for link in work["descriptors"](root))
    result = {"private_bytes": mem["Private_Clean"] + mem["Private_Dirty"],
              "private_dirty_bytes": mem["Private_Dirty"], "anonymous_bytes": mem["Anonymous"],
              "rss_bytes": mem["Rss"], "peak_rss_bytes": mem["VmHWM"],
              "fds": fds.total(), "socket_fds": fds["socket"], "pipe_fds": fds["pipe"]}
    if counter:
        result.update(counter.snapshot())
    else:
        result["cpu_ms"] = cpu_ms(pid)
    return result


def measure_phase(pid, counter, operation):
    if counter:
        before = counter.snapshot()
        operation()
        after = counter.snapshot()
        return {key: after[key] - before[key] for key in ("allocations", "requested_bytes")}
    cpu = cpu_ms(pid)
    generator = time.process_time_ns()
    start = time.perf_counter_ns()
    operation()
    return {"wall_ms": (time.perf_counter_ns() - start) / 1e6,
            "generator_cpu_ms": (time.process_time_ns() - generator) / 1e6,
            "cpu_ms": cpu_ms(pid) - cpu}


def grow(load, process, counter, args, row, level):
    timings = {"tcp": [], "udp": []}

    def open_batch():
        for index in range(len(load.flows), level):
            kind = row["workload"]
            if kind == "mixed":
                kind = ("tcp", "udp")[index % 2]
            if counter:
                load.open(kind)
            else:
                start = time.perf_counter_ns()
                load.open(kind)
                timings[kind].append((time.perf_counter_ns() - start) / 1000)

    setup = measure_phase(process.pid, counter, open_batch)
    for kind, values in timings.items():
        if values:
            setup[kind] = {f"p{p}_us": percentile(values, p) for p in (50, 99)}
    time.sleep(args.idle_ms / 1000)
    counts = load.verify_sockets(process)
    result = {**counts, "live": sum(counts.values()), "setup": setup}
    if row["mode"] == "poll":
        def poll():
            for _ in range(args.polls):
                load.snapshot()

        result["before_poll"] = sample(process.pid, counter)
        result["poll"] = measure_phase(process.pid, counter, poll)
        load.verify_sockets(process)
    result["retained"] = sample(process.pid, counter)
    return result


def summarize(row):
    levels = row["levels"]
    x = [s["live"] for s in levels]
    measures = ["private_bytes", "private_dirty_bytes", "anonymous_bytes", "rss_bytes"]
    if "live_usable_bytes" in row["fixed"]:
        measures.extend(["live_usable_bytes", "live_blocks"])
    metrics = {}
    for key in measures:
        # Fit only positive, verified counts. Startup and the first-use jump
        # are not billed as an incremental cost for every additional flow.
        y = [s["retained"][key] for s in levels]
        metrics[f"{key}_per_flow"] = statistics.linear_regression(x, y).slope
        metrics[f"residual_{key}"] = row["recovered"][key] - row["fixed"][key]
    for phase in ("setup", "poll"):
        if phase not in levels[0]:
            continue
        for key, value in levels[0][phase].items():
            if isinstance(value, (float, int)):
                total = sum(s[phase][key] for s in levels)
                metrics[f"{phase}_{key}"] = total
                if phase == "setup":
                    metrics[f"setup_{key}_per_flow"] = total / x[-1]
    # Linux's approximate VmHWM can lag a smaps_rollup sample, even after
    # recovery. Never publish a peak lower than an observed resident set.
    samples = [row["startup"], row["fixed"], *row["reloads"], row["first_drain"],
               row["drained"], row["recovered"]]
    for level in (*levels, row["churn"]):
        samples.append(level["retained"])
        if "before_poll" in level:
            samples.append(level["before_poll"])
    if cycles := row.get("soak"):
        for cycle in cycles:
            samples.extend((cycle["loaded"], cycle["recovered"]))
        first, last = cycles[0]["recovered"], cycles[-1]["recovered"]
        for key in ("rss_bytes", "anonymous_bytes", "live_usable_bytes", "live_blocks"):
            if key in last:
                metrics[f"soak_delta_{key}"] = last[key] - first[key]
    metrics["peak_rss_bytes"] = max(max(s["rss_bytes"], s["peak_rss_bytes"]) for s in samples)
    return metrics


def soak(load, process, counter, args, row):
    # Compare identical working sets in one process, including listener count.
    start = time.monotonic()
    samples = row["soak"] = []
    for _ in range(args.soak_cycles):
        scans = load.socket_scan_ns
        level = grow(load, process, counter, args, row, args.levels[0])
        cycle = {"setup": level["setup"], "loaded": level["retained"], "post_reload_exchange": []}
        if "poll" in level:
            cycle["poll"] = level["poll"]
        for load.http in (True, False):
            load.reload(process)
            cycle["post_reload_exchange"].append(measure_phase(process.pid, counter, load.refresh))
        load.drain(process, row["mode"] == "headless")
        time.sleep(args.recovery_ms / 1000)
        load.verify_sockets(process)
        # /proc/net/tcp includes TIME_WAIT entries from previous cycles. Do
        # not attribute the generator's growing table scans to the daemon.
        if not counter:
            cycle["socket_scan_ms"] = (load.socket_scan_ns - scans) / 1e6
        cycle["recovered"] = sample(process.pid, counter)
        cycle["elapsed_s"] = time.monotonic() - start
        samples.append(cycle)


def run(binary, library, args, row):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-live-")))
        headless = row["mode"] == "headless"
        counter = stack.enter_context(probe["measure"](library)) if library else None
        load = work["Workload"](stack, home / "config.yaml", headless)
        process, _ = stack.enter_context(daemon(binary, home, ["-f", load.path],
                                               env=counter.env if counter else None))
        load.verify_sockets(process, wait=True)
        row["startup"] = sample(process.pid, counter)
        time.sleep(args.idle_ms / 1000)
        row["fixed"] = sample(process.pid, counter)
        row["levels"] = []
        for level in args.levels:
            row["levels"].append(grow(load, process, counter, args, row, level))
        if not headless:
            # Idle mode takes its first /connections snapshot only after the
            # last retained sample, so serialization cannot bias its slope.
            load.snapshot()
        row["reloads"] = []
        for _ in range(2):
            load.http = not load.http
            load.reload(process)
            load.refresh()
            if not headless:
                load.snapshot()
            row["reloads"].append(sample(process.pid, counter))
        if args.expiry and row["workload"] != "tcp":
            row["udp_idle_seconds"] = load.expire(process)
        load.churn(process)
        row["first_drain_totals"] = load.drain(process, headless)
        row["first_drain"] = sample(process.pid, counter)
        # Refill the entire working set after all prior sockets and trackers
        # have drained. Keep churn out of the rising-level slope.
        row["churn"] = grow(load, process, counter, args, row, args.levels[-1])
        row["totals"] = load.drain(process, headless)
        row["drained"] = sample(process.pid, counter)
        time.sleep(args.recovery_ms / 1000)
        row["remaining"] = load.verify_sockets(process)
        row["recovered"] = sample(process.pid, counter)
        if args.soak_cycles:
            soak(load, process, counter, args, row)
        row["metrics"] = summarize(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", type=Path, default=Path("target/release/mahoro"))
    parser.add_argument("--baseline", type=Path, help="frozen Mahoro binary, same profile as --build")
    parser.add_argument("--profile", choices=("default", "low-memory"), default="default", help="artifact label")
    parser.add_argument("--rounds", type=int, default=1, help="rotate launch order between rounds")
    parser.add_argument("--levels", type=int, nargs="+", help="increasing live counts (default 128 512 2048)")
    parser.add_argument("--modes", choices=MODES, nargs="+", default=MODES)
    parser.add_argument("--workloads", choices=WORKLOADS, nargs="+", default=WORKLOADS)
    parser.add_argument("--polls", type=int, default=3, help="verified /connections requests per polling level")
    parser.add_argument("--idle-ms", type=int, help="settling time per level (default 100)")
    parser.add_argument("--recovery-ms", type=int, help="settling time after drain (default 500)")
    parser.add_argument("--soak-cycles", type=int, default=0, help="extra grow/reload/drain cycles after recovery")
    parser.add_argument("--expiry", action="store_true", help="also wait for actual 60s UDP expiry and re-open")
    parser.add_argument("--allocations", action="store_true", help="instrumented run only (glibc and cc required)")
    parser.add_argument("--quick", action="store_true", help="small smoke workload, not a performance verdict")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("do not disable workload integrity assertions with -O")
    if not args.levels:
        args.levels = [2, 4, 8] if args.quick else [128, 512, 2048]
    if args.idle_ms is None:
        args.idle_ms = 20 if args.quick else 100
    if args.recovery_ms is None:
        args.recovery_ms = 20 if args.quick else 500
    if len(args.levels) < 2 or args.levels != sorted(set(args.levels)) or args.levels[0] <= 0:
        parser.error("need at least two positive increasing levels")
    if "mixed" in args.workloads and any(n % 2 for n in args.levels):
        parser.error("mixed workload requires even levels (50:50 TCP:UDP)")
    if min(args.rounds, args.polls) < 1 or min(args.idle_ms, args.recovery_ms, args.soak_cycles) < 0:
        parser.error("need positive rounds/polls and nonnegative idle/recovery times and soak cycles")
    if args.expiry and set(args.workloads) == {"tcp"}:
        parser.error("--expiry requires a UDP or mixed workload")
    try:
        limits = preflight(args)
    except ValueError as error:
        parser.error(str(error))
    binaries = {"baseline": args.baseline} if args.baseline else {}
    binaries["build"] = args.build
    digests = {}
    for name, binary in binaries.items():
        with binary.open("rb") as stream:
            os.fsync(stream.fileno())  # exclude dirty executable mappings after a fresh link
            digests[name] = hashlib.file_digest(stream, "sha256").hexdigest()
    result = {"schema": 1, "status": "incomplete", "date": datetime.now(timezone.utc).isoformat(),
              "host": platform.platform(), "libc": platform.libc_ver(), "limits": limits, "sha256": digests,
              "settings": {k: v for k, v in vars(args).items() if k not in ("build", "baseline", "json_out")},
              "runs": []}
    args.json_out.parent.mkdir(exist_ok=True, parents=True)

    def publish():
        args.json_out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")

    publish()
    with tempfile.TemporaryDirectory() as tmp:
        library = probe["build"](tmp) if args.allocations else None
        order = list(binaries)
        for index in range(args.rounds):
            for workload in args.workloads:
                for mode in args.modes:
                    for name in order:
                        check_conntrack(limits["conntrack_per_launch"])
                        row = {"round": index, "name": name, "workload": workload, "mode": mode}
                        result["runs"].append(row)
                        try:
                            run(binaries[name].resolve(), library, args, row)
                        finally:
                            publish()
                        key = "live_usable_bytes_per_flow" if library else "private_dirty_bytes_per_flow"
                        print(index + 1, name, workload, mode, key, round(row["metrics"][key], 2), flush=True)
            order.reverse()
    result["status"] = "smoke" if args.quick else "complete"
    publish()


if __name__ == "__main__":
    main()
