#!/usr/bin/env python3
"""Measure held embedded trackers, NOT sockets, relay buffers or UDP associations.

cargo build --release --offline --locked -p mahoro-core --features embed --example observer_memory
python3 tests/parity/benchmark-observer-memory.py --json-out target/bench/observer.json
Repeat with --allocations and another output file (glibc and cc required).
For low-memory use --no-default-features --features embed,low-memory instead.
Freeze a same-profile example as --baseline for alternating paired runs.

Linux, Python 3.11+. Every combination starts a fresh, synchronous worker.
Shapes are cumulative: bare includes the tracker, addresses and cancellation;
metadata adds host, inbound and process labels; rules adds rule and payload;
full adds proxy and provider chains. All modes use the same embed binary.
Observer retains only counters; snapshot adds one live, non-serialized snapshot
per level, sampled before validation/drop. Setup includes fixture construction
and accounting checks. Process memory after release includes allocator history.
"""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import select
import statistics
import subprocess
import tempfile


live = runpy.run_path(str(Path(__file__).with_name("benchmark-connection-memory.py")))
MODES = ("none", "observer", "snapshot")
SHAPES = ("bare", "metadata", "rules", "full")


def summarize(row):
    levels = row["levels"]
    counts = [item["held"]["live"] for item in levels]
    metrics = {"peak_rss_bytes": row["dropped"]["peak_rss_bytes"]}
    for key in ("private_bytes", "private_dirty_bytes", "anonymous_bytes", "rss_bytes",
                "live_usable_bytes", "live_blocks"):
        if key not in row["fixed"]:
            continue
        held = [item["held"][key] for item in levels]
        metrics[f"{key}_per_tracker"] = statistics.linear_regression(counts, held).slope
        if row["mode"] == "snapshot":
            extra = [item["snapshot"][key] - item["held"][key] for item in levels]
            metrics[f"snapshot_extra_{key}_per_tracker"] = statistics.linear_regression(counts, extra).slope
        # The empty manager can retain map capacity. Distinguish this from
        # what remains in the process after dropping the entire tunnel.
        metrics[f"drained_minus_fixed_{key}"] = row["drained"][key] - row["fixed"][key]
        metrics[f"dropped_minus_base_{key}"] = row["dropped"][key] - row["base"][key]

    before = row["fixed"]
    setup, snapshots = [], []
    for item in levels:
        setup.append((before, item["held"]))
        if "snapshot" in item:
            snapshots.append((item["held"], item["snapshot"]))
        before = item.get("released", item["held"])
    for phase, pairs, n in (("setup", setup, counts[-1]), ("snapshot", snapshots, sum(counts))):
        if not pairs:
            continue
        if "ns" in before:
            metrics[f"{phase}_ns_per_tracker"] = sum(b["ns"] for _, b in pairs) / n
            metrics[f"{phase}_cpu_ms"] = sum(b["cpu_ms"] - a["cpu_ms"] for a, b in pairs)
        else:
            for key in ("allocations", "requested_bytes"):
                metrics[f"{phase}_{key}_per_tracker"] = sum(b[key] - a[key] for a, b in pairs) / n
    return metrics


def run(binary, library, args, row):
    cmd = [binary, "--sync", row["mode"], row["workload"], row["shape"], *map(str, args.levels)]
    with ExitStack() as stack:
        counter = stack.enter_context(live["probe"]["measure"](library)) if library else None
        env = {**os.environ, **counter.env} if counter else None
        worker = stack.enter_context(subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
        stack.callback(worker.kill)

        def point(phase, count):
            if not select.select([worker.stdout], [], [], 30)[0]:
                raise TimeoutError(f"worker stalled before {phase}")
            line = worker.stdout.readline()
            if not line:
                raise RuntimeError(f"worker exited before {phase}: {worker.wait(timeout=5)}")
            data = json.loads(line)
            if (data.pop("phase"), data["live"]) != (phase, count):
                raise ValueError(f"expected {phase} at {count}, got {line!r}")
            profile = "low-memory" if data.pop("low_memory") else "default"
            if row.setdefault("profile", profile) != profile:
                raise ValueError("inconsistent worker profile")
            if counter:
                del data["ns"]
            data.update(live["sample"](worker.pid, counter))
            worker.stdin.write(b"\n")
            worker.stdin.flush()
            return data

        row["base"] = point("base", 0)
        row["fixed"] = point("fixed", 0)
        row["levels"] = []
        for count in args.levels:
            item = {"held": point("held", count)}
            if row["mode"] == "snapshot":
                item["snapshot"] = point("snapshot", count)
                item["released"] = point("released", count)
            row["levels"].append(item)
        row["drained"] = point("drained", 0)
        row["dropped"] = point("dropped", 0)
        # Replacement and reentrant close checks run after the last memory sample.
        if status := worker.wait(timeout=10):
            raise subprocess.CalledProcessError(status, cmd)
    row["metrics"] = summarize(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", type=Path, default=Path("target/release/examples/observer_memory"))
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--levels", nargs="+", type=int)
    parser.add_argument("--modes", nargs="+", choices=MODES, default=MODES)
    parser.add_argument("--shapes", nargs="+", choices=SHAPES, default=SHAPES)
    parser.add_argument("--workloads", nargs="+", choices=live["WORKLOADS"], default=live["WORKLOADS"])
    parser.add_argument("--allocations", action="store_true", help="instrumented run only, no timings")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--quick", action="store_true", help="small smoke workload, not a performance verdict")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    args.levels = args.levels or ([2, 4, 8] if args.quick else [128, 512, 2048])
    if args.rounds < 1 or len(args.levels) < 2 or args.levels != sorted(set(args.levels)) or args.levels[0] < 1:
        parser.error("need positive rounds and at least two increasing positive levels")
    if "mixed" in args.workloads and any(n % 2 for n in args.levels):
        parser.error("mixed workload requires even levels (50:50 TCP:UDP metadata)")
    binaries = {"baseline": args.baseline} if args.baseline else {}
    binaries["build"] = args.build
    result = {"schema": 1, "status": "incomplete", "date": datetime.now(timezone.utc).isoformat(),
              "host": platform.platform(), "libc": platform.libc_ver(), "sha256": {},
              "settings": {k: v for k, v in vars(args).items() if k not in ("build", "baseline", "json_out")},
              "runs": []}
    for name, binary in binaries.items():
        with binary.open("rb") as stream:
            os.fsync(stream.fileno())
            result["sha256"][name] = hashlib.file_digest(stream, "sha256").hexdigest()
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        library = live["probe"]["build"](tmp) if args.allocations else None
        order = list(binaries)
        try:
            for index in range(args.rounds):
                for workload in args.workloads:
                    for shape in args.shapes:
                        for mode in args.modes:
                            for name in order:
                                row = dict(round=index, name=name, workload=workload, shape=shape, mode=mode)
                                run(binaries[name].resolve(), library, args, row)
                                if result.setdefault("profile", row["profile"]) != row["profile"]:
                                    raise ValueError("use matching low-memory features for paired builds")
                                result["runs"].append(row)
                                key = "live_usable_bytes_per_tracker" if library else "private_dirty_bytes_per_tracker"
                                print(index + 1, name, workload, shape, mode, key, round(row["metrics"][key], 2))
                order.reverse()
            result["status"] = "smoke" if args.quick else "complete"
        finally:
            args.json_out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    main()
