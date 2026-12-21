#!/usr/bin/env python3
"""Measure rule loaders in fresh Linux processes, not the daemon's allocator.

cargo build --release --locked -p mahoro-rules --example rule_memory
python3 tests/parity/benchmark-rule-memory.py --quick --json-out target/bench/rules.json

Save a copy of target/release/examples/rule_memory before changing the engine,
then pass it as --baseline. Use the same toolchain, profile and flags, e.g.
--no-default-features --features low-memory on BOTH builds. Use --sizes 100
1000000 --rounds 3 for a large paired run. The frozen worker generates both
inputs once per dataset; every measured generation loads those exact bytes.

Heap deltas count requested Rust layouts, excluding allocator overhead and
internal realloc copies. Realloc is one allocation request. RSS, RSS high
water mark (cumulative) and private dirty are absolute process values sampled
at phase boundaries, not heap estimates. Load includes reading the file, not
fixture generation, procfs sampling, lookup checks or timing samples. Index
construction for MRS is fused into decode. Publication models an Arc swap
with a reader pinning and querying the previous generation before reclamation.
Timings include the counting allocator; compare only like-for-like workers.
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
from pathlib import Path


DATASETS = ("domain", "cidr", "mixed", "geosite", "geoip", "mrs-domain", "mrs-cidr")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def freeze(path, destination):
    shutil.copy(path, destination)
    with destination.open("rb") as f:
        os.fsync(f.fileno())
    return digest(destination)


def summarize(load, size, before):
    phases = [load[name] for name in ("decode", "index", "publish", "reclaim") if load[name]]
    peak = max(p["peak_bytes"] for p in phases)
    retained = load["reclaim"]["live_bytes"]
    allocations = load["reclaim"]["live_allocations"]
    return {
        "retained_bytes": retained,
        "bytes_per_rule": retained / size,
        "live_allocations": allocations,
        "allocations_per_rule": allocations / size,
        "peak_bytes": peak,
        "additional_peak_bytes": peak - before,
        "temporary_bytes": peak - max(retained, before),
        "peak_to_retained": peak / retained,
        "total_allocations": sum(p["total_allocations"] for p in phases),
        "requested_bytes": sum(p["requested_bytes"] for p in phases),
        "load_ns": sum(p["elapsed_ns"] for p in phases),
        "lookup_p50_ns": load["lookup_p50_ns"],
        "lookup_p99_ns": load["lookup_p99_ns"],
    }


def measure(directory, args, builds, kind, size):
    params = [kind, str(size), str(args.seed)]
    generator = builds.get("baseline", builds["build"])
    subprocess.run([generator, "generate", *params], cwd=directory, check=True)
    fixtures = {
        name: {"sha256": digest(directory / name), "bytes": (directory / name).stat().st_size}
        for name in ("original", "partial", "malformed")
    }
    rows = []
    for rnd in range(args.rounds):
        for label in reversed(builds) if rnd % 2 else builds:
            cmd = [builds[label], "run", *params, str(args.samples)]
            row = json.loads(subprocess.check_output(cmd, cwd=directory))
            if row["profile"] != "release" or (rows and row["low_memory"] != rows[0]["low_memory"]):
                raise ValueError("use matching release builds")
            before = 0
            for load in row["loads"]:
                load["metrics"] = summarize(load, size, before)
                before = load["metrics"]["retained_bytes"]
            rows.append(dict(row, label=label, round=rnd))

    medians = {}
    for label in builds:
        medians[label] = {}
        for loads in zip(*(r["loads"] for r in rows if r["label"] == label), strict=True):
            operation = loads[0]["operation"]
            metrics = medians[label][operation] = {
                key: statistics.median(load["metrics"][key] for load in loads)
                for key in loads[0]["metrics"]
            }
            print(f"{kind:10} {size:7} {label:8} {operation:12} "
                  f"{metrics['bytes_per_rule']:6.1f} B/rule  {metrics['allocations_per_rule']:5.2f} alloc/rule  "
                  f"{metrics['peak_bytes'] / 2**20:7.2f} MiB peak  {metrics['load_ns'] / 1e6:7.2f} ms  "
                  f"p50/p99 {metrics['lookup_p50_ns']}/{metrics['lookup_p99_ns']} ns")
    return dict(dataset=kind, size=size, fixtures=fixtures, rows=rows, medians=medians)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", type=Path, default=Path("target/release/examples/rule_memory"))
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-rev")
    parser.add_argument("--build-rev")
    parser.add_argument("--json-out", type=Path, required=True)
    parser.add_argument("--quick", action="store_true", help="one round of 100 rules, 256 lookup probes")
    parser.add_argument("--datasets", nargs="+", choices=DATASETS, default=DATASETS)
    parser.add_argument("--sizes", nargs="+", type=int)
    parser.add_argument("--rounds", type=int)
    parser.add_argument("--samples", type=int)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    args.sizes = args.sizes or ([100] if args.quick else [100, 100_000])
    if args.rounds is None:
        args.rounds = 1 if args.quick else 3
    if args.samples is None:
        args.samples = 256 if args.quick else 10_000
    if not all(16 <= n <= 1_000_000 for n in args.sizes) or min(args.samples, args.rounds) < 1:
        parser.error("use 16..1000000 rules and positive sample and round counts")
    if not 0 <= args.seed < 2**32:
        parser.error("seed must be an unsigned 32-bit integer")
    if not Path("/proc/self/smaps_rollup").exists():
        parser.error("requires Linux procfs with smaps_rollup")

    report = {
        "host": platform.platform(), "libc": platform.libc_ver(),
        "rustc": subprocess.check_output(["rustc", "-Vv"], text=True),
        "allocator": "std::alloc::System + Rust layout counters (no allocator overhead)",
        "seed": args.seed, "samples": args.samples, "rounds": args.rounds,
        "builds": {}, "cases": [],
    }
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.json_out.resolve().parent) as tmp:
        directory = Path(tmp)
        builds = {}
        for label in ("baseline", "build"):
            source = getattr(args, label)
            if source:
                builds[label] = directory / label
                report["builds"][label] = {
                    "source": str(source), "revision": getattr(args, label + "_rev"),
                    "sha256": freeze(source, builds[label]),
                }
        for size in args.sizes:
            for kind in args.datasets:
                report["cases"].append(measure(directory, args, builds, kind, size))
    args.json_out.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
