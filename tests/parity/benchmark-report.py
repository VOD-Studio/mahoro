#!/usr/bin/env python3
"""Compare benchmark summaries in chronological order, optionally selecting metrics."""

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import platform
import statistics
import sys
from datetime import datetime, timezone


ROLES = ("baseline", "build", "mihomo")
KERNELS = ("mahoro", "mihomo", "concord")
# Percentage change vs the frozen Mahoro baseline. Mihomo is informational only.
LIMITS = {"size": 1, "memory": 5, "cpu": 10, "throughput": 10, "latency": 15, "tail": 30}


def parse_limits(overrides):
    limits = LIMITS.copy()
    for option in overrides:
        group, _, value = option.partition("=")
        if group not in limits:
            raise ValueError(f"unknown limit {group!r}; choose from {', '.join(limits)}")
        percent = float(value)
        if not math.isfinite(percent) or percent < 0:
            raise ValueError(f"invalid tolerance: {option}")
        limits[group] = percent
    return limits


def category(metric):
    if metric == "size_bytes":
        return "size"
    if metric.endswith("_kib"):
        return "memory"
    if metric.endswith("cpu_ms"):
        return "cpu"
    if metric.endswith(("_MiB_s", "_qps")):
        return "throughput"
    if metric.endswith(("_ms", "_us")):
        return "tail" if "_p99_" in metric or "_p95_" in metric else "latency"
    raise ValueError(f"no comparison policy for {metric}")


def comparison_roles(kernels, meow):
    if meow and not kernels:
        raise ValueError("meow requires a kernel comparison")
    return (*KERNELS, "meow") if meow else KERNELS if kernels else ROLES


def score(rows, rounds, limits, *, quick=False, kernels=False, meow=False):
    roles = comparison_roles(kernels, meow)
    # Compare by round, never by file position: launch order rotates each round.
    runs = {(row["round"], row["name"]): row["metrics"] for row in rows}
    expected = {(i, name) for i in range(rounds) for name in roles}
    if rounds < 1 or len(runs) != len(rows) or runs.keys() != expected:
        raise ValueError("missing or duplicate benchmark runs")
    if any(row["failures"] for row in rows):
        raise ValueError("failed workloads")
    metrics = runs[0, roles[0]].keys()
    for (i, name), values in runs.items():
        required = {key for key in metrics if kernels or name != "mihomo" or not key.startswith("mitm_")}
        if not values or values.keys() != required:
            raise ValueError(f"round {i} {name}: inconsistent metrics: {values.keys() ^ required}")
        for key, value in values.items():
            if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
                raise ValueError(f"round {i} {name}: invalid {key}: {value!r}")

    results = {}
    for key in metrics:
        group = category(key)
        samples = {name: [runs[i, name][key] for i in range(rounds)]
                   for name in roles if key in runs[0, name]}
        medians = {name: statistics.median(values) for name, values in samples.items()}
        if kernels:
            results[key] = {**medians, "category": group}
            continue
        limit = limits[group]
        # /proc/<pid>/stat is quantized. Don't gate a short phase on two ticks.
        floor = 20 if group == "cpu" and limit else 0
        if key.startswith("soak_growth_") and limit:
            floor = 1024  # Ignore page-level noise when the baseline shows no net growth.
        direction = -1 if group == "throughput" else 1

        def exceeds(before, after):
            return direction * (after - before) > max(floor, before * limit / 100)

        base, build = medians["baseline"], medians["build"]
        breaches = sum(exceeds(a, b) for a, b in zip(samples["baseline"], samples["build"], strict=True))
        results[key] = {**medians, "category": group, "breaches": breaches,
                        "change_pct": (build - base) * 100 / base if base else None,
                        "regression": not quick and breaches * 2 > rounds and exceeds(base, build)}
    return results


def metadata(binaries, args, limits):
    digests = {}
    for role, path in binaries.items():
        with path.open("rb") as stream:
            digests[role] = hashlib.file_digest(stream, "sha256").hexdigest()
    cpu = next((s.split(":", 1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                if s.startswith("model name")), platform.machine())
    return {"schema": 1, "date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "host": platform.platform(), "cpu": cpu, "sha256": digests,
            "build_rev": args.build_rev, "rounds": args.rounds, "quick": args.quick,
            **({"concord_rev": args.concord_rev} if args.concord else
               {"baseline_rev": args.baseline_rev, "limits_pct": limits}),
            "status": "incomplete", "metrics": {}}


def display(value):
    return "" if value is None else str(round(value, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("summaries", nargs="+", type=Path)
    parser.add_argument("--metric", action="append", help="exact metric name; repeatable")
    parser.add_argument("--markdown", action="store_true", help="render one run for the Actions summary")
    args = parser.parse_args()
    if args.markdown and len(args.summaries) != 1:
        parser.error("--markdown needs one summary")
    reports = [json.loads(path.read_text()) for path in args.summaries]
    for report in reports:
        if not isinstance(report, dict) or report.get("schema") != 1:
            parser.error("expected *.summary.json files")
        if not report["metrics"]:
            if args.markdown:
                print("## Benchmark incomplete\n\nNo score. Inspect the raw workload failures in the artifact.")
                return
            parser.error("incomplete benchmark; no score")
        missing = set(args.metric or ()) - report["metrics"].keys()
        if missing:
            parser.error(f"missing metrics: {sorted(missing)}")
    kernels = "concord" in reports[0]["sha256"]
    meow = "meow" in reports[0]["sha256"]
    if any(("concord" in report["sha256"], "meow" in report["sha256"]) != (kernels, meow) for report in reports):
        parser.error("compare different kernel sets and regression summaries separately")
    roles = comparison_roles(kernels, meow)
    revisions = ({"build_rev": "mahoro", "concord_rev": "concord"} if kernels else
                 {"baseline_rev": "baseline", "build_rev": "build"})
    if meow:
        revisions["meow_rev"] = "meow"
    fields = ["metric", *roles]
    if not kernels:
        fields.extend(["change_pct", "limit_pct", "breaches", "regression"])
    writer = csv.writer(sys.stdout, lineterminator="\n")
    if not args.markdown:
        writer.writerow(["date", "host", "cpu", *revisions, "status", *fields])
    for report in sorted(reports, key=lambda item: item["date"]):
        if args.markdown:
            print(f"## Benchmark: {report['status']} · rounds: {report['rounds']}\n")
            print("| " + " | ".join(fields) + " |")
            print("|" + "---|" * len(fields))
        else:
            revs = [report[field] or report["sha256"][name] for field, name in revisions.items()]
        for key in args.metric or report["metrics"]:
            result = report["metrics"][key]
            row = [key, *(display(result.get(name)) for name in roles)]
            if not kernels:
                row.extend([display(result["change_pct"]), str(report["limits_pct"][result["category"]]),
                            f"{result['breaches']}/{report['rounds']}", "yes" if result["regression"] else ""])
            if args.markdown:
                print("| " + " | ".join(row) + " |")
            else:
                writer.writerow([report["date"], report["host"], report["cpu"], *revs, report["status"], *row])


if __name__ == "__main__":
    main()
