#!/usr/bin/env python3
"""List or check Cargo feature combinations, one package at a time.

The default output includes the native target, normalized package features and
replay command. --matrix emits only the bounded Actions job list as JSON.
Use --shard NAME or --case TARGET:PACKAGE:FEATURES with --check to run checks.
Fetch once with `cargo fetch --locked --target TARGET` before offline checks.
"""

import argparse
from dataclasses import dataclass
from itertools import combinations
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LINUX = "x86_64-unknown-linux-gnu"
ANDROID = "aarch64-linux-android"
MACOS = "aarch64-apple-darwin"
WINDOWS = "x86_64-pc-windows-msvc"
RUNNERS = {LINUX: "ubuntu-latest", ANDROID: "ubuntu-latest",
           MACOS: "macos-latest", WINDOWS: "windows-latest"}
LINUX_SHARDS = 6
MAX_PER_SHARD = 64
ECH = {"controller-ech", "openssl-ech"}
# In addition to the exhaustive Linux singles/pairs, exercise the desktop
# service, host callbacks, interface monitoring and script engine natively.
DESKTOP = {
    "mahoro-cli": ("low-memory", "tun-userspace"),
    "mahoro-api": ("embed", "mitm-script"),
    "mahoro-core": ("embed", "low-memory"),
    "mahoro-inbound": ("embed",),
    "mahoro-outbound": ("embed", "proto-tailscale"),
}


def workspace_features():
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--offline", "--no-deps", "--format-version", "1"],
        cwd=ROOT,
    ))
    return {p["name"]: p["features"] for p in metadata["packages"] if p["features"]}


def normalized(graph, requested):
    """Close over package-local implications. Cargo resolves dep: and crate/ edges."""
    pending = list(requested)
    enabled = set()
    while pending:
        feature = pending.pop()
        if feature not in enabled:
            enabled.add(feature)
            pending.extend(f for f in graph[feature] if f in graph)
    return tuple(sorted(enabled))


def profiles(graph):
    features = sorted(graph.keys() - {"default"})
    yield "minimal", ()
    for feature in features:
        yield "single", (feature,)
    defaults = {f: normalized(graph, [f]) for f in sorted(graph.get("default", ()))}
    # Dropping MITM must also drop mitm-script, or Cargo would restore MITM.
    for omitted in defaults:
        yield f"default-{omitted}", tuple(f for f, implied in defaults.items() if omitted not in implied)
    for pair in combinations(features, 2):
        yield "pair", pair


@dataclass(frozen=True)
class Case:
    target: str
    package: str
    features: tuple[str, ...]
    kind: str
    requested: tuple[str, ...]

    @property
    def key(self):
        return f"{self.target}:{self.package}:{','.join(self.features) or '-'}"

    def command(self):
        args = ["cargo", "check", "--locked", "--offline", "-j", "2", "--target", self.target,
                "-p", self.package, "--no-default-features"]
        if self.target == ANDROID:
            args.append("--lib")  # CMFA embeds the library, not the daemon binary.
        # Pass the original roots, not their closure: a single really exercises
        # Cargo's implication edges (e.g. mitm-script must enable mitm itself).
        if self.requested:
            args.extend(["--features", ",".join(self.requested)])
        return args


def plan(packages):
    linux = []
    shards = {"ech": [], "android": [], "macos": [], "windows": []}
    exclusions = []
    for package, graph in sorted(packages.items()):
        seen = set()
        for kind, requested in profiles(graph):
            features = normalized(graph, requested)
            if features in seen:
                continue
            seen.add(features)
            if "android-cmfa" in features:
                case = Case(ANDROID, package, features, kind, requested)
                if ECH.intersection(features):
                    exclusions.append(f"{case.key}: CMFA needs Android JNI, but the NDK has no "
                                      "OpenSSL 4 ECH build; ECH is provisioned only on Linux x86-64")
                else:
                    shards["android"].append(case)
            else:
                bucket = shards["ech"] if ECH.intersection(features) else linux
                bucket.append(Case(LINUX, package, features, kind, requested))
    for package, requested in DESKTOP.items():
        features = normalized(packages[package], requested)
        shards["macos"].append(Case(MACOS, package, features, "desktop", requested))
        shards["windows"].append(Case(WINDOWS, package, features, "desktop", requested))
    # Interleave package and profile blocks so expensive CLI checks are spread out.
    for index in range(LINUX_SHARDS):
        shards[f"linux-{index + 1}"] = linux[index::LINUX_SHARDS]
    for name, cases in shards.items():
        if not 1 <= len(cases) <= MAX_PER_SHARD:
            raise ValueError(f"{name}: {len(cases)} checks outside 1..{MAX_PER_SHARD}; review sharding")
    return shards, exclusions


def check(cases, root=ROOT):
    failures = 0
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    rows = ["| Result | Normalized target:package:features | Command |", "|---|---|---|"]
    for case in cases:
        args = case.command()
        command = shlex.join(args)
        print(f"::group::{case.kind} {case.key}\n{command}", flush=True)
        status = subprocess.run(args, cwd=root).returncode
        print("::endgroup::")
        if status:
            failures += 1
            print(f"::error::{case.key} (exit {status}): {command}", flush=True)
        result = f"FAIL ({status})" if status else "PASS"
        rows.append(f"| {result} | `{case.key}` | `{command}` |")
    print(f"{len(cases) - failures} passed, {failures} failed")
    if summary:
        with Path(summary).open("a", encoding="utf-8") as stream:
            print("\n".join(rows), file=stream)
    return int(failures != 0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--matrix", action="store_true", help="print Actions job JSON")
    select.add_argument("--shard", help="select a job, e.g. linux-1 or android")
    select.add_argument("--case", help="select one exact normalized key from the listing")
    parser.add_argument("--check", action="store_true", help="execute selected checks, not just list them")
    args = parser.parse_args()
    if args.check and not (args.shard or args.case):
        parser.error("--check requires --shard or --case")
    shards, exclusions = plan(workspace_features())
    for reason in exclusions:
        print(f"Excluded {reason}", file=sys.stderr)
    if args.matrix:
        jobs = [{"name": name, "os": RUNNERS[cases[0].target], "target": cases[0].target,
                 "count": len(cases)} for name, cases in shards.items()]
        print(json.dumps({"include": jobs}, separators=(",", ":")))
        return 0
    cases = []
    for name, group in shards.items():
        if args.shard and name != args.shard:
            continue
        for case in group:
            if args.case and case.key != args.case:
                continue
            if not args.check:
                print(f"{name} {case.kind} {case.key}\n  {shlex.join(case.command())}")
            cases.append(case)
    if not cases:
        parser.error("unknown shard or normalized case; run without arguments to list")
    return check(cases) if args.check else 0


if __name__ == "__main__":
    sys.exit(main())
