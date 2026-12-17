#!/usr/bin/env python3
"""Check the four IP link traces against the unmodified pinned Go dependency."""

import difflib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "rust/app-cases/fixtures"
REFERENCE = ROOT / "reference/mihomo"
TRACES = ROOT / "crates/mahoro-zerotier-iplink/tests"
MODULE = "github.com/metacubex/zerotier-go"
VERSION = "v0.0.0-20260813124750-13fa6f45da5f"


def go(*args):
    return subprocess.check_output(["go", *args], cwd=REFERENCE)


def compare(name, actual):
    trace = TRACES / f"{name}.jsonl"
    expected = trace.read_bytes()
    if expected != actual:
        diff = difflib.unified_diff(
            expected.decode().splitlines(True), actual.decode().splitlines(True),
            fromfile=trace.name, tofile=f"{MODULE}@{VERSION}",
        )
        raise AssertionError("".join(diff)[:4096])
    print(f"{trace.name} matched {len(actual.splitlines())} rows")


def membership(module_dir):
    # Go disallows overlays in the module cache. A temporary -modfile keeps
    # both the reference checkout and the cached module read-only.
    with tempfile.TemporaryDirectory(prefix="mahoro-iplink-") as directory:
        work = Path(directory).resolve()
        upstream = work / "upstream"
        for src in module_dir.rglob("*"):
            if src.is_file():
                dst = upstream / src.relative_to(module_dir)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        for name in ("go.mod", "go.sum"):
            shutil.copyfile(REFERENCE / name, work / name)
        modfile = f"-modfile={work / 'go.mod'}"
        go("mod", "edit", modfile, f"-replace={MODULE}={upstream}")
        overlay = work / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(upstream / "iplink/mahoro_membership_test.go"):
                str(FIXTURES / "zerotier-membership_test.go"),
        }}), encoding="utf-8")
        output = go("test", "-v", modfile, "-mod=readonly", "-count=1",
                    f"-overlay={overlay}", "-run=^TestMahoroMembership$", f"{MODULE}/iplink")
        if b"--- PASS: TestMahoroMembership " not in output:
            raise AssertionError("Go did not run the membership fixture")
        marker = b"MAHORO-STEP "
        return b"".join(line.partition(marker)[2] + b"\n"
                        for line in output.splitlines() if marker in line)


def main():
    info = json.loads(go("list", "-mod=readonly", "-m", "-json", MODULE))
    if info.get("Version") != VERSION or "Replace" in info:
        raise AssertionError(f"expected {MODULE}@{VERSION}")
    for name, fixture in (("addresses", "addresses"), ("routes", "routes"), ("frames", "iplink")):
        compare(name, go("run", "-mod=readonly", str(FIXTURES / f"zerotier-{fixture}.go")))
    compare("membership", membership(Path(info["Dir"])))


if __name__ == "__main__":
    main()
