#!/usr/bin/env python3
"""Run isolated Go and native Rust bonding tests on the pinned dependency graph."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REFERENCE = ROOT / "reference/mihomo"
CRATE = ROOT / "crates/mahoro-zerotier-bonding"
MODULE = "github.com/metacubex/zerotier-go"
PIN = "v0.0.0-20260813124750-13fa6f45da5f"
GO = ["go", "-C", REFERENCE]
ENV = dict(os.environ, GOPROXY="off", GOWORK="off")


def build(directory):
    version, source = subprocess.check_output(
        [*GO, "list", "-mod=readonly", "-m", "-f", "{{.Version}} {{.Dir}}", MODULE],
        text=True, env=ENV,
    ).strip().split(" ", 1)
    if version != PIN:
        raise RuntimeError(f"expected {PIN}, found {version}")
    leaf = shutil.copytree(source, directory / "leaf")
    leaf.chmod(0o700)
    shutil.copyfile(HERE / "zerotier-bonding_test.go", leaf / "mahoro_bonding_test.go")
    for filename in ("go.mod", "go.sum"):
        shutil.copyfile(REFERENCE / filename, directory / filename)
    modfile = directory / "go.mod"
    subprocess.run([*GO, "mod", "edit", "-modfile", modfile, f"-replace={MODULE}={leaf}"],
                   check=True, env=ENV)
    binary = directory / ("bonding.exe" if os.name == "nt" else "bonding")
    subprocess.run([*GO, "test", "-mod=readonly", "-modfile", modfile, "-c", "-o", binary, MODULE],
                   check=True, env=ENV)
    tests = re.findall(r"^func (Test\w+)\(", (leaf / "bonding_test.go").read_text(), re.MULTILINE)
    if not tests:
        raise RuntimeError("no Go bonding tests found")
    subprocess.run([binary, "-test.run", "^(" + "|".join(tests) + ")$"], cwd=leaf, check=True)
    print(f"Passed {len(tests)} upstream bonding tests on {PIN}", flush=True)
    return binary


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="mahoro-bonding-") as tmp:
        executable = build(Path(tmp))
        subprocess.run(["cargo", "test", "--manifest-path", CRATE / "Cargo.toml",
                        "--release", "--", "--include-ignored", "--nocapture"],
                       env=dict(ENV, MAHORO_ZEROTIER_BONDING=str(executable)), check=True)
