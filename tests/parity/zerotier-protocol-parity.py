#!/usr/bin/env python3
"""Check native protocol vectors with the local pinned Go implementation."""

import argparse
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
GO = ["go", "-C", ROOT / "reference/mihomo"]


def build(directory, fixture="zerotier-reference.go", *helpers):
    module = subprocess.check_output([*GO, "list", "-mod=readonly", "-m", "-f", "{{.Dir}}",
                                      "github.com/metacubex/zerotier-go"], text=True).strip()
    executable = directory / Path(fixture).stem
    # Go disallows overlays under GOMODCACHE. Use an ephemeral clone with
    # exactly the dependency graph from Mihomo's go.mod and go.sum.
    with tempfile.TemporaryDirectory(prefix="zt-module-") as temporary:
        temp = Path(temporary)
        source = shutil.copytree(module, temp / "leaf")
        source.chmod(0o700)
        shutil.copyfile(CASES.parent / "fixtures/zerotier-reference-overlay.go", source / "mahoro_reference.go")
        for filename in ("go.mod", "go.sum"):
            shutil.copyfile(ROOT / "reference/mihomo" / filename, temp / filename)
        modfile = temp / "go.mod"
        subprocess.run([*GO, "mod", "edit", "-modfile", modfile,
                        "-replace=github.com/metacubex/zerotier-go=" + str(source)], check=True)
        subprocess.run([*GO, "build", "-mod=readonly", "-modfile", modfile, "-o", executable,
                        *(CASES.parent / "fixtures" / name for name in (fixture, *helpers))], check=True)
    return executable


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", type=Path, help="only build the local oracle here")
    args = parser.parse_args()
    if args.fixture_dir:
        args.fixture_dir.mkdir(parents=True, exist_ok=True)
        build(args.fixture_dir.resolve())
        return
    with tempfile.TemporaryDirectory(prefix="mahoro-zt-oracle-") as directory:
        reference = build(Path(directory))
        trace = runpy.run_path(CASES.parent / "fixtures/zerotier-trace-parity.py")["build"](Path(directory))
        subprocess.run(["cargo", "test", "--manifest-path", ROOT / "crates/mahoro-zerotier/Cargo.toml",
                        "--release", "--", "--include-ignored"],
                       env=dict(os.environ, MAHORO_ZEROTIER_REFERENCE=str(reference),
                                MAHORO_ZEROTIER_TRACE=str(trace)), check=True)


if __name__ == "__main__":
    main()
