#!/usr/bin/env python3
"""Record controller traces from the pinned Go dependency used by Mihomo."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("trace", choices=("window", "default-congestion", "migration"))
name = parser.parse_args().trace
test_directory, test_name, prefix = {
    "window": ("", "TestMahoroReceiveWindowTrace", "window-trace "),
    "default-congestion": ("internal/congestion", "TestMahoroDefaultCongestionTrace", "congestion-trace "),
    "migration": ("internal/ackhandler", "TestMahoroMigrationTrace", "migration-trace "),
}[name]
fixtures = Path(__file__).resolve().parent
reference = fixtures.parents[2] / "reference" / "mihomo"
dependency = "github.com/metacubex/jls-quic-go"
module = Path(json.loads(subprocess.check_output(
    ["go", "-C", reference, "mod", "download", "-json", dependency],
    text=True,
))["Dir"])
source = fixtures / f"shadowquic-{name}-trace_test.go"
with tempfile.TemporaryDirectory(prefix="shadowquic-go-trace-") as directory:
    checkout = Path(directory, "jls-quic-go")
    shutil.copytree(module, checkout)
    destination = checkout / test_directory
    destination.chmod(0o755)
    shutil.copyfile(source, destination / source.name)
    modfile = Path(directory, "trace.mod")
    shutil.copyfile(reference / "go.mod", modfile)
    sums = (reference / "go.sum").read_text() + (module / "go.sum").read_text()
    modfile.with_suffix(".sum").write_text("\n".join(sorted(set(sums.splitlines()))) + "\n")
    subprocess.run(["go", "-C", reference, "mod", "edit", "-modfile", modfile,
                    "-replace", f"{dependency}={checkout}"], check=True)
    package = f"{dependency}/{test_directory}" if test_directory else dependency
    result = subprocess.run(
        ["go", "-C", reference, "test", "-modfile", modfile, "-mod=mod",
         "-run", f"^{test_name}$", "-count=1", "-v", package],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode:
        raise SystemExit(result.stdout)
    lines = [line.removeprefix(prefix) for line in result.stdout.splitlines()
             if line.startswith(prefix)]
    assert lines, result.stdout
    print("\n".join(lines))
