#!/usr/bin/env python3
"""Run the reference's flow controllers against a deterministic receive-credit trace."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile


fixture = Path(__file__).resolve().with_suffix("")
reference = fixture.parents[3] / "reference" / "mihomo"
dependency = "github.com/metacubex/jls-quic-go"
module = Path(json.loads(subprocess.check_output(
    ["go", "-C", reference, "mod", "download", "-json", dependency],
    text=True,
))["Dir"])
source = Path(f"{fixture}_test.go")
with tempfile.TemporaryDirectory(prefix="shadowquic-window-trace-") as directory:
    checkout = Path(directory, "jls-quic-go")
    shutil.copytree(module, checkout)
    checkout.chmod(0o755)
    shutil.copyfile(source, checkout / source.name)
    modfile = Path(directory, "trace.mod")
    shutil.copyfile(reference / "go.mod", modfile)
    sums = (reference / "go.sum").read_text() + (module / "go.sum").read_text()
    modfile.with_suffix(".sum").write_text("\n".join(sorted(set(sums.splitlines()))) + "\n")
    subprocess.run(["go", "-C", reference, "mod", "edit", "-modfile", modfile,
                    "-replace", f"{dependency}={checkout}"], check=True)
    result = subprocess.run(
        ["go", "-C", reference, "test", "-modfile", modfile, "-mod=mod",
         "-run", "^TestMahoroReceiveWindowTrace$", "-count=1", "-v", dependency],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
    )
    if result.returncode:
        raise SystemExit(result.stdout)
    lines = [line.removeprefix("window-trace ") for line in result.stdout.splitlines()
             if line.startswith("window-trace ")]
    assert lines, result.stdout
    print("\n".join(lines))
