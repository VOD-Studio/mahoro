#!/usr/bin/env python3
"""Compare native single-operation caching with the pinned Go package."""

import os
from pathlib import Path
import subprocess
import tempfile


def main():
    cases = Path(__file__).resolve().parent
    root = cases.parent.parent
    original = root / "reference/mihomo"
    with tempfile.TemporaryDirectory(prefix="mahoro-singledo-") as directory:
        probe = Path(directory) / "probe"
        subprocess.run([
            "go", "test", "-mod=readonly", "./common/singledo",
        ], cwd=original, check=True, timeout=60)
        subprocess.run([
            "go", "build", "-mod=readonly", "-o", str(probe),
            str(cases.parent / "fixtures/singledo-probe.go"),
        ], cwd=original, check=True, timeout=60)
        subprocess.run([
            "cargo", "test", "-p", "mahoro-common", "pinned_mihomo_singledo_parity",
            "--", "--ignored",
        ], cwd=root, env=dict(os.environ, MAHORO_SINGLEDO_PROBE=str(probe)), check=True)


if __name__ == "__main__":
    main()
