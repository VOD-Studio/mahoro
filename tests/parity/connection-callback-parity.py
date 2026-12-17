#!/usr/bin/env python3
"""Check native connection callback order against the pinned Go implementation."""

import os
from pathlib import Path
import subprocess


def main():
    cases = Path(__file__).resolve().parent
    root = cases.parent.parent
    trace = subprocess.check_output([
        "go", "run", "-mod=readonly", str(cases.parent / "fixtures/connection-callback-probe.go"),
    ], cwd=root / "reference/mihomo", text=True, timeout=60).splitlines()
    assert len(trace) == 4 and trace[2:] == ["[callback-close transport-close transport-close]"] * 2
    subprocess.run([
        "cargo", "test", "-p", "mahoro-outbound", "--lib",
        "first_write_callbacks_run_once_after_scalar_and_vectored_writes",
    ], cwd=root, env=dict(os.environ, MAHORO_CALLBACK_WRITE_TRACE="\n".join(trace[:2])), check=True)


if __name__ == "__main__":
    main()
