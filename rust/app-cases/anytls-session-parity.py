#!/usr/bin/env python3
"""Verify native AnyTLS sessions over loopback TCP with the pinned Go peer."""

import json
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    cases = Path(__file__).resolve().parent
    root = cases.parent.parent
    original = root / "reference/mihomo"
    with tempfile.TemporaryDirectory(prefix="mahoro-anytls-session-") as directory:
        peer = Path(directory) / "peer"
        overlay = Path(directory) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(original / "transport/anytls/session/mahoro_pool_test.go"):
                str(cases / "fixtures/anytls-pool_test.go"),
        }}))
        subprocess.run([
            "go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=2",
            "-run", "^TestMahoroAnyTLSPoolOrdering$", "./transport/anytls/session",
        ], cwd=original, check=True, timeout=60)
        subprocess.run([
            "go", "build", "-mod=readonly", "-o", str(peer),
            str(cases / "fixtures/anytls-session-probe.go"),
        ], cwd=original, check=True, timeout=60)
        env = dict(os.environ, MAHORO_ANYTLS_SESSION_PROBE=str(peer))
        subprocess.run([
            "cargo", "test", "-p", "mahoro-transport", "--test", "anytls_session",
            "pinned_mihomo_interop", "--", "--ignored", "--nocapture",
        ], cwd=root, env=env, check=True)


if __name__ == "__main__":
    main()
