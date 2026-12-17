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
                str(cases.parent / "fixtures/anytls-pool_test.go"),
            str(original / "transport/anytls/session/mahoro_pipe_test.go"):
                str(cases.parent / "fixtures/anytls-pipe_test.go"),
            str(original / "transport/anytls/util/mahoro_util_test.go"):
                str(cases.parent / "fixtures/anytls-util_test.go"),
        }}))
        env = dict(os.environ, MAHORO_ANYTLS_UTIL_SETTINGS=str(
            cases.parent / "fixtures/anytls-util-settings.txt"
        ))
        subprocess.run([
            "go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=2",
            "-run", "^TestMahoroAnyTLS(PoolOrdering|PipeDelivery|Util.*)$", "./transport/anytls/session",
            "./transport/anytls/util",
        ], cwd=original, env=env, check=True, timeout=60)
        subprocess.run([
            "cargo", "test", "-p", "mahoro-transport", "--lib", "anytls::",
        ], cwd=root, check=True)
        subprocess.run([
            "go", "build", "-mod=readonly", "-o", str(peer),
            str(cases.parent / "fixtures/anytls-session-probe.go"),
        ], cwd=original, check=True, timeout=60)
        env = dict(os.environ, MAHORO_ANYTLS_SESSION_PROBE=str(peer))
        subprocess.run([
            "cargo", "test", "-p", "mahoro-transport", "--test", "anytls_session",
            "--", "--include-ignored", "--nocapture",
        ], cwd=root, env=env, check=True)


if __name__ == "__main__":
    main()
