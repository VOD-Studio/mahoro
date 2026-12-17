#!/usr/bin/env python3
"""Check the XHTTP request lifetime against Mihomo's pinned context behavior."""

import json
from pathlib import Path
import subprocess
import tempfile


def main():
    cases = Path(__file__).resolve().parent
    root = cases.parent.parent
    original = root / "reference/mihomo"
    with tempfile.TemporaryDirectory(prefix="mahoro-xhttp-context-") as directory:
        overlay = Path(directory) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(original / "transport/xhttp/mahoro_context_test.go"):
                str(cases.parent / "fixtures/xhttp-context_test.go"),
        }}))
        subprocess.run([
            "go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=2",
            "./common/contextutils", "./transport/xhttp",
        ], cwd=original, check=True, timeout=60)
    subprocess.run([
        "cargo", "test", "-p", "mahoro-transport", "--lib", "xhttp::",
    ], cwd=root, check=True)


if __name__ == "__main__":
    main()
