#!/usr/bin/env python3
"""Check HTTP transport retirement and selected connection addresses on loopback."""

import json
from pathlib import Path
import subprocess
import tempfile


def main():
    cases = Path(__file__).resolve().parent
    root = cases.parent.parent
    reference = root / "reference/mihomo"
    with tempfile.TemporaryDirectory(prefix="mahoro-http-transport-") as directory:
        overlay = Path(directory) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(reference / "common/httputils/mahoro_transport_test.go"):
                str(cases.parent / "fixtures/http-transport_test.go"),
        }}))
        subprocess.run([
            "go", "test", "-mod=readonly", "-overlay", str(overlay), "-count=2", "-v",
            "./common/httputils", "./transport/xhttp", "./transport/mekya", "./transport/gun",
        ], cwd=reference, check=True, timeout=60)
    for transport in ("xhttp::", "mekya::", "grpc::"):
        subprocess.run([
            "cargo", "test", "-p", "mahoro-transport", "--lib", transport,
        ], cwd=root, check=True)


if __name__ == "__main__":
    main()
