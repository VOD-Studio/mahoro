#!/usr/bin/env python3
"""Verify the AnyTLS padding recording against the pinned Mihomo session."""

import json
from pathlib import Path
import subprocess
import tempfile


def main():
    cases = Path(__file__).resolve().parent
    fixtures = cases.parent / "fixtures"
    reference = cases.parent.parent / "reference/mihomo"
    expected = (fixtures / "anytls-padding-vectors.txt").read_text().splitlines()
    with tempfile.TemporaryDirectory(prefix="mahoro-anytls-padding-") as directory:
        overlay = Path(directory) / "overlay.json"
        overlay.write_text(json.dumps({"Replace": {
            str(reference / "transport/anytls/session/mahoro_padding_test.go"):
                str(fixtures / "anytls-padding_test.go"),
        }}))
        for attempt in range(1, 3):
            result = subprocess.check_output([
                "go", "-C", str(reference), "test", "-mod=readonly", "-overlay", str(overlay),
                "-count=1", "-v", "-run", "^TestMahoroAnyTLSPaddingVectors$", "./transport/anytls/session",
            ], text=True)
            actual = [line.removeprefix("anytls-vector ") for line in result.splitlines()
                      if line.startswith("anytls-vector ")]
            assert actual == expected, (attempt, actual)
    print(f"Pinned Mihomo matched {len(expected)} AnyTLS padding vectors on both runs")


if __name__ == "__main__":
    main()
