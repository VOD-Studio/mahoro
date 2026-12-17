#!/usr/bin/env python3
"""Compare native CLI log levels, timestamps and console color settings with Mihomo."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
TIMESTAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z")
ELAPSED = re.compile(r"total time: \d+ms")


def inspect(binary, home, log_level, color, fallback):
    config = home / "fixture.yaml"
    config.write_text(f'log-level: "{log_level}"\n')
    env = {**os.environ, "TZ": "UTC", "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    env.pop("CLICOLOR", None)
    env.pop("CLICOLOR_FORCE", None)
    env.update(color)
    result = subprocess.run(
        [binary, "-t", "-d", home, "-f", config], env=env, capture_output=True, text=True,
        timeout=5, check=False,
    )
    assert TIMESTAMP.search(result.stdout), (binary, result.stdout)
    stdout = TIMESTAMP.sub("<nanosecond timestamp>", result.stdout)
    stdout = ELAPSED.sub("total time: <elapsed>", stdout)
    return result.returncode, stdout, result.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    cases = [
        ("WARNING", {}), ("silent", {}), ("DEBUG", {"CLICOLOR": "0"}),
        ("warn", {}), (" info ", {}), ("none", {}),
        ("info", {"CLICOLOR_FORCE": "1"}),
        ("info", {"CLICOLOR_FORCE": "0", "CLICOLOR": "1"}),
        ("warn", {"CLICOLOR_FORCE": "1", "CLICOLOR": "0"}),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-log-output-") as name:
        home = Path(name)
        fallback = home / "fallback.log"
        expected = [inspect(args.original.resolve(), home, level, color, fallback)
                    for level, color in cases]
        for name, binary in (("standalone", args.build), ("Front Door", args.front_door)):
            if binary is None:
                continue
            for (level, color), baseline in zip(cases, expected, strict=True):
                actual = inspect(binary.resolve(), home, level, color, fallback)
                assert actual == baseline, (name, level, color, baseline, actual)
            assert not fallback.exists() or not fallback.read_bytes(), binary
            print(f"{name} console log parity: {len(cases)}/{len(cases)}")


if __name__ == "__main__":
    main()
