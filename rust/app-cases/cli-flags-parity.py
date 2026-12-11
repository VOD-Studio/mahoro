#!/usr/bin/env python3
"""Compare root flag parsing, help, and diagnostics with the pinned binary."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CASES = [
    (["-h"], 0),
    (["--help=false", "--unknown"], 0),
    (["--unknown", "-h"], 2),
    (["-f"], 2),
    (["---t"], 2),
    (["-=foo"], 2),
    (["-t=untrue"], 2),
    (["-m=否"], 2),
    (["-ext-ctl-routing-mark=09"], 2),
    (["-ext-ctl-routing-mark=0x"], 2),
    (["-ext-ctl-routing-mark=0x__a"], 2),
    (["-ext-ctl-routing-mark=9223372036854775808"], 2),
    (["-ext-ctl-routing-mark=0x_f0", "-h"], 0),
    (["-ext-ctl-routing-mark=-0o7_7", "-h"], 0),
    (["-ext-ctl-routing-mark", "0b10", "-h"], 0),
    (["-t", "-m=False", "-f", "-", "positional", "--unknown"], 0),
    (["-t", "--", "--unknown"], 0),
]


def invocation(binary, arguments, home, env):
    result = subprocess.run(
        [binary, *arguments],
        cwd=home,
        env=env,
        input="mode: rule\n",
        text=True,
        capture_output=True,
        timeout=5,
    )
    stderr = re.sub(r"(?m)^Usage of .*:$", "Usage of <binary>:", result.stderr)
    stdout = re.sub(r'time="[^"]+"', 'time="<timestamp>"', result.stdout)
    stdout = re.sub(r"total time: [0-9]+ms", "total time: <elapsed>", stdout)
    return result.returncode, stdout, stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-cli-flags-") as directory:
        home = Path(directory)
        fallback = home / "fallback.log"
        env = {key: value for key, value in os.environ.items() if not key.startswith("CLASH_")}
        env.update(
            CLASH_HOME_DIR=".",
            CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK="0010",
            CLASH_OVERRIDE_EXTERNAL_UI_DIR="relative panel",
            CLASH_OVERRIDE_SECRET="fixture-only-value",
            RUST_ANYTHING_FALLBACK_LOG=str(fallback),
            TZ="UTC",
        )
        (home / "config.yaml").write_text("mode: rule\n")
        expected = [
            invocation(options.original.resolve(), arguments, home, env) for arguments, _ in CASES
        ]
        assert [result[0] for result in expected] == [code for _, code in CASES], expected
        for binary in (options.build, options.front_door):
            if binary is None:
                continue
            for (arguments, _), result in zip(CASES, expected, strict=True):
                actual = invocation(binary.resolve(), arguments, home, env)
                assert actual == result, (binary, arguments, result, actual)
            print(f"{binary}: root CLI flags {len(CASES)}/{len(CASES)}")
        if options.front_door:
            assert fallback.exists() and fallback.stat().st_size == 0


if __name__ == "__main__":
    main()
