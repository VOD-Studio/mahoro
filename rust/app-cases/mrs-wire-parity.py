#!/usr/bin/env python3
"""Compare native MRS rule payloads and exported rules with mihomo."""

import argparse
from pathlib import Path
import subprocess
import tempfile


CASES = (
    ("domain", "text", "# comment\nexample.test\n+.sub.test\nexample.test\n// comment\n", True),
    ("domain", "yaml", "payload:\n  - one.test\n  - '+.two.test'\n  - one.test\n", True),
    ("domain", "yaml", "rules:\r\n  - 'one.test'\r\n  - '+.two.test'\r\n", True),
    ("domain", "yaml", "ignored: [\npayload:\n  - one.test\n  - 'bad\n  - '+.two.test'\n", True),
    ("domain", "yaml", "# preamble\npayload:\n  - &local one.test\n  - *local\n  - two.test", True),
    ("domain", "yaml", "payload:\n  - false\n  - 0123\n  - 3e+2\n  - !!binary dGhyZWUudGVzdA==\n", True),
    ("domain", "yaml", "\ufeffpayload:\n  - one.test\n  # comment\n  - two.test\n", True),
    ("domain", "yaml", "payload:\n  - one.test\n  - [evil.test]\n  - [bad\n  - two.test\n", True),
    ("domain", "yaml", "payload:\n  - one.test\nmetadata: irrelevant\n  - two.test\n", True),
    ("domain", "yaml", "payload:\n  - one.test\n---\n  - two.test\n", True),
    ("domain", "yaml", "payload: [one.test, two.test]\n", "empty rule"),
    ("domain", "yaml", "payload: []\n", "empty rule"),
    ("domain", "yaml", "unknown: one.test", "file must have a `payload` field"),
    ("domain", "yaml", "payload:\n  - invalid/domain\n", "empty rule"),
    ("ipcidr", "text", "10.0.0.0/25\n10.0.0.128/25\ninvalid\n2001:db8::/32\n", True),
    ("ipcidr", "yaml", "rules:\n - 192.0.2.0/24\n - 'bad\n - '2001:db8::/32'\n", True),
)


def convert(binary, behavior, form, source, target):
    return subprocess.run(
        [binary, "convert-ruleset", behavior, form, source, target],
        capture_output=True, timeout=6,
    )


def decode(path):
    result = subprocess.run(["zstd", "-qdc", path], capture_output=True, check=True, timeout=6)
    return result.stdout


def assert_rejected(result, target, diagnostic, binary):
    assert result.returncode == 2 and not target.read_bytes(), (binary, target, result)
    first_line = result.stderr.decode().splitlines()[0].removeprefix("panic: ")
    assert first_line == diagnostic, (binary, target, first_line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    binaries = [str(Path(binary).resolve()) for binary in (args.original, args.build) if binary]
    with tempfile.TemporaryDirectory(prefix="mahoro-mrs-wire-") as directory:
        root = Path(directory)
        for i, (behavior, form, text, verdict) in enumerate(CASES):
            source = root / f"{i}.{form}"
            source.write_text(text, encoding="utf-8", newline="")
            results = []
            for index, binary in enumerate(binaries):
                target = root / f"{i}-{index}.mrs"
                result = convert(binary, behavior, form, source, target)
                if verdict is not True:
                    assert_rejected(result, target, verdict, binary)
                    continue
                assert result.returncode == 0, (binary, i, text, result.stderr)
                exported = root / f"{i}-{index}.txt"
                result = convert(binary, behavior, "mrs", target, exported)
                assert result.returncode == 0, (binary, i, result.stderr)
                results.append((decode(target), exported.read_bytes()))
            if len(results) == 2:
                assert results[0] == results[1], (i, text, [value[1] for value in results])

        source = root / "zero-count.mrs"
        wire = bytearray(decode(root / "0-0.mrs"))
        wire[5:13] = b"\0" * 8
        with source.open("wb") as encoded:
            subprocess.run(["zstd", "-qc"], input=wire, stdout=encoded, check=True, timeout=6)
        for binary in binaries:
            target = root / "zero-count.txt"
            result = convert(binary, "domain", "mrs", source, target)
            assert_rejected(result, target, "empty rule", binary)
    total = len(CASES) + 1
    print(f"MRS rule payload and export parity {total}/{total}")


if __name__ == "__main__":
    main()
