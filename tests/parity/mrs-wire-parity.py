#!/usr/bin/env python3
"""Compare native MRS rule payloads and exported rules with mihomo."""

import argparse
from hashlib import sha256
from ipaddress import IPv4Address
import os
import struct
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
    ("domain", "text", "İ.Example.test\n+.ΟΣ.Example.test\n测试.Example.test\n\U0001df40.test\n", True),
    ("ipcidr", "text", "10.0.0.0/25\n10.0.0.128/25\ninvalid\n2001:db8::/32\n", True),
    ("ipcidr", "yaml", "rules:\n - 192.0.2.0/24\n - 'bad\n - '2001:db8::/32'\n", True),
)


def run_conversion(binary, args, log, *, stdin=None):
    result = subprocess.run(
        [binary, "convert-ruleset", *args],
        input=stdin,
        capture_output=True,
        timeout=6,
        env={**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(log)},
    )
    assert not log.exists() or not log.read_bytes(), (binary, args, log.read_bytes())
    return result


def convert(binary, behavior, form, source, target):
    return run_conversion(binary, [behavior, form, source, target], target.with_suffix(".fallback"))


def decode(path):
    result = subprocess.run(["zstd", "-qdc", path], capture_output=True, check=True, timeout=6)
    return result.stdout


def assert_rejected(result, target, diagnostic, binary):
    assert result.returncode == 2 and not target.read_bytes(), (binary, target, result)
    first_line = result.stderr.decode().splitlines()[0].removeprefix("panic: ")
    assert first_line == diagnostic, (binary, target, first_line)


def frame_envelope(path):
    frame = path.read_bytes()
    assert frame[:4] == b"\x28\xb5\x2f\xfd"
    descriptor = frame[4]
    assert descriptor & 4 and not descriptor & 3
    single_segment = bool(descriptor & 32)
    size_flag = descriptor >> 6
    size_length = 1 << size_flag if size_flag else int(single_segment)
    position = 5 + int(not single_segment) + size_length
    header = frame[:position]
    blocks = 0
    while position < len(frame) - 4:
        block = int.from_bytes(frame[position:position + 3], "little")
        blocks += 1
        position += 3 + (1 if (block >> 1) & 3 == 1 else block >> 3)
        if block & 1:
            assert position + 4 == len(frame)
            return header, blocks, block == 1, frame[-4:]
    raise AssertionError("missing final Zstandard block")


def compare_frame_boundaries(root, binaries):
    sizes = (1, 7, 8, 31, 32, 2055, 2056, 4095, 4096, 8192)
    source = root / "stream-rules.txt"

    def compare(behavior):
        frames = []
        for i, binary in enumerate(binaries):
            target = root / f"stream-{i}.mrs"
            result = convert(binary, behavior, "text", source, target)
            assert result.returncode == 0, (binary, result.stderr)
            frames.append((target.read_bytes(), decode(target), frame_envelope(target)))
        assert len(frames) < 2 or frames[0] == frames[1], (behavior, source.stat().st_size)
        return frames[0]

    for count in sizes:
        # Non-adjacent /32 ranges keep the uncompressed length at 30 + 32 * count.
        source.write_text("".join(f"{IPv4Address(0x0a000000 + 2 * i)}/32\n" for i in range(count)))
        _, payload, _ = compare("ipcidr")
        assert len(payload) == 30 + 32 * count

    source.write_text("".join(
        f"{sha256(str(i).encode()).hexdigest()[:24]}.example.test\n" for i in range(8192)
    ))
    _, payload, (_, blocks, _, _) = compare("domain")
    assert len(payload) >= 128 * 1024 and blocks > 1
    return len(sizes) + 1


def compare_frame_reader(root, binaries, go_mrs):
    raw = decode(go_mrs)
    rule_text = b"example.test\n+.sub.test\n"
    wire_magic = bytes.fromhex("28b52ffd")

    def frame(payload, *flags):
        return subprocess.check_output(["zstd", "-qc", "--check", *flags], input=payload)

    def raw_frame(payload, descriptor, fields):
        block = struct.pack("<I", (len(payload) << 3) | 1)[:3]
        return wire_magic + bytes([descriptor]) + fields + block + payload

    def skippable(payload):
        return struct.pack("<II", 0x184D2A5F, len(payload)) + payload

    def wrong_checksum(compressed):
        return compressed[:-1] + bytes([compressed[-1] ^ 1])

    lead, tail = frame(raw[:13]), frame(raw[13:])
    original = go_mrs.read_bytes()
    extra = b"m" * 260
    with_extra = raw[:13] + struct.pack(">q", len(extra)) + extra + raw[21:]
    cases = (
        (frame(raw, "-19"), None),
        (frame(raw, "--no-check"), None),
        (frame(b"") + frame(raw), None),
        (frame(raw[:2]) + frame(raw[2:13]) + tail, None),
        (skippable(b"metadata") + lead + skippable(b"") + tail, None),
        (raw_frame(raw, 0, bytes([0x90])), None),  # 256 MiB window accepted by mihomo
        (raw_frame(raw, 0x20, bytes([len(raw)])), None),
        (raw_frame(raw, 0x60, struct.pack("<H", len(with_extra) - 256)), None),
        (raw_frame(raw, 0x21, bytes([0, len(raw)])), None),
        (raw_frame(raw, 0x21, bytes([37, len(raw)])), "unknown dictionary"),
        (raw_frame(raw, 0x20, bytes([len(raw) - 1])), None),
        (raw_frame(raw, 0x20, bytes([len(raw) + 1])), None),
        (original + b"unused trailing bytes", None),
        (wrong_checksum(original), None),
        (lead + wrong_checksum(tail), None),
        (wrong_checksum(lead) + tail, "CRC check failed"),
        (original[:-4], "unexpected EOF"),
        (original[:-7], "unexpected EOF"),
        (frame(raw[:-1]), "unexpected EOF"),
        (skippable(b"metadata")[:-1], "unexpected EOF"),
        (raw_frame(raw, 0x08, b"\0"), "reserved bit set on frame header"),
        (b"bad frame", "invalid input: magic number mismatch"),
    )
    source = root / "decode.mrs"
    for i, (compressed, diagnostic) in enumerate(cases):
        source.write_bytes(compressed)
        for j, binary in enumerate(binaries):
            target = root / f"decode-{i}-{j}.txt"
            result = convert(binary, "domain", "mrs", source, target)
            if diagnostic is None:
                assert result.returncode == 0, (binary, i, result.stderr)
                assert sorted(target.read_bytes().splitlines()) == sorted(rule_text.splitlines()), (
                    binary, i, target.read_bytes(),
                )
            else:
                assert_rejected(result, target, diagnostic, binary)
    return len(cases)


def compare_command(root, binaries, go_mrs):
    source = root / "warnings.txt"
    source.write_text("example.test.\ninvalid/domain\nok.test\n")
    cidrs = root / "cidrs.txt"
    cidrs.write_text("invalid\n192.0.2.3/33\n192.0.2.1/32\n")
    yaml = root / "default.yaml"
    yaml.write_text("payload:\n  - ' leading-space.test'\n  - example.test\n")
    classical = root / "classical.txt"
    classical.write_text("MATCH,DIRECT\nRULE-SET,example,REJECT\nDOMAIN,example.test\n")
    forbidden = root / "classical-forbidden.txt"
    forbidden.write_text("MATCH,DIRECT\nRULE-SET,example,REJECT\nSUB-RULE,(NETWORK,tcp),sub\n")
    empty = root / "empty.txt"
    empty.touch()
    missing = root / "missing.txt"
    target = root / "command-target"
    original_target = b"keep existing target"
    usage = "Usage: convert-ruleset <behavior> <format> <source file> <target file>"
    bad_version = root / "wrong-version.mrs"
    raw = decode(go_mrs)
    bad_version.write_bytes(subprocess.check_output(["zstd", "-qc"], input=raw[:21] + b"\0" + raw[22:]))
    bad_length = root / "wrong-length.mrs"
    bad_length.write_bytes(subprocess.check_output(
        ["zstd", "-qc"], input=raw[:13] + struct.pack(">q", -1) + raw[21:],
    ))
    cases = [
        ([], usage, original_target, None),
        (["domain", "text", source], usage, original_target, None),
        (["--", "domain", "text", source, target], "unsupported behavior type: --", original_target, None),
        (["DOMAIN", "text", source, target], "unsupported behavior type: DOMAIN", original_target, None),
        (["domain", "--", source, target], "unsupported format type: --", original_target, None),
        (["domain", "json", source, target], "unsupported format type: json", original_target, None),
        (["domain", "", yaml, target], None, None, None),
        (["domain", "text", missing, target], f"open {missing}: no such file or directory", original_target, None),
        (["domain", "text", root, target], f"read {root}: is a directory", original_target, None),
        (["domain", "text", source, root], f"open {root}: is a directory", original_target, None),
        (["domain", "text", source, missing / "child"], f"open {missing / 'child'}: no such file or directory", original_target, None),
        (["domain", "text", empty, target], "empty rule", b"", None),
        (["domain", "yaml", empty, target], "empty rule", b"", None),
        (["domain", "mrs", empty, target], "EOF", b"", None),
        (["classical", "text", classical, target], "runtime error: invalid memory address or nil pointer dereference", b"", None),
        (["classical", "text", forbidden, target], "empty rule", b"", None),
        (["classical", "text", empty, target], "empty rule", b"", None),
        (["classical", "mrs", go_mrs, target], "invalid format", b"", None),
        (["ipcidr", "mrs", go_mrs, target], "invalid behavior", b"", None),
        (["domain", "mrs", bad_version, target], "version is invalid", b"", None),
        (["domain", "mrs", bad_length, target], "length is invalid", b"", None),
        (["domain", "text", source, target, "--ignored"], None, None, None),
        (["ipcidr", "text", cidrs, target], None, None, None),
    ]
    if os.name == "posix":
        non_utf = os.fsencode(root) + b"/rules-\xff.txt"
        with open(non_utf, "wb") as rules:
            rules.write(b"example.test\n")
        non_utf_target = os.fsencode(root) + b"/converted-\xfe.mrs"
        cases.append((["domain", "text", non_utf, target], None, None, None))
        cases.append((["domain", "text", non_utf, non_utf_target], None, None, None))
    if Path("/dev/stdin").exists():
        cases.append((["domain", "text", "/dev/stdin", target], None, None, b"example.test\n"))
    if Path("/dev/full").exists():
        cases.append((["domain", "text", source, "/dev/full"], "write /dev/full: no space left on device", original_target, None))
        cases.append((["domain", "mrs", go_mrs, "/dev/full"], None, original_target, None))

    for i, (args, diagnostic, expected_target, stdin) in enumerate(cases):
        actual = []
        for j, binary in enumerate(binaries):
            output_path = args[3] if len(args) > 3 and isinstance(args[3], bytes) else target
            with open(output_path, "wb") as output:
                output.write(original_target)
            result = run_conversion(binary, args, root / f"cli-{i}-{j}.fallback", stdin=stdin)
            stderr = result.stderr.splitlines()[:1]
            expected_stderr = [f"panic: {diagnostic}".encode()] if diagnostic is not None else []
            assert stderr == expected_stderr, (binary, args, stderr, expected_stderr)
            assert result.returncode == (0 if diagnostic is None else 2), (binary, args, result.returncode)
            warnings = [line.split(b" level=", 1)[-1] for line in result.stdout.splitlines()]
            with open(output_path, "rb") as output:
                data = output.read()
            if expected_target is not None:
                assert data == expected_target, (binary, args, data)
            actual.append((warnings, data))
        assert all(value == actual[0] for value in actual), (args, actual)
    return len(cases)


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
                results.append((target.read_bytes(), decode(target), exported.read_bytes()))
            if len(results) == 2:
                assert results[0] == results[1], (i, text, [value[2] for value in results])

        source = root / "zero-count.mrs"
        wire = bytearray(decode(root / "0-0.mrs"))
        wire[5:13] = b"\0" * 8
        with source.open("wb") as encoded:
            subprocess.run(["zstd", "-qc"], input=wire, stdout=encoded, check=True, timeout=6)
        for binary in binaries:
            target = root / "zero-count.txt"
            result = convert(binary, "domain", "mrs", source, target)
            assert_rejected(result, target, "empty rule", binary)
        frames = compare_frame_boundaries(root, binaries)
        decode_cases = compare_frame_reader(root, binaries, root / "0-0.mrs")
        cli_cases = compare_command(root, binaries, root / "0-0.mrs")
    total = len(CASES) + 1
    print(f"MRS single-block encoding, rule payload and export parity {total}/{total}")
    print(f"MRS frame, compressed blocks, and checksum parity {frames}/{frames}")
    print(f"MRS decoder parity {decode_cases}/{decode_cases}")
    print(f"MRS CLI argument, diagnostic, and filesystem parity {cli_cases}/{cli_cases}")


if __name__ == "__main__":
    main()
