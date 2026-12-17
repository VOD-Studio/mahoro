#!/usr/bin/env python3
"""Compare root flag parsing, help, and diagnostics with the pinned binary."""

import argparse
import base64
import os
from pathlib import Path
import re
import runpy
import signal
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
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


def normalized_output(stdout):
    stdout = re.sub(r'(?m)^time="[^"]+"', 'time="<timestamp>"', stdout)
    return re.sub(r"Initial configuration complete, total time: [0-9]+ms",
                  "Initial configuration complete, total time: <elapsed>", stdout)


def invocation(binary, arguments, home, env, data="mode: rule\n"):
    result = subprocess.run(
        [binary, *arguments],
        cwd=home,
        env=env,
        input=data,
        text=True,
        capture_output=True,
        timeout=5,
        umask=0o022 if os.name == "posix" else -1,
    )
    stderr = re.sub(r"(?m)^Usage of .*:$", "Usage of <binary>:", result.stderr)
    return result.returncode, normalized_output(result.stdout), stderr


def config_files(binary, home, env):
    cases = (
        (["-t", "-f", "missing/deep.yaml"], "Initial configuration directory error"),
        (["-t", "-f", "."], f"read {home}: is a directory"),
        (["-t", "-f", "empty.yaml"], "is empty"),
        (["-t", "-age-secret-key", "# comment\nnot-an-identity", "-f", "-"], "error at line 2"),
        (["-age-secret-key", "# comment only", "-config", "AA="], "no identities found"),
    )
    observed = []
    for flags, message in cases:
        result = invocation(binary, flags, home, env)
        assert message in result[1], result
        observed.append(result)

    config = home / "generated.yaml"
    alias = home / "alias.yaml"
    alias.symlink_to(config.name)
    try:
        result = invocation(binary, ["-t", "-f", str(alias)], home, env)
        assert result[0] == 0 and "create a initial config file" in result[1], result
        assert config.read_bytes() == b"mixed-port: 7890"
        assert config.stat().st_mode & 0o777 == 0o644
        observed.append(result)
    finally:
        alias.unlink()
        config.unlink(missing_ok=True)
    return observed


def daemon_from_stdin(binary, home, env):
    port, mixed = controller["free_ports"](2)
    args = [binary, "-d", home, "-f", "-", "-ext-ctl", f"127.0.0.1:{port}",
            "-secret", controller["SECRET"]]
    body = f"mixed-port: {mixed}\nmode: rule\nlog-level: info\n".encode()
    env = {
        **env,
        "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK": "0",
        "CLASH_OVERRIDE_EXTERNAL_UI_DIR": "",
    }
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(args, cwd=home, env=env, stdin=subprocess.PIPE,
                                   stdout=output, stderr=output)
        try:
            process.stdin.write(body)
            process.stdin.close()

            def wait_for_mode(mode):
                deadline = time.monotonic() + 5
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        status, _, config = controller["request"](port, "GET", "/configs")
                        if status == 200 and config["mixed-port"] == mixed and config["mode"] == mode:
                            return
                    except OSError:
                        pass
                    time.sleep(0.025)
                output.seek(0)
                raise AssertionError((binary, mode, output.read().decode(errors="replace")))

            wait_for_mode("rule")
            assert controller["request"](port, "PATCH", "/configs", {"mode": "global"})[0] == 204
            wait_for_mode("global")
            process.send_signal(signal.SIGHUP)
            wait_for_mode("rule")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def config_string_cases():
    encoded = base64.b64encode(b"mode: direct\n").decode("ascii")
    return [
        ([*prefix, "-config", content], code)
        for prefix in ([], ["-t"])
        for content, code in (
            ("A", 1),
            ("AA=", 1),
            ("AA=\r\n", 1),
            ("AA=\rA", 1),
            ("AAA==", 1),
            ("AQ==\n!", 1),
            ("QUJD\nRA\n", 1),
            ("\r\nA=AA", 1),
            ("AA\N{LATIN SMALL LETTER E WITH ACUTE}=", 1),
            (encoded, 0),
            (encoded[:5] + "\r\n" + encoded[5:], 0),
        )
        if code != 0 or prefix
    ]


def non_utf8_paths(binary, home, env):
    directory = b"native-\xff"
    relative = directory + b"/rules-\xfe.yaml"
    default = directory + b"/config.yaml"
    home_bytes = os.fsencode(home)
    os.makedirs(os.path.join(home_bytes, directory), exist_ok=True)
    for filename in (relative, default):
        with open(os.path.join(home_bytes, filename), "wb") as config:
            config.write(b"mode: direct\n")
    for flags, extra_env, filename in (
        ([b"-f", relative], {}, relative),
        ([b"-f=" + relative], {}, relative),
        ([], {"CLASH_CONFIG_FILE": relative}, relative),
        ([b"-d", directory], {}, default),
        ([b"-d=" + directory], {}, default),
        ([], {"CLASH_HOME_DIR": directory}, default),
    ):
        result = subprocess.run(
            [binary, "-t", *flags], cwd=home, env={**env, **extra_env},
            capture_output=True, timeout=5,
        )
        assert result.returncode == 0 and result.stderr == b"", result
        assert result.stdout.splitlines()[-1] == (
            b"configuration file " + os.path.join(home_bytes, filename) + b" test is successful"
        ), result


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
        (home / "empty.yaml").touch()
        reference = options.original.resolve()
        invalid_identities = (
            "# skipped\r\n\r\nnot-an-identity",
            "AGE-SECRET-KEY-1INVALID",
            "AGE-SECRET-KEY-1QqQQQQ",
            "AGE-SECRET-KEY-1QQQQQQ",
            "AGE-SECRET-KEY-PQ-1BAD",
            "AGE-SECRET-KEY-1XYZ 1QQQQQQ",
        )
        cases = CASES + config_string_cases() + [
            (["-t", "-age-secret-key", identity, "-f", "-"], 0)
            for identity in invalid_identities
        ]
        expected = [
            invocation(reference, arguments, home, env) for arguments, _ in cases
        ]
        assert [result[0] for result in expected] == [code for _, code in cases], expected
        empty = invocation(reference, ["-t", "-f", "-"], home, env, data="")
        assert empty[0] == 0 and "configuration file config.yaml test is successful" in empty[1]
        if os.name == "posix":
            file_cases = config_files(reference, home, env)
            daemon_from_stdin(reference, home, env)
            non_utf8_paths(reference, home, env)
        for binary in (options.build, options.front_door):
            if binary is None:
                continue
            for (arguments, _), result in zip(cases, expected, strict=True):
                actual = invocation(binary.resolve(), arguments, home, env)
                assert actual == result, (binary, arguments, result, actual)
            assert invocation(binary.resolve(), ["-t", "-f", "-"], home, env, data="") == empty
            if os.name == "posix":
                assert config_files(binary.resolve(), home, env) == file_cases, binary
                daemon_from_stdin(binary.resolve(), home, env)
                non_utf8_paths(binary.resolve(), home, env)
            print(f"{binary}: root flags, stdin, and native path checks passed")
        if options.front_door:
            assert not fallback.exists() or fallback.stat().st_size == 0


if __name__ == "__main__":
    main()
