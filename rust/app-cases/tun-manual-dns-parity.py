#!/usr/bin/env python3
"""Compare explicit Linux manual TUN DNS settings using a private resolvectl stub."""

import argparse
import concurrent.futures
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
base = runpy.run_path(str(CASES / "tun-auto-route-parity.py"))
controller, device, query, tun = (
    base[key] for key in ("controller", "device", "query", "tun")
)
TUN, TABLE = base["TUN"], base["TABLE"]
V4_DNS = "198.18.0.2"
V6_DNS = "fdfe:dcba:9876::2"
REVERT = ["revert", TUN]


def config(mixed, *, ipv6=False, enabled=True, mode=None, v6=None, fake_range=None):
    options = {"enable": enabled, "device": TUN, "auto-route": False}
    for key, value in (("dns-mode", mode), ("inet6-address", v6)):
        if value is not None:
            options[key] = value
    value = {
        "mode": "rule", "mixed-port": mixed, "log-level": "info", "ipv6": ipv6,
        "tun": options, "rules": ["MATCH,DIRECT"],
    }
    if fake_range is not None:
        value["dns"] = {"fake-ip-range": fake_range}
    return value


def update(ctl, value):
    response = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(value)})
    assert response[0] == 204, response
    status, _, active = controller["request"](ctl, "GET", "/configs")
    assert status == 200, active
    return active["tun"]


def configure_stub(folder):
    log = folder / "resolvectl.log"
    executable = folder / "resolvectl"
    blocked = folder / "hold-domain"
    failure = folder / "exit-with-error"
    executable.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys, time\n"
        "with open(os.environ['MAHORO_MANUAL_DNS_LOG'], 'a') as trace:\n"
        "    print(json.dumps(sys.argv[1:]), file=trace)\n"
        "if sys.argv[1] == 'domain':\n"
        "    deadline = time.monotonic() + 6\n"
        "    while os.path.exists(os.environ['MAHORO_MANUAL_DNS_HOLD']):\n"
        "        if time.monotonic() >= deadline:\n"
        "            sys.exit(18)\n"
        "        time.sleep(.01)\n"
        "if os.path.exists(os.environ['MAHORO_MANUAL_DNS_FAILURE']):\n"
        "    sys.exit(19)\n"
    )
    executable.chmod(0o755)
    return executable, log, blocked, failure


def trace(log):
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def settings(servers):
    return [["domain", TUN, "~."], ["default-route", TUN, "true"], ["dns", TUN, *servers]]


def expect_trace(log, commands):
    base["check_dns_trace"](log, commands)
    assert trace(log) == commands, (commands, trace(log))


def active_tun(ctl, value):
    result = update(ctl, value)
    assert result["enable"] and device() is not None
    return device()["ifindex"]


def stop_tun(ctl):
    response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
    assert response[0] == 204, response
    tun["wait_for"](lambda: device() is None, "manual TUN PATCH disable")


def snapshots(label, log):
    print(json.dumps({"phase": label, "commands": trace(log)}), flush=True)


def no_cross_generation_writes(ctl, mixed, log, blocked):
    offset = len(trace(log))
    warm = config(mixed, mode="native")
    blocked.touch()
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as tasks:
        put = tasks.submit(controller["request"], ctl, "PUT", "/configs",
                           {"payload": json.dumps(warm)})
        try:
            tun["wait_for"](lambda: len(trace(log)) > offset, "delayed resolvectl domain")
            assert not put.done(), "reload returned before its DNS child completed"
            patch = tasks.submit(controller["request"], ctl, "PATCH", "/configs",
                                 {"tun": {"enable": False}})
            try:
                patch.result(timeout=0.15)
            except concurrent.futures.TimeoutError:
                pass
            else:
                raise AssertionError("PATCH returned while the previous DNS child was still running")
            assert trace(log)[offset:] == [["domain", TUN, "~."]]
        finally:
            blocked.unlink(missing_ok=True)
        assert put.result(timeout=6)[0] == 204
        assert patch.result(timeout=6)[0] == 204
    tun["wait_for"](lambda: device() is None, "delayed DNS generation disabled")
    assert trace(log)[offset:] == [*settings([V4_DNS]), REVERT], trace(log)


def exercise(binary, native):
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-manual-dns-") as scratch:
        folder = Path(scratch)
        executable, log, blocked, failure = configure_stub(folder)
        fallback = folder / "fallback.log"
        env = {
            "PATH": str(folder),
            "MAHORO_MANUAL_DNS_LOG": str(log),
            "MAHORO_MANUAL_DNS_HOLD": str(blocked),
            "MAHORO_MANUAL_DNS_FAILURE": str(failure),
            "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        }
        ctl, mixed = controller["free_ports"](2)
        baseline = query("-6", "rule")
        with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed,
                                  env=env) as home:
            update(ctl, config(mixed, enabled=False))
            for mode in (None, "", "disabled"):
                active_tun(ctl, config(mixed, mode=mode, ipv6=True))
                assert not trace(log)
            snapshots("default-and-disabled-modes-inert", log)

            ipv4 = config(mixed, mode="native")
            index = active_tun(ctl, ipv4)
            expected = settings([V4_DNS])
            expect_trace(log, expected)
            assert active_tun(ctl, ipv4) == index and trace(log) == expected
            snapshots("native-ipv4-and-equal-reload", log)

            dual = config(mixed, mode="native", ipv6=True)
            index = active_tun(ctl, dual)
            expected += [REVERT, *settings([V4_DNS, V6_DNS])]
            expect_trace(log, expected)
            assert active_tun(ctl, dual) == index and trace(log) == expected
            snapshots("native-dual-stack", log)

            active_tun(ctl, config(mixed, mode="hijack", ipv6=True, v6=["fded:33::1/128"]))
            expected += [REVERT, *settings([V4_DNS])]
            expect_trace(log, expected)
            snapshots("explicit-hijack-and-ipv6-host-prefix", log)

            active_tun(ctl, config(mixed, mode="native", ipv6=True, fake_range="198.18.0.3/16"))
            expected += [REVERT, *settings([V6_DNS])]
            expect_trace(log, expected)
            snapshots("usable-ipv6-server-only", log)

            active_tun(ctl, config(mixed, mode="disabled"))
            expected += [REVERT]
            expect_trace(log, expected)
            snapshots("explicit-disabled-reverts-previous-generation", log)

            invalid = config(mixed, mode="native", fake_range="198.18.0.3/16")
            log_offset = Path(home, "process.log").stat().st_size
            reply = update(ctl, invalid)
            assert not reply["enable"] and not device()
            assert trace(log) == expected and query("-6", "rule") == baseline
            evidence = Path(home, "process.log").read_bytes()[log_offset:].decode()
            assert "no IPv4 server configured and no usable next address in 198.18.0.3/30 for DNS" in evidence
            snapshots("no-server-fails-before-any-command", log)

            executable.rename(folder / "resolvectl.saved")
            active_tun(ctl, invalid)
            stop_tun(ctl)
            assert trace(log) == expected
            (folder / "resolvectl.saved").rename(executable)
            snapshots("missing-resolvectl-noop", log)

            failure.touch()
            active_tun(ctl, ipv4)
            expected += settings([V4_DNS])
            expect_trace(log, expected)
            stop_tun(ctl)
            expected += [REVERT]
            expect_trace(log, expected)
            failure.unlink()
            snapshots("commands-can-fail-and-patch-reverts", log)

            active_tun(ctl, dual)
            expected += settings([V4_DNS, V6_DNS])
            expect_trace(log, expected)
        assert device() is None and query("-6", "rule") == baseline
        expected += [REVERT]
        expect_trace(log, expected)
        snapshots("exit-reverts-and-cleans-routes", log)

        ctl, mixed = controller["free_ports"](2)
        before = len(trace(log))
        with controller["daemon"](binary, json.dumps(config(mixed, mode="native")), ctl, mixed,
                                  env=env):
            expect_trace(log, [*expected, *settings([V4_DNS])])
            assert device() is not None
        expected += [*settings([V4_DNS]), REVERT]
        expect_trace(log, expected)
        assert trace(log)[before:] == [*settings([V4_DNS]), REVERT]
        assert device() is None and query("-6", "rule") == baseline
        snapshots("native-mode-on-daemon-startup", log)

        if native:
            ctl, mixed = controller["free_ports"](2)
            with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed,
                                      env=env):
                update(ctl, config(mixed, enabled=False))
                failed = update(ctl, config(mixed, mode="native", ipv6=True,
                                            fake_range="198.18.0.3/16", v6=["fded:33::1/128"]))
                assert not failed["enable"] and not device()
                assert not query("-6", "route", "show", "table", TABLE, allow_missing=True)
                assert query("-6", "rule") == baseline and trace(log) == expected
                no_cross_generation_writes(ctl, mixed, log, blocked)
            assert query("-6", "rule") == baseline
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if not binary:
            continue
        binary = str(Path(binary).resolve())
        run = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                              __file__, "--isolated", kind, binary], capture_output=True, text=True)
        if run.returncode:
            print(run.stdout)
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if expected is None:
            expected = actual
        else:
            assert len(actual) == len(expected)
            for want, got in zip(expected, actual, strict=True):
                assert want == got, (binary, want, got)
        print(f"{binary}: {len(actual)} manual TUN DNS lifecycle cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", kind, binary]:
            exercise(binary, kind != "reference")
        case _:
            main()
