#!/usr/bin/env python3
"""Compare Linux TUN UID rules and traffic using subordinate UID/GID mappings."""

import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
strict = runpy.run_path(str(CASES / "tun-strict-route-parity.py"))
base, config, policy, update = (strict[key] for key in ("base", "config", "policy", "update"))
controller, device, ip, tun = (base[key] for key in ("controller", "device", "ip", "tun"))
TUN, VETH = base["TUN"], base["VETH"]
PRIORITY = strict["PRIORITY"]
TARGETS = (("-4", socket.AF_INET, strict["TARGET4"]), ("-6", socket.AF_INET6, strict["TARGET6"]))
PORTS = (("tcp", socket.SOCK_STREAM, tun["TCP_PORT"]), ("udp", socket.SOCK_DGRAM, tun["UDP_PORT"]))
UIDS = (0, 1001, 1002, 1003, 1005)
UID_FIELDS = ("include-uid", "include-uid-range", "exclude-uid", "exclude-uid-range")
LAST_UID = 2**32 - 2


def echo_as(uid):
    assert os.geteuid() == uid
    payload = b"tun uid policy"
    for _, domain, address in TARGETS:
        for _, kind, port in PORTS:
            with socket.socket(domain, kind) as peer:
                peer.settimeout(3)
                peer.connect((address, port))
                peer.sendall(payload)
                echo = tun["read"](peer, len(payload)) if kind == socket.SOCK_STREAM else peer.recv(128)
                assert echo == payload


def check_traffic(uid):
    runner = subprocess.run([sys.executable, __file__, "--echo-as", str(uid)], user=uid, group=uid,
                            text=True, capture_output=True, timeout=12)
    assert runner.returncode == 0, (uid, runner.stderr)


def route_paths(expected, *, missing_v6=False):
    for family, _, address in TARGETS:
        for uid in UIDS:
            for protocol, _, port in PORTS:
                route = ip("-j", family, "route", "get", address, "uid", uid,
                           "ipproto", protocol, "dport", port, check=False)
                if missing_v6 and family == "-6":
                    assert route.returncode and any(reason in route.stderr for reason in
                                                   ("No route to host", "Network is unreachable")), route
                else:
                    assert route.returncode == 0, route
                    path = json.loads(route.stdout)[0]["dev"]
                    assert path == expected(uid, protocol), (family, uid, protocol, path)


def record(phase, baseline, status, ranges, expected, *, missing_v6=False, live=False):
    state = policy()
    rule_state = {}
    for family, snapshot in state.items():
        added = [row for row in snapshot["rules"] if row not in baseline[family]["rules"]]
        got = [(row["uid_start"], row["uid_end"]) for row in added if "uid_start" in row]
        want = [] if missing_v6 and family == "-6" else ranges
        assert got == want, (phase, family, got, want)
        rule_state[family] = {"rules": added, "routes": snapshot["routes"]}
    route_paths(expected, missing_v6=missing_v6)
    if live:
        for uid in (0, 1001, 1002):
            check_traffic(uid)
    print(json.dumps({
        "phase": phase, "enable": status["enable"], "policy": rule_state,
        "selectors": {key: status[key] for key in UID_FIELDS if key in status},
    }), flush=True)


def mixed_policy(ranges, *, exclude_tcp=False, enabled=True):
    def path(uid, protocol):
        bypass = any(first <= uid <= last for first, last in ranges)
        return VETH if not enabled or bypass or (exclude_tcp and protocol == "tcp") else TUN
    return path


def exercise(binary, parent, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-uids-") as directory:
        baseline = policy()
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        disabled = config(mixed, enabled=False)
        with controller["daemon"](binary, json.dumps(disabled), ctl, mixed, env=env) as home:
            included = [f"1003:{LAST_UID}", "0:1000"]
            options_cases = (
                ("default", [], {}),
                ("excluded-single", [(1001, 1001)], {"exclude-uid": [1001]}),
                ("merged", [(1001, 1005)], {
                    "exclude-uid": [1003, 1001], "exclude-uid-range": ["0x3ea:0x3eb", "1004:1005"],
                }),
                ("included-complement", [(1001, 1002)], {"include-uid-range": included[:]}),
                ("included-single-plus-range", [(1002, 1002)], {
                    "include-uid": [1001], "include-uid-range": included[:],
                }),
                ("explicit-exclusion", [(1001, 1002)], {
                    "include-uid-range": [f"0:{LAST_UID}"], "exclude-uid-range": ["1001:1002"],
                }),
                ("disjoint-exclusion", [(1001, 1001)], {
                    "include-uid-range": included[:], "exclude-uid": [1001],
                }),
                ("empty-inclusion-after-exclusion", [], {"include-uid": [1001], "exclude-uid": [1001]}),
                ("port-and-interface", [(1001, 1002)], {
                    "exclude-uid-range": ["1001:1002"], "exclude-dst-port": [7000],
                    "include-interface": ["lo"],
                }),
                ("manual", [], {"auto_route": False, "exclude-uid": [1001]}),
            )
            for phase, ranges, options in options_cases:
                settings = config(mixed, **options)
                status = update(ctl, settings)
                assert status["enable"] and device(), (phase, status, Path(home, "process.log").read_text())
                path = mixed_policy(ranges, exclude_tcp=("exclude-dst-port" in options),
                                    enabled=options.get("auto_route", True))
                record(phase, baseline, status, ranges, path, live=phase in {
                    "excluded-single", "included-complement", "port-and-interface", "manual",
                })
                if phase == "merged":
                    before, ifindex = policy(), device()["ifindex"]
                    settings["tun"]["exclude-uid-range"].reverse()
                    settings["tun"]["exclude-uid"].reverse()
                    status = update(ctl, settings)
                    assert status["enable"] and device()["ifindex"] == ifindex and policy() == before
                    record("sorted-reload", baseline, status, ranges, path)

            expected = [(1001, 1001)]
            strict_status = update(ctl, config(mixed, ipv6=False, strict=True, **{"exclude-uid": [1001]}))
            record("strict-v4", baseline, strict_status, expected, mixed_policy(expected), missing_v6=True)
            status = update(ctl, config(mixed, enabled=False))
            assert not status["enable"] and policy() == baseline

            for phase, options, diagnostic in (
                ("reversed-range", {"exclude-uid-range": ["1002:1001"]}, "add rule 0/16"),
                ("unmapped-complement", {"include-uid": [1]}, "add rule 2/18"),
                ("invalid-manual-range", {"exclude-uid-range": ["1001:"], "auto_route": False},
                 "parse exclude_uid_range: missing range end: 1001:"),
                ("uid-error-precedence", {"include-uid-range": ["x"], "exclude-src-port-range": [":53"]},
                 "parse include_uid_range: missing ':' in range: x"),
            ):
                settings = config(mixed, **options)
                check = subprocess.run([binary, "-t", "-d", directory, "-f", "-"], env=env,
                                       input=json.dumps(settings), capture_output=True, text=True, timeout=5)
                assert check.returncode == 0, check.stderr
                status = update(ctl, settings)
                assert not status["enable"] and device() is None and policy() == baseline, (phase, status)
                log = Path(home, "process.log").read_text()
                assert diagnostic in log.split("Start TUN listening error: ")[-1], (phase, log)
                record(phase, baseline, status, [], mixed_policy([], enabled=False))

            if native:
                external = ("pref", PRIORITY, "uidrange", "1002-1002", "goto", PRIORITY + 10)
                ip("-4", "rule", "add", *external)
                before = policy()
                status = update(ctl, config(mixed, **{"exclude-uid": [1000, 1002]}))
                assert not status["enable"] and device() is None and policy() == before
                ip("-4", "rule", "del", *external)
                assert policy() == baseline

            restored = config(mixed, **{"exclude-uid-range": ["1001:1002"]})
            status = update(ctl, restored)
            ranges = [(1001, 1002)]
            record("restored", baseline, status, ranges, mixed_policy(ranges), live=True)
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "UID policy PATCH cleanup")
            assert policy() == baseline
            assert update(ctl, restored)["enable"]
        assert device() is None and policy() == baseline

        ctl, mixed = controller["free_ports"](2)
        startup = config(mixed, **{"exclude-uid-range": ["1001:1002"]})
        with controller["daemon"](binary, json.dumps(startup), ctl, mixed, env=env):
            def ready():
                status, _, result = controller["request"](ctl, "GET", "/configs")
                if status != 200 or not result["tun"]["enable"]:
                    return None
                try:
                    check_traffic(0)
                except AssertionError:
                    return None
                return result["tun"]

            ranges = [(1001, 1002)]
            status = tun["wait_for"](ready, "UID policy at daemon startup")
            record("daemon-startup", baseline, status, ranges, mixed_policy(ranges), live=True)
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "startup UID policy cleanup")
        assert policy() == baseline
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    expected = None
    parent = str(Path("/proc/self/ns/net").readlink())
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if binary is None:
            continue
        binary = str(Path(binary).resolve())
        run = subprocess.run(["unshare", "--user", "--map-root-user", "--map-auto", "--net",
                              sys.executable, __file__, "--isolated", binary, parent, kind],
                             capture_output=True, text=True)
        if run.returncode:
            print(run.stdout)
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if expected is None:
            expected = actual
        else:
            for want, got in zip(expected, actual, strict=True):
                assert want == got, (binary, want, got)
        print(f"{binary}: {len(actual)} TUN UID cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--echo-as", uid]:
            echo_as(int(uid))
        case ["--isolated", binary, parent, kind]:
            exercise(binary, parent, kind != "reference")
        case _:
            main()
