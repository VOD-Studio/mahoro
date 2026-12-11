#!/usr/bin/env python3
"""Compare Linux strict-route policy and real TCP/UDP in private namespaces."""

import argparse
import errno
import json
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
base = runpy.run_path(str(CASES / "tun-auto-route-parity.py"))
controller, device, ip, query, tun = (
    base[key] for key in ("controller", "device", "ip", "query", "tun")
)
TUN, VETH = base["TUN"], base["VETH"]
TARGET4, TARGET6 = tun["TARGET"], base["V6_TARGET"]
TABLE, PRIORITY = 1823, 4151


def config(mixed, *, ipv6=True, enabled=True, strict=False, auto_route=True, **options):
    return {
        "mode": "rule", "mixed-port": mixed, "log-level": "info", "ipv6": ipv6,
        "rules": ["MATCH,DIRECT"],
        "tun": {"enable": enabled, "device": TUN, "dns-mode": "disabled", "auto-route": auto_route,
                "strict-route": strict, "iproute2-table-index": TABLE,
                "iproute2-rule-index": PRIORITY, **options},
    }


def update(ctl, config):
    message = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})
    assert message[0] == 204, message
    return controller["request"](ctl, "GET", "/configs")[2]["tun"]


def policy():
    output = {}
    for family in ("-4", "-6"):
        output[family] = {
            "rules": query(family, "rule"),
            "routes": query(family, "route", "show", "table", TABLE, allow_missing=True),
        }
    return output


def assert_clean(baseline):
    state = policy()
    assert state == baseline, (state, baseline)


def route_device(family, target, proto, port):
    found = ip("-j", family, "route", "get", target, "ipproto", proto, "dport", port, check=False)
    if found.returncode:
        return found.stderr.rstrip()
    return json.loads(found.stdout)[0]["dev"]


def startup_tun_ready():
    port = tun["TCP_PORT"]
    if route_device("-4", TARGET4, "tcp", port) != TUN:
        return False
    try:
        with socket.create_connection((TARGET4, port), timeout=1) as channel:
            channel.sendall(b"strict-route readiness")
            return channel.recv(128) == b"strict-route readiness"
    except OSError:
        return False


def probe(family, target, *, expected):
    family_opt = "-4" if family == socket.AF_INET else "-6"
    tcp_port, udp_port = tun["TCP_PORT"], tun["UDP_PORT"]
    summary = {}
    for proto, port, skt in (("tcp", tcp_port, socket.SOCK_STREAM),
                              ("udp", udp_port, socket.SOCK_DGRAM)):
        found = route_device(family_opt, target, proto, port)
        with socket.socket(family, skt) as channel:
            channel.settimeout(3)
            try:
                channel.connect((target, port))
                channel.sendall(b"strict-route-probe")
                assert channel.recv(128) == b"strict-route-probe"
            except OSError as err:
                result = errno.errorcode.get(err.errno, str(err))
            else:
                result = "echo"
        if expected == "unreachable":
            assert "No route to host" in found or "Network is unreachable" in found, (target, proto, found)
            assert result in {"ENETUNREACH", "EHOSTUNREACH"}, (target, proto, result)
        else:
            assert found == expected and result == "echo", (target, proto, found, result)
        summary[proto] = (found, result)
    return summary


def record(phase, state, baseline, data):
    print(json.dumps({
        "phase": phase, "data": data,
        "added_rules4": [row for row in state["-4"]["rules"] if row not in baseline["-4"]["rules"]],
        "added_rules6": [row for row in state["-6"]["rules"] if row not in baseline["-6"]["rules"]],
        "routes4": state["-4"]["routes"], "routes6": state["-6"]["routes"],
    }), flush=True)


def active(ctl, mixed, baseline, phase, expect4, expect6, **options):
    settings = config(mixed, **options)
    actual = update(ctl, settings)
    state = policy()
    assert actual["enable"] and bool(actual.get("strict-route")) == bool(options.get("strict")), actual
    unreachable = [row for row in state["-6"]["rules"] if row.get("action") == "unreachable"]
    priority = options.get("iproute2-rule-index", PRIORITY)
    if actual.get("strict-route") and actual.get("auto-route") and not actual.get("inet6-address"):
        assert len(unreachable) == 1 and unreachable[0]["priority"] == priority, state
    else:
        assert not unreachable, state
    v4 = probe(socket.AF_INET, TARGET4, expected=expect4)
    v6 = probe(socket.AF_INET6, TARGET6, expected=expect6)
    record(phase, state, baseline, {"v4": v4, "v6": v6})
    return settings, state, device()["ifindex"]


def exercise(binary, native):
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-strict-oracle-") as scratch:
        ip("-6", "rule", "add", "pref", PRIORITY - 1, "to", "fd00:2200::/64", "lookup", "main")
        baseline = policy()
        fallback = Path(scratch, "fallback.log")
        env = {"PATH": scratch, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed,
                                  env=env) as home:
            update(ctl, config(mixed, enabled=False))
            assert device() is None
            assert_clean(baseline)
            active(ctl, mixed, baseline, "ordinary-v4", TUN, VETH, ipv6=False)
            strict, strict_state, strict_index = active(
                ctl, mixed, baseline, "strict-v4", TUN, "unreachable", ipv6=False, strict=True)
            assert update(ctl, strict)["enable"] and device()["ifindex"] == strict_index
            assert policy() == strict_state
            record("same-reload", policy(), baseline, {"same_link": True})

            active(ctl, mixed, baseline, "strict-v4-moved-index", TUN, "unreachable",
                   ipv6=False, strict=True, **{"iproute2-rule-index": PRIORITY + 19})
            active(ctl, mixed, baseline, "strict-v4-after-main-table", VETH, VETH,
                   ipv6=False, strict=True, **{"iproute2-rule-index": 32768})
            active(ctl, mixed, baseline, "strict-empty-v6-list", TUN, "unreachable",
                   strict=True, **{"inet6-address": []})
            active(ctl, mixed, baseline, "strict-excluded-missing-v6", VETH, "unreachable",
                   ipv6=False, strict=True, **{"route-exclude-address": ["0.0.0.0/0", "::/0"]})
            _, dual, _ = active(ctl, mixed, baseline, "ordinary-dual", TUN, TUN)
            _, strict_dual, _ = active(ctl, mixed, baseline, "strict-dual", TUN, TUN, strict=True)
            assert dual == strict_dual
            _, excluded, _ = active(ctl, mixed, baseline, "strict-excluded-configured-v6",
                                     TUN, VETH, strict=True, **{"route-exclude-address": ["::/0"]})
            assert not excluded["-6"]["routes"]
            assert excluded["-6"]["rules"] == dual["-6"]["rules"]
            active(ctl, mixed, baseline, "strict-no-auto-route-v4", VETH, VETH,
                   ipv6=False, strict=True, auto_route=False)
            assert_clean(baseline)

            active(ctl, mixed, baseline, "before-failed-update", TUN, "unreachable",
                   ipv6=False, strict=True)
            broken = update(ctl, config(mixed, ipv6=False, strict=True, **{
                "route-address": ["203.0.113.0/24", "203.0.113.0/24"],
            }))
            assert not broken["enable"] and device() is None, Path(home, "process.log").read_text()
            assert_clean(baseline)
            record("failed-update-unblocks", policy(), baseline, {
                "v4": probe(socket.AF_INET, TARGET4, expected=VETH),
                "v6": probe(socket.AF_INET6, TARGET6, expected=VETH),
            })
            active(ctl, mixed, baseline, "before-PATCH", TUN, "unreachable",
                   ipv6=False, strict=True)
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "disabled strict TUN")
            assert_clean(baseline)
            record("PATCH-unblocks", policy(), baseline, {
                "v6": probe(socket.AF_INET6, TARGET6, expected=VETH),
            })
            active(ctl, mixed, baseline, "before-exit", TUN, "unreachable", ipv6=False, strict=True)
        assert device() is None
        assert_clean(baseline)
        record("exit-unblocks", policy(), baseline, {
            "v4": probe(socket.AF_INET, TARGET4, expected=VETH),
            "v6": probe(socket.AF_INET6, TARGET6, expected=VETH),
        })

        ctl, mixed = controller["free_ports"](2)
        settings = config(mixed, ipv6=False, strict=True, **{"iproute2-rule-index": 0})
        with controller["daemon"](binary, json.dumps(settings), ctl, mixed, env=env):
            tun["wait_for"](startup_tun_ready, "routed strict-route startup")
            state = policy()
            blocked, = [row for row in state["-6"]["rules"] if row.get("action") == "unreachable"]
            assert blocked["priority"] == 9000, blocked
            record("strict-on-startup-default-priority", state, baseline, {
                "v4": probe(socket.AF_INET, TARGET4, expected=TUN),
                "v6": probe(socket.AF_INET6, TARGET6, expected="unreachable"),
            })
            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            tun["wait_for"](lambda: device() is None, "strict-route startup cleanup")
        assert_clean(baseline)
        if native:
            # A later IPv4 rule failure must remove the already acknowledged IPv6 block
            # and leave the conflicting external rule in place.
            external = ("pref", PRIORITY, "to", "198.18.0.0/30", "lookup", TABLE)
            ip("-4", "rule", "add", *external)
            conflict = policy()
            ctl, mixed = controller["free_ports"](2)
            with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed,
                                      env=env) as home:
                update(ctl, config(mixed, enabled=False))
                failed = update(ctl, config(mixed, ipv6=False, strict=True))
                assert not failed["enable"] and device() is None, Path(home, "process.log").read_text()
                assert "add rule 1/8" in Path(home, "process.log").read_text()
                assert_clean(conflict)
                probe(socket.AF_INET6, TARGET6, expected=VETH)
            assert_clean(conflict)
            ip("-4", "rule", "del", *external)
            assert_clean(baseline)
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
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", kind, binary], capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        actual = [json.loads(line) for line in result.stdout.splitlines()]
        if expected is None:
            expected = actual
        else:
            assert len(actual) == len(expected)
            for want, got in zip(expected, actual, strict=True):
                assert want == got, (binary, want, got)
        print(f"{binary}: {len(actual)} strict-route policy and lifecycle cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", kind, binary]:
            exercise(binary, kind != "reference")
        case _:
            main()
