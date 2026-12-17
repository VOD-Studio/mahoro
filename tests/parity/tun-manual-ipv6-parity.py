#!/usr/bin/env python3
"""Compare Linux manual IPv6 TUN policy and bound TCP/UDP in private namespaces."""

import argparse
import errno
import json
import os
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
V6_TARGET, V6_GATEWAY = base["V6_TARGET"], base["V6_GATEWAY"]
TUN6 = "fdfe:dcba:9876::1/126"
TABLE = 2022


def config(mixed, *, ipv6=True, enabled=True, **options):
    return {
        "mode": "rule", "mixed-port": mixed, "log-level": "info", "ipv6": ipv6,
        "rules": ["MATCH,DIRECT"],
        "tun": {"enable": enabled, "device": TUN, "auto-route": False,
                "dns-mode": "disabled", **options},
    }


def update(ctl, value):
    result = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(value)})
    assert result[0] == 204, result
    return controller["request"](ctl, "GET", "/configs")[2]["tun"]


def v6_rules():
    return query("-6", "rule")


def v4_rules():
    return query("-4", "rule")


def manual_rules():
    return [row for row in v6_rules() if row.get("oif") == TUN or row.get("oifname") == TUN]


def lookup(family, target, prot, port, bound=False):
    inf = ("oif", TUN) if bound else ()
    result = ip("-j", family, "route", "get", target, *inf, "ipproto", prot, "dport", port, check=False)
    if result.returncode:
        return result.stderr.strip()
    return json.loads(result.stdout)[0]["dev"]


def traffic(ctl, family, bound, expected):
    ipv6 = family == socket.AF_INET6
    friendly, target = ("-6", V6_TARGET) if ipv6 else ("-4", tun["TARGET"])
    observed = set()
    with socket.socket(family, socket.SOCK_STREAM) as tcp, socket.socket(family, socket.SOCK_DGRAM) as udp:
        for conn, protocol, port, payload in (
            (tcp, "tcp", tun["TCP_PORT"], b"manual-outbound-tcp"),
            (udp, "udp", tun["UDP_PORT"], b"manual-outbound-udp"),
        ):
            conn.settimeout(3)
            if bound:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, TUN.encode() + b"\0")
            outcome = lookup(friendly, target, protocol, port, bound)
            try:
                conn.connect((target, port))
                conn.sendall(payload)
                assert conn.recv(128) == payload
            except OSError as error:
                if expected == "unreachable":
                    assert "Network is unreachable" in outcome, outcome
                    assert error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH), error
                    observed.add(errno.errorcode[error.errno])
                    continue
                raise
            assert outcome == expected, (protocol, target, outcome, expected)
            observed.add("echo")
        if expected == TUN:
            def through_tun():
                _, _, body = controller["request"](ctl, "GET", "/connections")
                return {item["metadata"]["network"] for item in body["connections"]
                        if item["metadata"].get("type") == "Tun" and
                        item["metadata"].get("destinationIP") == target}
            tun["wait_for"](lambda: through_tun() == {"tcp", "udp"}, "manual-bound TUN flows")
    return sorted(observed)


def show(label, **details):
    print(json.dumps({"phase": label, **details}), flush=True)


def add_minimum(priority, prefix):
    ip("-6", "rule", "add", "pref", priority, "to", prefix, "lookup", "main")


def exercise(binary, native):
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-manual-policy-") as scratch:
        tun["wait_for"](
            lambda: any(row["dst"].startswith("fe80:") for row in
                        query("-6", "route", "show", "table", "local", "dev", VETH)),
            "veth IPv6 route DAD",
        )
        baseline4, baseline6 = v4_rules(), v6_rules()
        fallback = Path(scratch, "fallback.log")
        env = {"PATH": scratch, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed, env=env) as home:
            update(ctl, config(mixed, enabled=False))

            update(ctl, config(mixed, ipv6=False, **{"iproute2-table-index": 254, "iproute2-rule-index": -1}))
            assert v4_rules() == baseline4 and v6_rules() == baseline6 and not manual_rules()
            show("ipv4-only-no-rule", traffic=traffic(ctl, socket.AF_INET, False, VETH))

            update(ctl, config(mixed, **{"inet6-address": [], "iproute2-table-index": 255}))
            assert v4_rules() == baseline4 and v6_rules() == baseline6 and not manual_rules()
            show("dual-with-empty-v6-no-rule", traffic=traffic(ctl, socket.AF_INET6, False, VETH))

            # An unrelated route in the selected table belongs to the caller.
            sentinel = ("2001:db8:44::32/128", "dev", VETH, "table", TABLE)
            ip("-6", "route", "add", *sentinel)
            private_baseline = query("-6", "route", "show", "table", TABLE)
            main_baseline6 = [row for row in query("-6", "route", "show", "table", "main") if row["dev"] != TUN]
            manual = config(mixed, **{"iproute2-rule-index": 185})
            actual = update(ctl, manual)
            assert actual["inet6-address"] == [TUN6]
            rule = manual_rules()
            target_rule, = rule
            assert (target_rule["priority"], target_rule["table"]) == (32765, str(TABLE)), rule
            assert v4_rules() == baseline4
            private_active = query("-6", "route", "show", "table", TABLE)
            owned = [row for row in private_active if row["dev"] == TUN]
            assert [row for row in private_active if row["dev"] != TUN] == private_baseline
            default, = owned
            assert default["dst"] == "default" and default["gateway"] == "fdfe:dcba:9876::2", owned
            current_main = query("-6", "route", "show", "table", "main")
            assert [row for row in current_main if row["dev"] != TUN] == main_baseline6
            generated, = [row for row in current_main if row["dev"] == TUN and
                          row["dst"] == "fdfe:dcba:9876::/126"]
            assert generated["protocol"] == "kernel", current_main
            show("default-table", rules=rule, connected=generated, routes=private_active,
                 ipv4_tcp_udp=traffic(ctl, socket.AF_INET, False, VETH),
                 ipv6_tcp_udp=traffic(ctl, socket.AF_INET6, False, VETH),
                 default_bound=traffic(ctl, socket.AF_INET6, True, TUN))
            selective = config(mixed, **{"route-address": ["2001:db8:77::/64", "203.0.113.0/24"]})
            update(ctl, selective)
            private_active = query("-6", "route", "show", "table", TABLE)
            owned = [row for row in private_active if row["dev"] == TUN]
            selected, = owned
            assert selected["dst"] == "2001:db8:77::/64", owned
            assert not query("-4", "route", "show", "table", TABLE, allow_missing=True)
            show("selective-makes-target-unreachable", routes=private_active,
                 traffic=traffic(ctl, socket.AF_INET6, True, "unreachable"))
            add_manual_target = (f"{V6_TARGET}/128", "dev", TUN, "table", TABLE)
            ip("-6", "route", "add", *add_manual_target)
            show("bound-uses-caller-route", rules=manual_rules(),
                 traffic=traffic(ctl, socket.AF_INET6, True, TUN))
            ip("-6", "route", "del", *add_manual_target)
            update(ctl, manual)
            rule = manual_rules()

            add_minimum(401, "fd00:3201::/64")
            before = device()["ifindex"]
            update(ctl, manual)
            assert device()["ifindex"] == before and manual_rules() == rule
            show("lower-rule-does-not-reselect-on-identical-reload", rules=rule)
            changed = config(mixed, **{"iproute2-table-index": 181, "mtu": 1400,
                                       "iproute2-rule-index": 1, "auto-detect-interface": True})
            update(ctl, changed)
            assert device()["ifindex"] != before
            rule = manual_rules()
            target_rule, = rule
            assert (target_rule["priority"], target_rule["table"]) == (400, "181"), rule
            low_routes = query("-6", "route", "show", "table", 181, allow_missing=True)
            assert [entry["dst"] for entry in low_routes] == ["default"], low_routes
            show("custom-low-table-dynamic-priority", rules=rule, routes=low_routes)
            add_minimum(201, "fd00:3202::/64")
            ip("-6", "route", "del", "default")
            ip("-6", "route", "add", "default", "via", V6_GATEWAY, "dev", VETH, "metric", 115)
            assert manual_rules() == rule
            assert traffic(ctl, socket.AF_INET6, False, VETH) == ["echo"]
            update(ctl, config(mixed, **{"iproute2-table-index": (1 << 32) - 1, "mtu": 1600}))
            rule = manual_rules()
            target_rule, = rule
            assert (target_rule["priority"], target_rule["table"]) == (200, str((1 << 32) - 1)), rule
            show("default-route-change-stable-new-listener-reselects", rules=rule)

            update(ctl, config(mixed, **{
                "route-address": ["2001:db8:99::/124"], "inet4-route-address": [f"{V6_TARGET}/128"],
                "inet6-route-exclude-address": ["2001:db8:99::/124"],
            }))
            paths = query("-6", "route", "show", "table", TABLE)
            assert [row["dst"] for row in paths if row["dev"] == TUN] == [V6_TARGET], paths
            show("legacy-inclusion-and-exclusion", routes=paths,
                 traffic=traffic(ctl, socket.AF_INET6, True, TUN))

            update(ctl, config(mixed, **{"route-exclude-address": ["::/0"]}))
            assert manual_rules() and query("-6", "route", "show", "table", TABLE) == private_baseline
            show("fully-excluded-keeps-oif-rule", rules=manual_rules(),
                 traffic=traffic(ctl, socket.AF_INET6, True, "unreachable"))

            for prefix in ("fded:33::1/128", "198.19.10.1/32"):
                update(ctl, config(mixed, **{"inet6-address": [prefix]}))
                paths = query("-6", "route", "show", "table", TABLE)
                default, = [row for row in paths if row["dev"] == TUN]
                assert default["dst"] == "default" and "gateway" not in default, default
                assert manual_rules()
                show("no-gateway-on-host-prefix", address=prefix, routes=paths)

            for label, options, error in [
                ("wrong-family-gateway", {"inet6-address": ["198.19.10.1/30"]},
                 "gateway, source, and destination ip are not the same IP family"),
                ("duplicate-routes", {"route-address": ["2001:db8:77::/64"] * 2}, "file exists"),
            ]:
                offset = Path(home, "process.log").stat().st_size
                failed = update(ctl, config(mixed, **options))
                assert not failed["enable"] and device() is None
                failure = Path(home, "process.log").read_bytes()[offset:].decode().lower()
                assert error.lower() in failure, failure
                assert query("-6", "route", "show", "table", TABLE) == private_baseline
                assert not manual_rules()
                show(label, cleaned=True, external_routes=private_baseline)

            update(ctl, config(mixed, **{"iproute2-rule-index": 32766}))
            if native:
                assert_bad_tables(binary, ctl, mixed, Path(scratch), env, fallback, private_baseline)
            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            tun["wait_for"](lambda: device() is None, "manual IPv6 PATCH cleanup")
            assert not manual_rules()
            assert v4_rules() == baseline4
            assert len(v6_rules()) == len(baseline6) + 2, v6_rules()
            show("PATCH-no-owned-rules", rules=v6_rules())
            update(ctl, config(mixed))
            assert device()
        assert device() is None and not manual_rules()
        assert v4_rules() == baseline4 and len(v6_rules()) == len(baseline6) + 2
        assert not fallback.exists() or not fallback.read_bytes()
        assert query("-6", "route", "show", "table", TABLE) == private_baseline
        show("exit-no-owned-rules", rules=v6_rules(), external_routes=private_baseline)


def assert_bad_tables(binary, ctl, mixed, folder, env, fallback, external):
    rules = v6_rules()
    index = device()["ifindex"]
    path = folder / "unsafe.json"
    for table in (-1, 253, 254, 255, (1 << 32) + 207):
        unsafe = config(mixed, **{"iproute2-table-index": table, "auto-redirect": True})
        status, _, response = controller["request"](
            ctl, "PUT", "/configs", {"payload": json.dumps(unsafe)})
        assert status == 400 and "iproute2-table-index" in response["message"], response
        unsafe["mixed-port"] = 0
        path.write_text(json.dumps(unsafe))
        run = subprocess.run([binary, "-d", str(folder), "-f", str(path)],
                             env=os.environ | env, capture_output=True, text=True, timeout=5)
        assert run.returncode == 1 and "iproute2-table-index" in run.stdout + run.stderr, run
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        assert v6_rules() == rules and device()["ifindex"] == index
        routes = query("-6", "route", "show", "table", TABLE)
        assert [entry for entry in routes if entry["dev"] != TUN] == external


def priority_corner(binary, kind):
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-manual-priority-") as scratch:
        if kind in ("zero", "conflict"):
            add_minimum(1, "fd00:32ff::/64")
            if kind == "conflict":
                ip("-6", "rule", "add", "pref", 0, "oif", TUN, "lookup", TABLE)
        else:
            assert kind == "no-positive"
            for rule in v6_rules():
                if rule["priority"] > 0:
                    ip("-6", "rule", "del", "pref", rule["priority"])
        baseline = v6_rules()
        fallback = Path(scratch, "fallback.log")
        env = {"PATH": scratch, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed,
                                  env=env) as home:
            update(ctl, config(mixed, enabled=False))
            active = update(ctl, config(mixed))
            if kind == "conflict":
                assert not active["enable"] and not device()
                assert "add rule 0/1" in Path(home, "process.log").read_text()
                assert v6_rules() == baseline, (v6_rules(), baseline)
            else:
                assert active["enable"] and device()
                own, = manual_rules()
                assert own["priority"] == 0, own
                assert [row for row in v6_rules() if row != own] == baseline
        assert not device() and v6_rules() == baseline, (v6_rules(), baseline)
        assert not query("-6", "route", "show", "table", TABLE, allow_missing=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(kind, "preserved built-in and external rules")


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
        isolated = ["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__]
        run = subprocess.run([*isolated, "--isolated", kind, binary], capture_output=True, text=True)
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
        print(f"{binary}: {len(actual)} manual IPv6 TUN cases passed", flush=True)
        if kind != "reference":
            for corner in ("zero", "no-positive", "conflict"):
                subprocess.run([*isolated, "--corner", binary, corner], check=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", kind, binary]:
            exercise(binary, kind != "reference")
        case ["--corner", binary, kind]:
            priority_corner(binary, kind)
        case _:
            main()
