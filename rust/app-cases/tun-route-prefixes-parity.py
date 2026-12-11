#!/usr/bin/env python3
"""Compare Linux TUN static routes and exclusions in private network namespaces."""

import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


base = runpy.run_path(str(Path(__file__).with_name("tun-auto-route-parity.py")))
controller, query, ip, device, route, tun = (
    base[key] for key in ("controller", "query", "ip", "device", "route", "tun")
)
TUN = base["TUN"]
VETH = base["VETH"]
TABLE = "1823"

SCENARIOS = (
    ("plain", True, {}, 204, True),
    ("v4-only-include", True, {"route-address": ["203.0.113.0/25"]}, 204, True),
    ("wrong-family-aliases", True, {
        "route-address": ["203.0.113.0/25", "2001:db8:99::/126"],
        "inet4-route-address": ["2001:db8:99::10/127"],
        "inet6-route-address": ["203.0.113.128/25"],
    }, 204, True),
    ("subtraction", True, {
        "route-address": ["203.0.113.0/24", "203.0.113.0/25", "2001:db8:99::/124"],
        "route-exclude-address": ["203.0.113.8/29", "2001:db8:99::/126"],
        "inet4-route-exclude-address": ["2001:db8:99::c/126"],
        "inet6-route-exclude-address": ["203.0.113.128/25"],
    }, 204, True),
    ("bypass-both", True, {
        "route-address": ["203.0.113.0/24", "2001:db8:99::/48"],
        "route-exclude-address": ["203.0.113.10/32", "2001:db8:99::10/128"],
    }, 204, True),
    ("erase-family", True, {"route-exclude-address": ["0.0.0.0/0"]}, 204, True),
    ("erase-all", True, {"route-exclude-address": ["0.0.0.0/0", "::/0"]}, 204, True),
    ("default-subtraction", True, {"route-exclude-address": ["0.0.0.0/1", "8000::/1"]}, 204, True),
    ("duplicate", True, {
        "route-address": ["203.0.113.0/24"], "inet4-route-address": ["203.0.113.0/24"],
    }, 204, False),
    ("coalesce-unaffected", True, {
        "route-address": ["203.0.113.0/25", "203.0.113.128/25", "203.0.113.64/26"],
        "route-exclude-address": ["192.0.2.0/24"],
    }, 204, True),
    ("v4-host-bit", True, {"route-address": ["203.0.113.20/27"]}, 204, False),
    ("v6-host-bit", True, {"route-address": ["2001:db8:99::10/123"]}, 204, True),
    ("subtract-host-bit", True, {
        "route-address": ["203.0.113.20/27", "2001:db8:99::10/123"],
        "route-exclude-address": ["192.0.2.0/24", "2001:db8:ab::/48"],
    }, 204, True),
    ("mapped", True, {"route-address": ["::ffff:203.0.113.0/120"]}, 204, False),
    ("ipv6-disabled", False, {
        "route-address": ["2001:db8:99::/48"], "route-exclude-address": ["::/0"],
    }, 204, True),
    ("empty", True, {"route-address": [""]}, 204, True),
    ("null", True, {"route-address": [None]}, 204, True),
    ("map-entry", True, {"route-address": [{}, {"addr": "203.0.113.9", "bits": 24}]}, 204, True),
    ("numeric-entry", True, {"route-address": [234]}, 400, True),
    ("boolean-entry", True, {"route-address": [False]}, 400, True),
    ("malformed", True, {"route-address": ["no-prefix"]}, 400, True),
    ("malformed-legacy", False, {"inet6-route-exclude-address": ["203.0.113.0/33"]}, 400, True),
    ("malformed-zone", True, {"route-exclude-address": ["fe80::1%routea/64"]}, 400, True),
    ("malformed-address", True, {"route-address": ["203.0.113/24"]}, 400, True),
    ("malformed-length", True, {"inet4-route-address": ["203.0.113.0/024"]}, 400, True),
    ("recover", True, {"route-address": ["203.0.113.0/24", "2001:db8:99::/48"]}, 204, True),
)


def routes():
    return {family: query(family, "route", "show", "table", TABLE, allow_missing=True)
            for family in ("-4", "-6")}


def rules():
    return {family: query(family, "rule") for family in ("-4", "-6")}


def config(mixed, *, enabled=True, ipv6=True, reject=False, options=None):
    return {
        "mode": "rule", "mixed-port": mixed, "log-level": "info", "ipv6": ipv6,
        "rules": ["MATCH,REJECT" if reject else "MATCH,DIRECT"],
        "tun": {"device": TUN, "dns-mode": "disabled", "iproute2-table-index": int(TABLE),
                "enable": enabled, **(options or {})},
    }


def update(ctl, value, expected=204):
    status, _, response = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(value)})
    assert status == expected, (status, response, value)
    return response


def route_errors(log):
    # Rust's std::io includes errno numbers and capitalizes the same kernel errors.
    return [line.split("Start TUN listening error: ", 1)[1].rstrip('"')
            .replace("File exists (os error 17)", "file exists")
            .replace("Invalid argument (os error 22)", "invalid argument")
            for line in log.splitlines() if "Start TUN listening error: " in line]


def bypass_traffic():
    for family, target, socket_family in [
        ("-4", tun["TARGET"], socket.AF_INET), ("-6", base["V6_TARGET"], socket.AF_INET6),
    ]:
        assert route(family, target)["dev"] == VETH
        assert route(family, target, "udp", tun["UDP_PORT"])["dev"] == VETH
        with socket.create_connection((target, tun["TCP_PORT"]), timeout=3) as tcp:
            tcp.sendall(b"excluded TCP")
            assert tcp.recv(64) == b"excluded TCP"
        with socket.socket(socket_family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.sendto(b"excluded UDP", (target, tun["UDP_PORT"]))
            assert udp.recvfrom(64)[0] == b"excluded UDP"


def check_provider_selector(binary, kind, temp, env, fallback):
    path = temp / "unsupported.json"
    value = config(0, options={"route-address": ["203.0.113.0/24"], "route-address-set": ["provider"]})
    path.write_text(json.dumps(value))
    port, = controller["free_ports"](1)
    command = [binary, "-d", str(temp), "-f", str(path), "-ext-ctl",
               f"127.0.0.1:{port}", "-secret", controller["SECRET"]]
    process = subprocess.Popen(command, env=os.environ | env, start_new_session=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        if kind == "native":
            log, _ = process.communicate(timeout=5)
            assert process.returncode == 1 and "TUN route-address-set is unavailable" in log, log
        else:
            def controller_ready():
                try:
                    status, _, current = controller["request"](port, "GET", "/configs")
                    return status == 200 and current["tun"]["enable"] and device() is not None
                except OSError:
                    return False

            tun["wait_for"](controller_ready, "route address set fallback controller")
            assert fallback.read_bytes(), fallback
            assert controller["request"](port, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "route address set fallback PATCH cleanup")
    finally:
        if process.poll() is None:
            tun["stop"](process)
    tun["wait_for"](lambda: device() is None, "route address set fallback cleanup")


def exercise(binary, kind):
    snapshots = []
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-route-prefixes-") as temp:
        temp = Path(temp)
        fallback = temp / "fallback.log"
        env = {"PATH": str(temp), "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        ctl, mixed = controller["free_ports"](2)
        baseline = rules()
        active_rules = {}
        with controller["daemon"](binary, json.dumps(config(mixed, enabled=False)), ctl, mixed,
                                  env=env) as home:
            update(ctl, config(mixed, enabled=False))
            record = home / "process.log"
            for label, ipv6, options, status, active in SCENARIOS:
                offset = record.stat().st_size
                old_device = device()
                old = None if old_device is None else old_device["ifindex"]
                response = update(ctl, config(mixed, ipv6=ipv6, reject=label == "bypass-both",
                                              options=options), status)
                if not active:
                    tun["wait_for"](lambda: device() is None, f"{label} rollback device cleanup")
                new = device()
                assert bool(new) == active, (label, record.read_text())
                if status == 400:
                    assert new["ifindex"] == old
                actual = controller["request"](ctl, "GET", "/configs")[2]["tun"]
                assert actual["enable"] == active
                if active:
                    current_rules = rules()
                    dual_stack = bool(actual.get("inet6-address"))
                    assert active_rules.setdefault(dual_stack, current_rules) == current_rules, label
                else:
                    assert rules() == baseline and not any(routes().values())
                messages = route_errors(record.read_bytes()[offset:].decode())
                snapshots.append({
                    "case": label, "response": response, "routes": routes(), "errors": messages,
                    "configured": {key: val for key, val in actual.items()
                                   if key.endswith(("route-address", "route-exclude-address"))},
                })
                if label == "wrong-family-aliases":
                    base["traffic"](ctl)
                    base["traffic"](ctl, socket.AF_INET6)
                    reordered = dict(options)
                    reordered["route-address"] = ["2001:DB8:99::/126", "203.0.113.0/25"]
                    update(ctl, config(mixed, options=reordered))
                    assert device()["ifindex"] == new["ifindex"] and routes() == snapshots[-1]["routes"]
                if label == "bypass-both":
                    bypass_traffic()

            conflict = "2001:db8:98::/48"
            ip("-6", "route", "add", conflict, "dev", VETH, "table", TABLE)
            update(ctl, config(mixed, options={"route-address": ["203.0.113.0/24", conflict]}))
            tun["wait_for"](lambda: device() is None, "partial route rollback device cleanup")
            expected = routes()
            preserved, = expected["-6"]
            assert preserved["dst"] == conflict and preserved["dev"] == VETH
            assert not expected["-4"] and rules() == baseline
            assert route_errors(record.read_text())[-1] == "configure tun interface: add route 1: file exists"
            ip("-6", "route", "del", conflict, "dev", VETH, "table", TABLE)
            update(ctl, config(mixed, options={"route-address": ["203.0.113.0/24", conflict]}))
            assert device() is not None

        assert device() is None and not any(routes().values()) and rules() == baseline
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        if kind != "reference":
            check_provider_selector(binary, kind, temp, env, fallback)
    print(json.dumps(snapshots), flush=True)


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
                                 __file__, "--isolated", kind, binary],
                                capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        actual = json.loads(result.stdout.splitlines()[-1])
        if expected is None:
            expected = actual
        else:
            assert len(actual) == len(expected)
            for want, got in zip(expected, actual, strict=True):
                assert want == got, (binary, want, got)
        print(f"{binary}: {len(actual)} static route and exclusion cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", kind, binary]:
            exercise(binary, kind)
        case _:
            main()
