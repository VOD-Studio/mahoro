#!/usr/bin/env python3
"""Compare configurable Linux TUN tables and rule priorities in private namespaces."""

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
base = runpy.run_path(str(CASES / "tun-auto-route-parity.py"))
controller = base["controller"]
device, ip, query, route = (base[name] for name in ("device", "ip", "query", "route"))
tun = base["tun"]
TUN = base["TUN"]
VETH = base["VETH"]
MAX_U32 = 2**32 - 1
INDICES = (
    (0, 0), (2022, 9000), (1, 1), (252, 100), (256, 32755),
    (1201, 32768), (MAX_U32, MAX_U32 - 10),
)


def kernel_state():
    return {family: {
        "rules": query(family, "rule"),
        "routes": query(family, "route", "show", "table", "all"),
    } for family in ("-4", "-6")}


def configuration(mixed, *, enabled=True, table=0, priority=0, **options):
    return {
        "mode": "rule", "mixed-port": mixed, "log-level": "info", "ipv6": True,
        "tun": {
            "enable": enabled, "device": TUN, "dns-mode": "disabled",
            "iproute2-table-index": table, "iproute2-rule-index": priority, **options,
        },
        "rules": ["MATCH,DIRECT"],
    }


def update(ctl, config, status=204):
    response = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})
    assert response[0] == status, response
    return response[2]


def effective_policy(state, initial, table, priority):
    private_table = str(table or 2022)
    priority = priority or 9000
    result = {}
    for family, values in state.items():
        baseline = initial[family]
        added_rules = [rule for rule in values["rules"] if rule not in baseline["rules"]]
        assert [rule for rule in values["rules"] if rule not in added_rules] == baseline["rules"]
        owned_routes = [row for row in values["routes"] if row.get("dev") == TUN]
        assert [row for row in values["routes"] if row not in owned_routes] == baseline["routes"]
        rules_by_family = {
            "-4": (0, 1, 1, 2, 2, 2, 10),
            "-6": (0, 0, 1, 1, 1, 2, 10),
        }
        assert [rule["priority"] for rule in added_rules] == [
            priority + offset for offset in rules_by_family[family]
        ], (table, priority, family, added_rules)
        assert all(rule["goto"] == priority + 10 for rule in added_rules if "goto" in rule)
        assert all(rule["table"] in ("main", private_table) for rule in added_rules if "table" in rule)
        default, = [row for row in owned_routes if row["dst"] == "default"]
        assert default["table"] == private_table, (table, priority, family, default)
        result[family] = {"rules": added_rules, "default": default}
    return result


def assert_bad_indices(binary, ctl, mixed, folder, env, fallback):
    cases = (
        ("iproute2-table-index", {"table": -1}),
        ("iproute2-table-index", {"table": 253}),
        ("iproute2-table-index", {"table": 254}),
        ("iproute2-table-index", {"table": 255}),
        ("iproute2-table-index", {"table": MAX_U32 + 1}),
        ("iproute2-table-index", {"table": MAX_U32 + 255}),
        ("iproute2-rule-index", {"priority": -1}),
        ("iproute2-rule-index", {"priority": 32756}),
        ("iproute2-rule-index", {"priority": 32767}),
        ("iproute2-rule-index", {"priority": MAX_U32 - 9}),
        ("iproute2-rule-index", {"priority": MAX_U32}),
        ("iproute2-rule-index", {"priority": MAX_U32 + 1}),
    )
    baseline = kernel_state()
    ifindex = device()["ifindex"]
    path = folder / "invalid.json"
    for key, overrides in cases:
        config = configuration(mixed, **overrides)
        response = update(ctl, config, status=400)
        assert key in response["message"], response
        assert device()["ifindex"] == ifindex and kernel_state() == baseline

        # Even when an otherwise unsupported selector is present, a dangerous index
        # is rejected before the Front Door can run Mihomo with it.
        config["tun"]["include-mac-address"] = ["02:00:00:00:00:01"]
        config["mixed-port"] = 0
        path.write_text(json.dumps(config))
        assert_runtime_error(binary, folder, path, env, key)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        assert device()["ifindex"] == ifindex and kernel_state() == baseline

    parsed = subprocess.run([binary, "-t", "-d", str(folder), "-f", str(path)],
                            capture_output=True, text=True, env=os.environ | env, timeout=5)
    assert parsed.returncode == 0 and kernel_state() == baseline, parsed


def assert_runtime_error(binary, folder, path, env, diagnostic):
    command = [binary, "-d", str(folder), "-f", str(path)]
    process = subprocess.Popen(command, env=os.environ | env, start_new_session=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        output, _ = process.communicate(timeout=5)
        assert process.returncode == 1 and diagnostic in output, (process.returncode, output)
    finally:
        if process.poll() is None:
            tun["stop"](process)


def assert_other_selector_dispatch(binary, kind, folder, env, fallback, baseline):
    config = configuration(0, table=1201, priority=3000, **{"include-mac-address": ["02:00:00:00:00:01"]})
    path = folder / "unsupported-selector.json"
    path.write_text(json.dumps(config))
    if kind == "native":
        assert_runtime_error(binary, folder, path, env, "TUN include-mac-address is unavailable")
    else:
        ctl, = controller["free_ports"](1)
        command = [binary, "-d", str(folder), "-f", str(path),
                   "-ext-ctl", f"127.0.0.1:{ctl}", "-secret", controller["SECRET"]]
        process = subprocess.Popen(command, env=os.environ | env, start_new_session=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def controller_ready():
            try:
                return controller["request"](ctl, "GET", "/configs")[0] == 200
            except OSError:
                return False

        try:
            tun["wait_for"](device, "fallback for unsupported include-mac-address")
            assert fallback.read_bytes(), fallback
            tun["wait_for"](controller_ready, "include-mac-address fallback controller")
            # The reference registers its shutdown signal handler after bringing up the TUN.
            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            tun["wait_for"](lambda: device() is None, "include-mac-address fallback cleanup")
            state = kernel_state()
            assert state == baseline, (baseline, state)
        finally:
            tun["stop"](process)
    link, state = device(), kernel_state()
    assert link is None and state == baseline, (link, baseline, state)


def exercise(binary, kind):
    result = []
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-indices-") as temp:
        folder = Path(temp)
        fallback = folder / "fallback.log"
        env = {"PATH": temp, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        ctl, mixed = controller["free_ports"](2)
        # IPv6 duplicate-address detection can add the veth's local route after link creation.
        tun["wait_for"](
            lambda: any(row["dst"].startswith("fe80:") for row in
                        query("-6", "route", "show", "table", "local", "dev", VETH)),
            "veth IPv6 link-local route",
        )
        baseline = kernel_state()
        config = configuration(mixed, enabled=False)
        with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
            update(ctl, config)
            for table, priority in INDICES:
                config = configuration(mixed, table=table, priority=priority)
                update(ctl, config)
                assert device() is not None, (table, priority, (home / "process.log").read_text())
                policy = effective_policy(kernel_state(), baseline, table, priority)
                result.append({"table": table, "priority": priority, "policy": policy})
                if (table, priority) == (1, 1):
                    base["traffic"](ctl)
                    base["traffic"](ctl, socket.AF_INET6)
                if priority >= 32768:
                    assert route("-4", tun["TARGET"])["dev"] == VETH
                    assert route("-6", base["V6_TARGET"])["dev"] == VETH
            if kind != "reference":
                assert_bad_indices(binary, ctl, mixed, folder, env, fallback)

            # Failure on the second address family rolls back the first route for the
            # selected table and preserves the preexisting conflicting IPv6 route.
            table, priority = 256, 6030
            ip("-6", "route", "add", "default", "dev", VETH, "table", table)
            update(ctl, configuration(mixed, table=table, priority=priority))
            assert device() is None
            assert "add route 1" in (home / "process.log").read_text()
            routes = query("-6", "route", "show", "table", str(table))
            conflict, = routes
            assert conflict["dst"] == "default" and conflict["dev"] == VETH
            ip("-6", "route", "del", "default", "dev", VETH, "table", table)
            assert kernel_state() == baseline

            external = ("pref", priority + 1, "to", "192.0.2.77/32", "lookup", 4202)
            if kind != "reference":
                ip("-4", "rule", "add", *external)
            cleanup = kernel_state()
            update(ctl, configuration(mixed, table=table, priority=priority))
            assert device() is not None
            result.append({"table": table, "priority": priority,
                           "policy": effective_policy(kernel_state(), cleanup, table, priority)})
        assert device() is None and kernel_state() == cleanup
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        if kind != "reference":
            ip("-4", "rule", "del", *external)
            assert_other_selector_dispatch(binary, kind, folder, env, fallback, baseline)
    print(json.dumps(result), flush=True)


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
        print(f"{binary}: {len(actual)} index policies and lifecycle checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", kind, binary]:
            exercise(binary, kind)
        case _:
            main()
