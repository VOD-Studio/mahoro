#!/usr/bin/env python3
"""Compare Linux TUN input interface policy in private network namespaces."""

import argparse
import json
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
strict = runpy.run_path(str(CASES / "tun-strict-route-parity.py"))
base = strict["base"]
controller, device, ip, query, tun = (
    base[key] for key in ("controller", "device", "ip", "query", "tun")
)
config, policy, probe, update = (strict[key] for key in ("config", "policy", "probe", "update"))
TUN, VETH = base["TUN"], base["VETH"]
TARGET4, TARGET6 = strict["TARGET4"], strict["TARGET6"]
PRIORITY = strict["PRIORITY"]
PORTS = (("tcp", tun["TCP_PORT"]), ("udp", tun["UDP_PORT"]))
INGRESS = (
    ("left", "192.0.2.1/30", "192.0.2.2", "2001:db8:1::1/64", "2001:db8:1::2"),
    ("right", "192.0.2.5/30", "192.0.2.6", "2001:db8:2::1/64", "2001:db8:2::2"),
)


def configure_ingress():
    for name, ipv4, _, ipv6, _ in INGRESS:
        ip("link", "add", name, "type", "dummy")
        ip("link", "set", name, "addrgenmode", "none")
        ip("addr", "add", ipv4, "dev", name)
        ip("-6", "addr", "add", ipv6, "dev", name, "nodad")
        ip("link", "set", name, "up")
    # The outer command creates this namespace before any networking is configured.
    for setting in ("ipv4/ip_forward", "ipv6/conf/all/forwarding"):
        Path("/proc/sys/net", setting).write_text("1\n")


def ingress_lookup(family, address, interface):
    _, _, ipv4, _, ipv6 = next(entry for entry in INGRESS if entry[0] == interface)
    source = ipv4 if family == "-4" else ipv6
    return {
        protocol: query(family, "route", "get", address, "from", source, "iif", interface,
                        "ipproto", protocol, "dport", port)[0]["dev"]
        for protocol, port in PORTS
    }


def record(phase, baseline, expectations):
    current = policy()
    sources = {}
    for family, socket_family, destination in (
        ("-4", socket.AF_INET, TARGET4), ("-6", socket.AF_INET6, TARGET6),
    ):
        for interface, expected in zip(("lo", "left", "right"), expectations, strict=True):
            if interface == "lo":
                result = probe(socket_family, destination, expected=expected)
            else:
                result = ingress_lookup(family, destination, interface)
                assert result == dict.fromkeys(("tcp", "udp"), expected), (family, interface, result)
            sources[f"{family}/{interface}"] = result
    output = {"phase": phase, "paths": sources}
    for family in ("-4", "-6"):
        output[family] = {
            "rules": [row for row in current[family]["rules"] if row not in baseline[family]["rules"]],
            "routes": current[family]["routes"],
        }
    print(json.dumps(output), flush=True)


def exercise(binary, parent_namespace, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent_namespace
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-interface-") as directory:
        configure_ingress()
        baseline = policy()
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        disabled = config(mixed, enabled=False)
        with controller["daemon"](binary, json.dumps(disabled), ctl, mixed, env=env) as home:
            for phase, expectations, options in (
                ("unfiltered", (TUN, TUN, TUN), {}),
                ("allow-only-right", (VETH, VETH, TUN), {"include-interface": ["right"]}),
                ("allow-left-and-local", (TUN, TUN, VETH), {"include-interface": ["lo", "left"]}),
                ("include-takes-precedence", (TUN, TUN, VETH),
                 {"include-interface": ["left", "lo"], "exclude-interface": ["lo", "left", "right"]}),
                ("exclude-left", (TUN, VETH, TUN), {"exclude-interface": ["left"]}),
                ("exclude-local-and-right", (VETH, TUN, VETH), {"exclude-interface": ["right", "lo"]}),
                ("detached-interface", (VETH, VETH, VETH), {"include-interface": ["absent"]}),
                ("empty-name-inclusion", (TUN, TUN, TUN), {"include-interface": [""]}),
                ("empty-name-exclusion", (VETH, VETH, VETH), {"exclude-interface": [""]}),
                ("no-auto-route", (VETH, VETH, VETH),
                 {"include-interface": ["left", "lo"], "auto_route": False}),
            ):
                settings = config(mixed, **options)
                status = update(ctl, settings)
                assert status["enable"] and device(), (status, Path(home, "process.log").read_text())
                record(phase, baseline, expectations)
                if phase == "allow-left-and-local":
                    before = policy()
                    ifindex = device()["ifindex"]
                    settings["tun"]["include-interface"].reverse()
                    assert update(ctl, settings)["enable"]
                    assert device()["ifindex"] == ifindex and policy() == before
                    record("sorted-reload-preserves-listener", baseline, expectations)

            for label, names in (("duplicate-interface", ["lo", "lo"]),
                                 ("overlong-interface", ["lo", "z" * 16])):
                settings = config(mixed, **{"include-interface": names})
                assert not update(ctl, settings)["enable"] and device() is None, (
                    label, Path(home, "process.log").read_text()
                )
                assert policy() == baseline
                record(label, baseline, (VETH, VETH, VETH))

            settings = config(mixed, strict=True, ipv6=False, **{"exclude-interface": ["left"]})
            assert update(ctl, settings)["enable"]
            unreachable = [row for row in policy()["-6"]["rules"] if row.get("action") == "unreachable"]
            assert len(unreachable) == 1 and unreachable[0]["priority"] == PRIORITY, unreachable
            assert ingress_lookup("-4", TARGET4, "left") == dict.fromkeys(("tcp", "udp"), VETH)
            assert ingress_lookup("-4", TARGET4, "right") == dict.fromkeys(("tcp", "udp"), TUN)
            probe(socket.AF_INET, TARGET4, expected=TUN)
            probe(socket.AF_INET6, TARGET6, expected="unreachable")
            print(json.dumps({"phase": "strict-filters-only-configured-family", "rules": unreachable}),
                  flush=True)

            update(ctl, config(mixed, **{"include-interface": ["lo", "right"]}))
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "disabled interface-filtered TUN")
            assert policy() == baseline
            record("patch-removes-filter", baseline, (VETH, VETH, VETH))
            if native:
                external = ("pref", PRIORITY, "iif", "lo", "goto", PRIORITY + 2)
                ip("-4", "rule", "add", *external)
                before = policy()
                settings = config(mixed, **{"include-interface": ["left", "lo"]})
                assert not update(ctl, settings)["enable"] and device() is None
                assert policy() == before, (policy(), before)
                ip("-4", "rule", "del", *external)
                assert policy() == baseline
            assert update(ctl, config(mixed, **{"exclude-interface": ["left", "right"]}))["enable"]
        assert device() is None and policy() == baseline
        record("exit-removes-filter", baseline, (VETH, VETH, VETH))

        ctl, mixed = controller["free_ports"](2)
        startup = config(mixed, **{"include-interface": ["right"]})
        with controller["daemon"](binary, json.dumps(startup), ctl, mixed, env=env):
            tun["wait_for"](lambda: device() and ingress_lookup("-4", TARGET4, "right")["tcp"] == TUN,
                            "input interface policy on daemon startup")
            record("startup-filter", baseline, (VETH, VETH, TUN))
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "cleanup after filtered TUN startup")
        assert policy() == baseline
        record("startup-cleanup", baseline, (VETH, VETH, VETH))
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    baseline = None
    parent_namespace = str(Path("/proc/self/ns/net").readlink())
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if not binary:
            continue
        binary = str(Path(binary).resolve())
        run = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                              __file__, "--isolated", binary, parent_namespace, kind],
                             capture_output=True, text=True)
        if run.returncode:
            print(run.stdout)
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if baseline is None:
            baseline = actual
        else:
            for expected, found in zip(baseline, actual, strict=True):
                assert expected == found, (binary, expected, found)
        print(f"{binary}: {len(actual)} TUN input interface policy cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent_namespace, kind]:
            exercise(binary, parent_namespace, kind != "reference")
        case _:
            main()
