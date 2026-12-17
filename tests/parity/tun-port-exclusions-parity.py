#!/usr/bin/env python3
"""Compare Linux TUN port exclusion policies with pinned Mihomo."""

import argparse
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
strict = runpy.run_path(str(CASES / "tun-strict-route-parity.py"))
base, config, policy, update = (strict[key] for key in ("base", "config", "policy", "update"))
controller, device, query, tun = (base[key] for key in ("controller", "device", "query", "tun"))
TUN, VETH = base["TUN"], base["VETH"]
FIELDS = ("exclude-src-port", "exclude-src-port-range", "exclude-dst-port", "exclude-dst-port-range")
PORTS = (("tcp", socket.SOCK_STREAM, 46005, tun["TCP_PORT"]),
         ("udp", socket.SOCK_DGRAM, 46006, tun["UDP_PORT"]))


def ports(settings):
    return {key: settings[key] for key in FIELDS if key in settings}


def traffic(expected, *, bound_source=None):
    routes = {}
    for family, domain, any_address, target in (
        ("-4", socket.AF_INET, "0.0.0.0", strict["TARGET4"]),
        ("-6", socket.AF_INET6, "::", strict["TARGET6"]),
    ):
        for (protocol, kind, source, destination), path in zip(PORTS, expected, strict=True):
            if protocol == "tcp" and bound_source is not None:
                source = bound_source
            route = query(family, "route", "get", target, "ipproto", protocol,
                          "sport", source, "dport", destination)[0]["dev"]
            assert route == path, (family, protocol, route, path)
            payload = b"tun-port-policy"
            with socket.socket(domain, kind) as peer:
                peer.settimeout(4)
                if protocol == "tcp" and bound_source is not None:
                    peer.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    peer.bind((any_address, source))
                peer.connect((target, destination))
                peer.sendall(payload)
                response = tun["read"](peer, len(payload)) if kind == socket.SOCK_STREAM else peer.recv(128)
                assert response == payload
            routes[f"{family}/{protocol}"] = route
    return routes


def record(phase, expected, baseline, status, *, bound_source=None):
    current = policy()
    print(json.dumps({
        "phase": phase,
        "paths": traffic(expected, bound_source=bound_source),
        "ports": ports(status),
        "enable": status["enable"],
        "rules": {family: [rule for rule in present["rules"] if rule not in baseline[family]["rules"]]
                  for family, present in current.items()},
    }), flush=True)


def exercise(binary, parent_namespace):
    assert str(Path("/proc/self/ns/net").readlink()) != parent_namespace
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-ports-") as directory:
        baseline = policy()
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        disabled = config(mixed, enabled=False)
        with controller["daemon"](binary, json.dumps(disabled), ctl, mixed, env=env) as home:
            current = update(ctl, config(mixed))
            assert current["enable"] and device()
            index = device()["ifindex"]
            record("all-ports", (TUN, TUN), baseline, current)
            settings = {"exclude-src-port": [46005], "exclude-dst-port": [7001]}
            current = update(ctl, config(mixed, **settings))
            assert not ports(current) and device()["ifindex"] == index, current
            record("port-only-reload", (TUN, TUN), baseline, current)
            current = update(ctl, config(mixed, mtu=8801, **settings))
            assert ports(current) == settings and device()["ifindex"] != index, current
            record("single-port-exclusions", (VETH, VETH), baseline, current, bound_source=46005)
            index = device()["ifindex"]
            current = update(ctl, config(mixed, mtu=8801))
            assert ports(current) == settings and device()["ifindex"] == index, current
            record("port-only-removal", (VETH, VETH), baseline, current, bound_source=46005)

            for phase, mtu, options, expected in (
                ("source-and-interface", 8802, {
                    "exclude-src-port-range": ["0xb3b4:0xb3b5"], "include-interface": ["lo"],
                }, (VETH, TUN)),
                ("destination-range", 8803, {"exclude-dst-port-range": ["0x1b58:0x1b58"]}, (VETH, TUN)),
                ("narrowed-destination-range", 8804, {"exclude-dst-port-range": ["72537:72537"]}, (TUN, VETH)),
                ("manual-ignores-port-rules", 8805, {
                    "auto_route": False, "exclude-src-port": [46005],
                }, (VETH, VETH)),
            ):
                current = update(ctl, config(mixed, mtu=mtu, **options))
                assert current["enable"] and device(), (current, Path(home, "process.log").read_text())
                bound_source = 46004 if phase == "source-and-interface" else None
                record(phase, expected, baseline, current, bound_source=bound_source)

            for i, (field, entry, diagnostic) in enumerate((
                ("exclude-src-port-range", "4000:", "missing range end: 4000:"),
                ("exclude-dst-port-range", ":8000", "missing range start: :8000"),
                ("exclude-src-port-range", "bad:8000", 'parse range start: strconv.ParseUint: parsing "bad": invalid syntax'),
                ("exclude-dst-port-range", "1:0x100000000",
                 'parse range end: strconv.ParseUint: parsing "0x100000000": value out of range'),
                ("exclude-dst-port-range", "8002:8000", None),
                ("exclude-dst-port-range", "0:0", None),
                ("exclude-src-port-range", "4294967296x:1",
                 'parse range start: strconv.ParseUint: parsing "4294967296x": value out of range'),
                ("exclude-src-port-range", "no-separator", "missing ':' in range: no-separator"),
            ), 8820):
                settings = config(mixed, mtu=i, auto_route=(entry != "no-separator"), **{field: [entry]})
                test = subprocess.run([binary, "-t", "-d", directory, "-f", "-"], env=env,
                                      input=json.dumps(settings), text=True, capture_output=True, timeout=6)
                assert test.returncode == 0, test
                current = update(ctl, settings)
                assert not current["enable"] and device() is None and policy() == baseline, current
                messages = [json.loads(line.split(" msg=", 1)[1]) for line in
                            Path(home, "process.log").read_text().splitlines()
                            if " msg=" in line and "Start TUN listening error:" in line]
                if diagnostic:
                    assert messages[-1] == f"Start TUN listening error: parse {field.replace('-', '_')}: {diagnostic}", messages
                else:
                    assert "add rule 0/16" in messages[-1] and "invalid argument" in messages[-1].lower(), messages
                record(entry, (VETH, VETH), baseline, current)

            current = update(ctl, config(mixed, mtu=8860, **{"exclude-dst-port": [7001]}))
            record("recovered-after-invalid-exclusions", (TUN, VETH), baseline, current)
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "disabled TUN port policy")
            assert policy() == baseline

        ctl, mixed = controller["free_ports"](2)
        initial = config(mixed, **{"exclude-dst-port": [7001]})
        with controller["daemon"](binary, json.dumps(initial), ctl, mixed, env=env):
            def active():
                status, _, result = controller["request"](ctl, "GET", "/configs")
                if status != 200 or not result["tun"]["enable"]:
                    return None
                for address in (strict["TARGET4"], strict["TARGET6"]):
                    try:
                        with socket.create_connection((address, tun["TCP_PORT"]), timeout=1) as peer:
                            payload = b"TUN ready"
                            peer.sendall(payload)
                            if tun["read"](peer, len(payload)) != payload:
                                return None
                    except (AssertionError, OSError):
                        return None
                return result["tun"]

            current = tun["wait_for"](active, "port exclusions at startup")
            assert ports(current) == {"exclude-dst-port": [7001]}
            record("startup-port-exclusion", (TUN, VETH), baseline, current)
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "disabled port policy from startup")
        assert policy() == baseline
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    expected = None
    namespace = str(Path("/proc/self/ns/net").readlink())
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        binary = str(Path(binary).resolve())
        run = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                              __file__, "--isolated", binary, namespace], capture_output=True, text=True)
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
        print(f"{binary}: {len(actual)} TUN port exclusion cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, namespace]:
            exercise(binary, namespace)
        case _:
            main()
