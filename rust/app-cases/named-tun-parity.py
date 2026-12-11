#!/usr/bin/env python3
"""Compare Linux named TUN routing, listener reload and cleanup with Mihomo."""

import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


strict = runpy.run_path(str(Path(__file__).with_name("tun-strict-route-parity.py")))
base, tun = strict["base"], strict["tun"]
controller, query, device = (base[key] for key in ("controller", "query", "device"))
NAME = "named-tun"
INTERFACE = "namedtun"
SECOND_NAME = "manual"
SECOND_INTERFACE = "secondarytun"


def traffic(control):
    def observe():
        status, _, body = controller["request"](control, "GET", "/connections")
        assert status == 200, body
        return {
            (connection["metadata"]["network"], connection["metadata"]["destinationIP"])
            for connection in body["connections"]
            if connection["metadata"]["type"] == "Tun"
            and connection["metadata"]["inboundName"] == NAME
            and connection["chains"] == ["DIRECT"]
        }

    for family, target in ((socket.AF_INET, strict["TARGET4"]), (socket.AF_INET6, strict["TARGET6"])):
        results = strict["probe"](family, target, expected=INTERFACE)
        assert results == {"tcp": (INTERFACE, "echo"), "udp": (INTERFACE, "echo")}
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.connect((target, tun["UDP_PORT"]))
            for payload in (b"", b"after empty", b"", b"after second empty"):
                udp.send(payload)
                assert udp.recv(128) == payload, (target, payload)
        with socket.create_connection((target, tun["TCP_PORT"]), timeout=3) as tcp:
            tcp.sendall(b"named TUN metadata")
            assert tcp.recv(128) == b"named TUN metadata"
            tun["wait_for"](lambda: {("tcp", target), ("udp", target)} <= observe(),
                            f"named TCP and UDP metadata for {target}")


def finder_ownership(binary, env):
    control, mixed = controller["free_ports"](2)
    config = strict["config"](mixed, auto_route=False, ipv6=False, **{"auto-detect-interface": True})
    named = {"type": "tun", "name": NAME, "device": INTERFACE, "auto-detect-interface": True,
             "inet4-address": ["198.19.0.1/30"]}
    config["listeners"] = [named]
    baseline = strict["policy"]()
    with controller["daemon"](binary, json.dumps(config), control, mixed, env=env) as home:
        log = home / "process.log"
        tun["wait_for"](lambda: device(INTERFACE), "named TUN owns automatic interface selection")
        failure = "not allowed two tun listener using auto-detect-interface"
        tun["wait_for"](lambda: f"Start TUN listening error: {failure}" in log.read_text(),
                        "top-level TUN finds the interface selector occupied")
        assert device() is None and strict["policy"]() == baseline
        named_index = device(INTERFACE)["ifindex"]
        response = controller["request"](control, "PATCH", "/configs", {"tun": {"enable": True}})
        assert response[0] == 204 and device() is None and device(INTERFACE)["ifindex"] == named_index

        config["listeners"] = []
        assert strict["update"](control, config)["enable"]
        global_index = device()["ifindex"]
        assert device(INTERFACE) is None and strict["policy"]() == baseline
        config["listeners"] = [named]
        assert strict["update"](control, config)["enable"]
        assert f"Listener {NAME} listen err: {failure}" in log.read_text()
        assert device()["ifindex"] == global_index and device(INTERFACE) is None

        response = controller["request"](control, "PATCH", "/configs", {"tun": {"enable": False}})
        assert response[0] == 204 and device() is None and device(INTERFACE) is None
        config["tun"]["enable"] = False
        assert not strict["update"](control, config)["enable"] and device(INTERFACE) is not None
    assert device() is None and device(INTERFACE) is None and strict["policy"]() == baseline


def run(binary, parent, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    ctl, mixed = controller["free_ports"](2)
    observations = []
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-named-tun-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        baseline = strict["policy"]()
        config = strict["config"](mixed, enabled=False)
        config.update({
            "interface-name": base["VETH"],
            "rules": ["MATCH,REJECT"],
            "sub-rules": {"choose-direct": ["MATCH,DIRECT"]},
            "listeners": [{
                "type": "tun", "name": NAME, "device": INTERFACE, "proxy": "DIRECT",
                "auto-route": True, "dns-mode": "disabled",
                "inet4-address": ["198.19.0.1/30"], "inet6-address": ["fd0a:ca11:33::1/126"],
                "iproute2-table-index": strict["TABLE"], "iproute2-rule-index": strict["PRIORITY"],
                "route-address": ["203.0.113.0/24", "2001:db8:99::/48"],
            }, {
                "type": "tun", "name": SECOND_NAME, "device": SECOND_INTERFACE,
                "inet4-address": ["198.19.1.1/30"],
            }],
        })
        with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
            primary = tun["wait_for"](lambda: device(INTERFACE), "named TUN device")
            secondary = tun["wait_for"](lambda: device(SECOND_INTERFACE), "second named TUN device")
            addresses = query("addr", "show", "dev", INTERFACE)[0]["addr_info"]
            assert {(row["local"], row["prefixlen"]) for row in addresses} >= {
                ("198.19.0.1", 30), ("fd0a:ca11:33::1", 126),
            }
            assert primary["mtu"] == secondary["mtu"] == 9000
            assert device() is None
            assert f"Tun[{NAME}] proxy listening at: {INTERFACE}(" in (home / "process.log").read_text()
            traffic(ctl)
            policy = strict["policy"]()
            observations.append("dual-stack-startup-and-named-proxy")

            if native:
                rejected = deepcopy(config)
                rejected["listeners"][0]["iproute2-table-index"] = 254
                status, _, body = controller["request"](
                    ctl, "PUT", "/configs", {"payload": json.dumps(rejected)},
                )
                assert status == 400 and "reserved" in body["message"], body
                assert device(INTERFACE)["ifindex"] == primary["ifindex"] and strict["policy"]() == policy

            assert not strict["update"](ctl, config)["enable"]
            assert device(INTERFACE)["ifindex"] == primary["ifindex"]
            assert device(SECOND_INTERFACE)["ifindex"] == secondary["ifindex"]
            assert strict["policy"]() == policy
            observations.append("unchanged-reload")

            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            assert device(INTERFACE)["ifindex"] == primary["ifindex"]
            assert strict["policy"]() == policy
            observations.append("top-level-patch")

            config["listeners"][0]["mtu"] = 1440
            del config["listeners"][0]["proxy"]
            config["listeners"][0]["rule"] = "choose-direct"
            assert not strict["update"](ctl, config)["enable"]
            changed = device(INTERFACE)
            assert changed["mtu"] == 1440 and changed["ifindex"] != primary["ifindex"]
            assert device(SECOND_INTERFACE)["ifindex"] == secondary["ifindex"]
            traffic(ctl)
            observations.append("replacement-and-named-sub-rule")

            config["listeners"].pop(0)
            assert not strict["update"](ctl, config)["enable"]
            assert strict["policy"]() == baseline and device(INTERFACE) is None
            assert device(SECOND_INTERFACE)["ifindex"] == secondary["ifindex"]
            observations.append("drop-one-named-interface")
        assert device(SECOND_INTERFACE) is None and strict["policy"]() == baseline
        observations.append("exit-cleanup")
        finder_ownership(binary, env)
        observations.append("auto-detect-finder-ownership")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(json.dumps(observations), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if binary is None:
            continue
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", str(Path(binary).resolve()), parent, kind],
                                capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        observed = json.loads(result.stdout)
        if expected is None:
            expected = observed
        else:
            assert observed == expected, (binary, observed, expected)
        print(f"{binary}: {len(observed)} named TUN runtime checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent, kind]:
            run(binary, parent, kind != "reference")
        case _:
            main()
