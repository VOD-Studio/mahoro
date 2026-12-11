#!/usr/bin/env python3
"""Compare Linux TUN automatic redirection using the iptables backend."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys
import tempfile


strict = runpy.run_path(str(Path(__file__).with_name("tun-strict-route-parity.py")))
base, tun = strict["base"], strict["tun"]
controller, device = base["controller"], base["device"]
TARGETS = (strict["TARGET4"], strict["TARGET6"])


def firewall():
    state = {}
    for program in ("iptables-save", "ip6tables-save"):
        result = subprocess.run([program], check=True, capture_output=True, text=True)
        state[program] = [row for row in result.stdout.splitlines() if "mihomo-" in row]
    return state


def snapshot(label):
    return [label, {
        name: [re.sub(r"--to-ports \d+", "--to-ports PORT", row) for row in rules]
        for name, rules in firewall().items()
    }]


def verify_tcp(ctl, target, inbound_ip, inbound_name="DEFAULT-TUN"):
    with socket.create_connection((target, tun["TCP_PORT"]), timeout=4) as tcp:
        tcp.sendall(b"redirected TCP")
        assert tcp.recv(64) == b"redirected TCP"
        def metadata():
            status, _, stats = controller["request"](ctl, "GET", "/connections")
            assert status == 200
            return next((item["metadata"] for item in stats["connections"]
                         if item["metadata"]["type"] == "Redir"
                         and item["metadata"]["destinationIP"] == target
                         and item["chains"] == ["DIRECT"]), None)
        data = tun["wait_for"](metadata, f"redirected connection to {target}")
        assert data["network"] == "tcp" and data["inboundName"] == inbound_name
        assert data["inboundIP"] == inbound_ip and int(data["destinationPort"]) == tun["TCP_PORT"]


def verify_udp(family, target):
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(3)
        udp.sendto(b"ordinary TUN UDP", (target, tun["UDP_PORT"]))
        data, source = udp.recvfrom(64)
        assert data == b"ordinary TUN UDP" and source[:2] == (target, tun["UDP_PORT"])


def run(binary, parent, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-redirect-") as directory:
        fallback = Path(directory, "fallback.log")
        # Keep resolver commands within the namespace and leave iptables on the command path.
        resolver = Path(directory, "resolvectl")
        resolver.write_text("#!/bin/sh\nexit 0\n")
        resolver.chmod(0o755)
        env = {"DISABLE_NFTABLES": "true", "PATH": directory + os.pathsep + os.environ["PATH"],
               "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        before, baseline = strict["policy"](), firewall()
        assert not any(baseline.values())
        ctl, mixed = controller["free_ports"](2)
        config = strict["config"](mixed, **{
            "auto-redirect": True,
            "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128"],
        })
        config["interface-name"] = base["VETH"]
        checks = []
        with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env):
            def active():
                status, _, settings = controller["request"](ctl, "GET", "/configs")
                assert status == 200, settings
                return settings["tun"].get("enable") and settings["tun"].get("auto-redirect")
            tun["wait_for"](active, "iptables automatic redirect listener")
            initial = firewall()
            assert all(initial.values())
            verify_tcp(ctl, TARGETS[0], "127.0.0.1")
            verify_tcp(ctl, TARGETS[1], "::1")
            for family, target in zip((socket.AF_INET, socket.AF_INET6), TARGETS, strict=True):
                verify_udp(family, target)
            checks.append(snapshot("dual-stack-tcp-and-udp"))

            index = device()["ifindex"]
            assert strict["update"](ctl, config)["enable"]
            assert device()["ifindex"] == index and firewall() == initial
            checks.append(snapshot("identical-reload"))

            config["tun"].update({"dns-mode": "hijack", "mtu": 1420})
            assert strict["update"](ctl, config)["enable"]
            assert device()["ifindex"] != index and device()["mtu"] == 1420
            assert any("--dport 53" in row and "198.18.0.2" in row for row in firewall()["iptables-save"])
            assert any("--dport 53" in row and "fdfe:dcba:9876::2" in row for row in firewall()["ip6tables-save"])
            checks.append(snapshot("reload-with-dns-redirect"))

            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204 and device() is None
            assert strict["policy"]() == before and firewall() == baseline
            checks.append(snapshot("patch-disable"))

            if native:
                subprocess.run(["iptables", "-t", "nat", "-N", "mihomo-prerouting"], check=True)
                try:
                    failed = strict["update"](ctl, config)
                    assert not failed["enable"] and device() is None
                    assert strict["policy"]() == before
                    assert firewall() == {
                        "iptables-save": [":mihomo-prerouting - [0:0]"],
                        "ip6tables-save": [],
                    }
                finally:
                    subprocess.run(["iptables", "-t", "nat", "-X", "mihomo-prerouting"], check=True)

            assert strict["update"](ctl, config)["enable"]
            verify_tcp(ctl, TARGETS[0], "127.0.0.1")
            checks.append(snapshot("restart"))
        assert device() is None and firewall() == baseline and strict["policy"]() == before
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        checks.append(snapshot("shutdown"))
    print(json.dumps(checks), flush=True)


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
            for want, got in zip(expected, observed, strict=True):
                assert got == want, (binary, want, got)
        print(f"{binary}: {len(observed)} TUN iptables auto-redirect checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent, kind]:
            run(binary, parent, kind != "reference")
        case _:
            main()
