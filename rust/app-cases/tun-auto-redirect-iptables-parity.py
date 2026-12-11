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


def verify_proxy(mixed, target):
    address = f"[{target}]" if ":" in target else target
    authority = f"{address}:{tun['TCP_PORT']}"
    with socket.create_connection(("127.0.0.1", mixed), timeout=4) as proxy, proxy.makefile("rb") as reader:
        proxy.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        assert reader.readline().split()[1] == b"200"
        for header in reader:
            if header == b"\r\n":
                break
        else:
            raise AssertionError("proxy closed before the end of its response")
        proxy.sendall(b"marked proxy TCP")
        assert reader.read(len(b"marked proxy TCP")) == b"marked proxy TCP"


def mark_count(tool, mark):
    state = subprocess.run([tool + "-save", "-c", "-t", "mangle"],
                           check=True, text=True, capture_output=True).stdout
    found = re.search(rf"^\[(\d+):\d+\] -A audit-marks -m mark --mark {mark:#x} -j RETURN$",
                      state, re.MULTILINE)
    assert found is not None, state
    return int(found[1])


def verify_marked_route(binary, ctl, mixed, env, baseline, firewall_baseline):
    tools_by_target = list(zip(("iptables", "ip6tables"), TARGETS, strict=True))
    for tool, target in tools_by_target:
        for args in [("-N", "audit-marks"),
                     ("-A", "OUTPUT", "-o", base["VETH"], "-d", target, "-j", "audit-marks"),
                     *(("-A", "audit-marks", "-m", "mark", "--mark", hex(mark), "-j", "RETURN")
                       for mark in (0, 0x2024, 0x6C02))]:
            subprocess.run([tool, "-t", "mangle", *args], check=True)

    config = strict["config"](mixed, enabled=False, **{
        "auto-redirect": True,
        "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128"],
        "route-address-set": ["inclusion"],
        "route-exclude-address-set": ["exclusion"],
    })
    config["interface-name"] = base["VETH"]
    config["rule-providers"] = {
        "inclusion": {"type": "inline", "behavior": "ipcidr", "payload": ["192.0.2.0/24"]},
        "exclusion": {"type": "inline", "behavior": "ipcidr", "payload": ["203.0.113.10/32"]},
    }
    checks = []
    with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
        config["tun"]["enable"] = True
        for label, mark_in, mark_out, fallback, options in [
            ("default-marks", 0x2023, 0x2024, 32768, {}),
            ("custom-marks", 0x6C01, 0x6C02, 33321, {
                "auto-redirect-input-mark": 0x6C01,
                "auto-redirect-output-mark": 0x6C02,
                "auto-redirect-iproute2-fallback-rule-index": 33321,
                "mtu": 1420,
            }),
        ]:
            config["tun"].update(options)
            assert strict["update"](ctl, config)["enable"]
            state = strict["policy"]()
            for family in state.values():
                rules = family["rules"]
                assert any(row.get("fwmark") == hex(mark_out) and row.get("goto") == 4153 for row in rules)
                assert any(row.get("fwmark") == hex(mark_in) and row.get("table") == "1823" for row in rules)
                assert any(row["priority"] == fallback and row.get("table") == "1823" for row in rules)
            for tool, target in tools_by_target:
                before = mark_count(tool, mark_out)
                verify_proxy(mixed, target)
                assert mark_count(tool, mark_out) > before
            checks.append([label, state, snapshot(label)[1]])

        config["routing-mark"] = 0x6C03
        config["tun"]["mtu"] = 1410
        assert not strict["update"](ctl, config)["enable"]
        diagnostic = "not allowed setting global routing-mark when working with autoRedirectMarkMode"
        assert diagnostic in Path(home, "process.log").read_text()
        assert device() is None and strict["policy"]() == baseline and firewall() == firewall_baseline
        checks.append(["global-mark-conflict", diagnostic])

        del config["routing-mark"]
        assert strict["update"](ctl, config)["enable"]
        before = mark_count("iptables", 0x6C02)
        verify_proxy(mixed, TARGETS[0])
        assert mark_count("iptables", 0x6C02) > before
        checks.append(["recover", strict["policy"]()])

        response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
        assert response[0] == 204
        assert device() is None and strict["policy"]() == baseline and firewall() == firewall_baseline
        for tool, target in tools_by_target:
            before = mark_count(tool, 0)
            verify_proxy(mixed, target)
            assert mark_count(tool, 0) > before
        checks.append(["clear-marks-on-disable", strict["policy"]()])
    return checks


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
        checks.append(snapshot("shutdown"))
        checks.extend(verify_marked_route(binary, ctl, mixed, env, before, baseline))
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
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
