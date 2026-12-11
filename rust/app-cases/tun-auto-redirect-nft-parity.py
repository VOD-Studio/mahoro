#!/usr/bin/env python3
"""Compare Linux TUN automatic redirection via nftables in private namespaces."""

import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time


iptables = runpy.run_path(str(Path(__file__).with_name("tun-auto-redirect-iptables-parity.py")))
strict, base, tun, TARGETS = (iptables[key] for key in ("strict", "base", "tun", "TARGETS"))
controller, device, ip = (base[key] for key in ("controller", "device", "ip"))
verify_tcp, verify_udp = (iptables[key] for key in ("verify_tcp", "verify_udp"))
EXTRA4 = {"prefix": {"addr": "192.0.2.0", "len": 24}}
EXTRA6 = {"prefix": {"addr": "2001:db8:44:1234::", "len": 64}}


def nft(*args, check=True):
    return subprocess.run(["nft", *args], check=check, capture_output=True, text=True)


def table():
    result = nft("-j", "list", "table", "inet", "mihomo", check=False)
    if result.returncode:
        assert "No such file or directory" in result.stderr, result
        return []
    objects = []
    for item in json.loads(result.stdout)["nftables"]:
        if "metainfo" in item:
            continue
        key, value = next(iter(item.items()))
        value.pop("handle", None)
        for expression in value.get("expr", []):
            if "counter" in expression:
                expression["counter"] = None
            if "redirect" in expression:
                expression["redirect"]["port"] = "PORT"
            if "match" in expression:
                match = expression["match"]
                right = match.get("right")
                if isinstance(right, dict) and "set" in right and len(right["set"]) == 1:
                    match["right"] = right["set"][0]
        expressions = value.get("expr", [])
        if len(expressions) >= 2 and "redirect" in expressions[-2] and expressions[-1] == {"return": None}:
            # The nft CLI treats redirect as terminal and rejects this trailing return.
            expressions.pop()
        objects.append({key: value})
    return objects


def own_networks():
    return {row["set"]["name"]: row["set"].get("elem", []) for row in table() if "set" in row}


def run(binary, parent, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-nft-redirect-") as directory:
        fallback = Path(directory, "fallback.log")
        resolver = Path(directory, "resolvectl")
        resolver.write_text("#!/bin/sh\nexit 0\n")
        resolver.chmod(0o755)
        env = {"DISABLE_NFTABLES": "false", "PATH": directory + os.pathsep + os.environ["PATH"],
               "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        assert not table()
        before = strict["policy"]()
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
                assert status == 200
                return settings["tun"].get("enable") and table()
            initial = tun["wait_for"](active, "nftables automatic redirect ready")
            verify_tcp(ctl, TARGETS[0], "127.0.0.1")
            verify_tcp(ctl, TARGETS[1], "::1")
            for family, target in zip((socket.AF_INET, socket.AF_INET6), TARGETS, strict=True):
                verify_udp(family, target)
            checks.append(["initial-rules-and-traffic", initial])

            index = device()["ifindex"]
            assert strict["update"](ctl, config)["enable"]
            assert device()["ifindex"] == index and table() == initial
            checks.append(["identical-reload", table()])

            ip("link", "add", "auditlan", "type", "dummy")
            ip("addr", "add", "192.0.2.7/24", "dev", "auditlan")
            ip("-6", "addr", "add", "2001:db8:44:1234::1/64", "dev", "auditlan", "nodad")
            ip("link", "set", "auditlan", "up")
            def addresses_added():
                networks = own_networks()
                return (EXTRA4 in networks.get("inet4_local_address_set", [])
                        and EXTRA6 in networks.get("inet6_local_address_set", []))
            time.sleep(1.1)
            assert table() == initial
            checks.append(["interface-addresses-added-without-recreate", table()])
            config["tun"]["mtu"] = 1420
            assert strict["update"](ctl, config)["enable"]
            assert device()["ifindex"] != index and addresses_added()
            updated = table()
            checks.append(["local-networks-on-recreate", updated])
            ip("link", "del", "auditlan")
            time.sleep(1.1)
            assert table() == updated
            checks.append(["interface-addresses-removed-without-recreate", table()])

            index = device()["ifindex"]
            config["tun"].update({
                "dns-mode": "hijack",
                "include-interface": ["lo", base["VETH"]],
                "exclude-interface": ["ignored0"],
                "route-exclude-address": ["192.0.2.0/24", "2001:db8:44:4::/64"],
            })
            assert strict["update"](ctl, config)["enable"]
            assert device()["ifindex"] != index and not addresses_added()
            verified = table()
            assert any("dnat" in expression for row in verified
                       for expression in row.get("rule", {}).get("expr", []))
            checks.append(["hijack-and-selectors", verified])

            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204 and device() is None
            assert strict["policy"]() == before and not table()
            checks.append(["patch-disable", table()])

            if native:
                nft("add", "table", "inet", "mihomo")
                nft("add", "set", "inet", "mihomo", "audit_keep", "{ type ipv4_addr; }")
                saved = table()
                try:
                    failed = strict["update"](ctl, config)
                    assert not failed["enable"] and device() is None
                    assert strict["policy"]() == before and table() == saved
                finally:
                    nft("delete", "table", "inet", "mihomo")

            assert strict["update"](ctl, config)["enable"]
            assert table() == verified
            checks.append(["restart", table()])
        assert device() is None and not table() and strict["policy"]() == before
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        checks.append(["shutdown", table()])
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
        actual = json.loads(result.stdout)
        if expected is None:
            expected = actual
        else:
            for want, got in zip(expected, actual, strict=True):
                assert got == want, (binary, want, got)
        print(f"{binary}: {len(actual)} TUN nftables auto-redirect checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent, kind]:
            run(binary, parent, kind != "reference")
        case _:
            main()
