#!/usr/bin/env python3
"""Compare Linux TUN automatic redirection via nftables in private namespaces."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import time


iptables = runpy.run_path(str(Path(__file__).with_name("tun-auto-redirect-iptables-parity.py")))
loopback = runpy.run_path(str(Path(__file__).with_name("tun-loopback-parity.py")))
strict, base, tun, TARGETS = (iptables[key] for key in ("strict", "base", "tun", "TARGETS"))
controller, device, ip = (base[key] for key in ("controller", "device", "ip"))
verify_tcp, verify_udp = (iptables[key] for key in ("verify_tcp", "verify_udp"))
EXTRA4 = {"prefix": {"addr": "192.0.2.0", "len": 24}}
EXTRA6 = {"prefix": {"addr": "2001:db8:44:1234::", "len": 64}}
DNS_PROBE = "198.51.100.53"


def nft(*args, check=True):
    return subprocess.run(["nft", *args], check=check, capture_output=True, text=True)


def isolate_nft_dependencies(directory, env):
    # Restrict only the daemon. The fixture still uses nft to observe its rules.
    Path(directory, "libnftables.so.1").touch()
    env.update(PATH=str(directory), LD_LIBRARY_PATH=str(directory))
    assert shutil.which("nft", path=env["PATH"]) is None
    check = subprocess.run(
        [sys.executable, "-c", 'import ctypes; ctypes.CDLL("libnftables.so.1")'],
        env=os.environ | env | {"LC_ALL": "C"}, capture_output=True, text=True, check=False,
    )
    assert check.returncode and "file too short" in check.stderr, check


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


def enter(pid, *args):
    return ["nsenter", "-t", str(pid), "-n", *args]


def verify_ingress_dns(peer_pid):
    subprocess.run(enter(peer_pid, "ip", "route", "replace", DNS_PROBE + "/32",
                         "via", tun["CLIENT"], "dev", "veth-b"), check=True)
    probe = """
import json
import runpy
import sys

dns = runpy.run_path(sys.argv[1])
target = sys.argv[2]
udp = dns["udp_dns"](target, "nft-local.test")
tcp = dns["tcp_dns"](target, ["nft-local.test"])
print(json.dumps([udp, tcp]))
"""
    result = subprocess.run(
        enter(peer_pid, sys.executable, "-c", probe,
              str(Path(__file__).with_name("tun-parity.py").resolve()), DNS_PROBE),
        capture_output=True, text=True, timeout=12,
    )
    assert result.returncode == 0, result.stderr
    udp, tcp = json.loads(result.stdout)
    assert udp == {"id": 0x2468, "rcode": 0, "answers": ["192.0.2.93"], "from": [DNS_PROBE, 53]}, udp
    assert tcp == [{"id": 0x1000, "rcode": 0, "answers": ["192.0.2.93"]}], tcp


def ingress_tcp(ctl, pid, redirected):
    sender = """
import socket
import sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4) as peer:
    peer.sendall(b"ingress MAC filter")
    assert peer.recv(64) == b"ingress MAC filter"
    print(peer.getsockname()[1], flush=True)
    sys.stdin.readline()
"""
    with subprocess.Popen(enter(pid, sys.executable, "-c", sender, TARGETS[0], str(tun["TCP_PORT"])),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as client:
        try:
            assert select.select([client.stdout], [], [], 6)[0]
            port = int(client.stdout.readline())
            status, _, connections = controller["request"](ctl, "GET", "/connections")
            assert status == 200
            matching = [entry["metadata"] for entry in connections["connections"] or []
                        if entry["metadata"]["sourceIP"] == "192.0.2.2"
                        and int(entry["metadata"]["sourcePort"]) == port]
            assert [entry["type"] for entry in matching] == (["Redir"] if redirected else [])
        finally:
            client.stdin.close()
            assert client.wait(timeout=6) == 0


def verify_mac(binary, peer_pid, ctl, mixed, env):
    command = ["unshare", "--net", "sh", "-c", "echo ready; read -r _ || :"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as ingress:
        try:
            assert select.select([ingress.stdout], [], [], 5)[0]
            assert ingress.stdout.readline() == "ready\n"
            ip("link", "add", "mac-in", "type", "veth", "peer", "name", "mac-out")
            ip("link", "set", "mac-out", "netns", ingress.pid)
            for args in [("link", "set", "mac-out", "address", "02:00:00:00:00:02"),
                         ("addr", "add", "192.0.2.2/24", "dev", "mac-out"),
                         ("link", "set", "mac-out", "up"),
                         ("route", "add", "default", "via", "192.0.2.1")]:
                subprocess.run(enter(ingress.pid, "ip", *args), check=True)
            ip("addr", "add", "192.0.2.1/24", "dev", "mac-in")
            ip("link", "set", "mac-in", "up")
            ip("rule", "add", "pref", "100", "iif", "mac-in", "lookup", "main")
            subprocess.run(enter(peer_pid, "ip", "route", "add", "192.0.2.0/24",
                                 "via", tun["CLIENT"]), check=True)
            subprocess.run(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], check=True)
            config = strict["config"](mixed, enabled=False, **{
                "auto-redirect": True,
                "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128"],
            })
            config["interface-name"] = base["VETH"]
            checks = []
            baseline = strict["policy"]()
            with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
                config["tun"]["enable"] = True
                for label, include, exclude, redirected, compare_table in [
                    ("include-single", ["0200.0000.0002"], [], True, True),
                    ("include-miss", ["02:00:00:00:00:04"], [], False, True),
                    ("include-set", ["02-00-00-00-00-04", "020000000002"], [], True, True),
                    ("exclude-set", ["02:00:00:00:00:02"],
                     ["02-00-00-00-00-06", "020000000002"], False, True),
                    ("exclude-miss", [], ["02:00:00:00:00:04"], True, True),
                    ("include-eui64-padded", ["02:00:00:00:00:02:00:00"], [], True, False),
                    ("include-eui64-unmatched", ["02:00:00:00:00:02:00:01"], [], False, False),
                    ("exclude-eui64-padded", [], ["0200.0000.0002.0000"], False, False),
                    ("exclude-eui64-unmatched", [], ["0200.0000.0002.0001"], True, False),
                ]:
                    config["tun"].update({"include-mac-address": include, "exclude-mac-address": exclude})
                    assert strict["update"](ctl, config)["enable"]
                    try:
                        ingress_tcp(ctl, ingress.pid, redirected)
                    except AssertionError as error:
                        raise AssertionError(label) from error
                    checks.append([label, table() if compare_table else redirected])
                eui64 = "02:00:00:00:00:02:00:00"
                long_mac = "0200" + ".0000" * 8 + ".0001"
                log = home / "process.log"
                for field in ("include-mac-address", "exclude-mac-address"):
                    for values, diagnostic in [
                        ([long_mac], "value too large for defined data type"),
                        (["0200.0000.0002", eui64], "invalid argument"),
                        ([eui64, "02:00:00:00:00:02:00:01"], "invalid argument"),
                        (["0200.0000.0002", long_mac], "invalid argument"),
                    ]:
                        offset = log.stat().st_size
                        config["tun"].update({"enable": True, "include-mac-address": [],
                                             "exclude-mac-address": [], field: values})
                        assert not strict["update"](ctl, config)["enable"]
                        expected = "auto redirect: conn.Receive: netlink receive: " + diagnostic
                        tun["wait_for"](lambda: expected in log.read_text()[offset:], expected)
                        assert not table() and device() is None and strict["policy"]() == baseline
                        checks.append([field, values, diagnostic])
                config["tun"].update({"include-mac-address": ["0200.0000.0002"],
                                     "exclude-mac-address": []})
                assert strict["update"](ctl, config)["enable"]
                ingress_tcp(ctl, ingress.pid, True)
            assert not table() and device() is None and strict["policy"]() == baseline
            return checks
        finally:
            ingress.stdin.close()
            assert ingress.wait(timeout=6) == 0


def rejects():
    return [row["rule"]["expr"][-1]["reject"] for row in table()
            if "rule" in row and "reject" in row["rule"]["expr"][-1]]


def verify_ingress_reject(peer_pid, target):
    probe = """
import errno
import socket
import sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1,
                                  source_address=(sys.argv[3], 0)):
        raise AssertionError("unexpected TCP connection")
except TimeoutError:
    print("timeout")
except OSError as error:
    assert error.errno in {errno.EHOSTUNREACH, errno.ENETUNREACH}, error
    print(errno.errorcode[error.errno])
"""
    result = subprocess.run(enter(peer_pid, sys.executable, "-c", probe, target,
                                 str(tun["TCP_PORT"]), base["V6_GATEWAY"]),
                            check=True, capture_output=True, text=True)
    raw = json.loads(nft("-j", "list", "chain", "inet", "mihomo", "prerouting").stdout)
    for row in raw["nftables"]:
        if "rule" in row and "reject" in row["rule"]["expr"][-1]:
            assert row["rule"]["expr"][-2]["counter"]["packets"] > 0, row
            return result.stdout.strip()
    raise AssertionError("missing prerouting reject counter")


def verify_strict(binary, peer_pid, ctl, mixed, env):
    baseline = strict["policy"]()
    target6 = "2001:db8:99::12"
    subprocess.run(enter(peer_pid, "ip", "-6", "route", "add", target6 + "/128",
                         "via", base["V6_LOCAL"]), check=True)
    config = strict["config"](mixed, ipv6=False, enabled=False, **{
        "auto-redirect": True,
        "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128", target6 + "/128"],
    })
    config["interface-name"] = base["VETH"]
    checks = []
    with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env):
        config["tun"]["enable"] = True
        assert strict["update"](ctl, config)["enable"]
        assert not rejects()
        verify_tcp(ctl, TARGETS[0], "127.0.0.1")
        strict["probe"](socket.AF_INET6, TARGETS[1], expected=base["VETH"])
        checks.append(["ipv4-only-relaxed", table()])

        config["tun"]["strict-route"] = True
        assert strict["update"](ctl, config)["enable"]
        assert rejects() == [{"type": "icmpv6", "expr": "no-route"}]
        verify_tcp(ctl, TARGETS[0], "127.0.0.1")
        strict["probe"](socket.AF_INET6, TARGETS[1], expected="unreachable")
        checks.append(["ipv4-only-strict", verify_ingress_reject(peer_pid, target6), table()])

        config["ipv6"] = True
        assert strict["update"](ctl, config)["enable"]
        assert not rejects()
        verify_tcp(ctl, TARGETS[0], "127.0.0.1")
        verify_tcp(ctl, TARGETS[1], "::1")
        checks.append(["dual-stack-strict", table()])

        assert strict["update"](ctl, config | {"tun": {"enable": False}}).get("enable") is False
        assert not table() and strict["policy"]() == baseline
        name = "IPv6-ONLY"
        config["listeners"] = [{key: value for key, value in config["tun"].items() if key != "enable"}
                               | {"type": "tun", "name": name, "inet6-address": ["fdfe:dcba:9876::1/126"]}]
        config["tun"] = {"enable": False}
        assert strict["update"](ctl, config).get("enable") is False
        assert device() and rejects() == [{"type": "icmp", "expr": "net-unreachable"}]
        verify_tcp(ctl, TARGETS[1], "::1", name)
        strict["probe"](socket.AF_INET, TARGETS[0], expected="unreachable")
        checks.append(["named-ipv6-only-strict", table()])
        assert strict["update"](ctl, config | {"listeners": []}).get("enable") is False
        assert not table() and device() is None and strict["policy"]() == baseline
        checks.append(["remove-named-listener", table()])
    assert not table() and device() is None and strict["policy"]() == baseline
    return checks


def verify_loopback(binary, ctl, mixed, env):
    baseline = strict["policy"]()
    config = strict["config"](mixed, enabled=False, **{
        "auto-redirect": True,
        "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128"],
    })
    config["interface-name"] = base["VETH"]
    checks = []
    with ExitStack() as servers:
        port4 = servers.enter_context(controller["serving"](
            socketserver.ThreadingTCPServer(("0.0.0.0", 0), loopback["Echo"])))
        port6 = servers.enter_context(controller["serving"](
            base["TcpServerV6"](("::", 0), loopback["Echo"])))
        with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env):
            config["tun"].update({"enable": True, "loopback-address": [TARGETS[0]]})
            assert strict["update"](ctl, config)["enable"]
            loopback["check_tcp"](TARGETS[0], loopback["LOCAL"][0], port4)
            verify_tcp(ctl, TARGETS[1], "::1")
            checks.append(["ipv4-loopback", table()])

            config["tun"]["loopback-address"] = [*TARGETS, "fdfe:dcba:9876::50%lo"]
            # Top-level loopback changes take effect with a listener recreation.
            config["tun"]["mtu"] = 1420
            assert strict["update"](ctl, config)["enable"]
            for target, local, port in zip(TARGETS, loopback["LOCAL"], (port4, port6), strict=True):
                loopback["check_tcp"](target, local, port)
            for family, target in zip((socket.AF_INET, socket.AF_INET6), TARGETS, strict=True):
                loopback["check_udp"](ctl, family, target)
            active = table()
            assert own_networks()["inet6_local_redirect_address_set"] == [TARGETS[1], "fdfe:dcba:9876::50"]
            checks.append(["dual-stack-loopback-and-udp", active])

            index = device()["ifindex"]
            response = controller["request"](
                ctl, "PATCH", "/configs", {"tun": {"enable": True, "loopback-address": []}},
            )
            assert response[0] == 204 and device()["ifindex"] == index and table() == active
            loopback["check_tcp"](TARGETS[1], loopback["LOCAL"][1], port6)
            checks.append(["retain-loopback-on-patch", table()])

            response = controller["request"](
                ctl, "PATCH", "/configs", {"tun": {"enable": True, "mtu": 1410}},
            )
            assert response[0] == 204 and device()["ifindex"] != index
            verify_tcp(ctl, TARGETS[0], "127.0.0.1")
            verify_tcp(ctl, TARGETS[1], "::1")
            assert all("redirect" not in name for name in own_networks())
            checks.append(["clear-loopback-on-recreate", table()])
    assert not table() and device() is None and strict["policy"]() == baseline
    return checks


def verify_provider_dependencies(binary, ctl, mixed, env):
    baseline = strict["policy"]()
    config = strict["config"](mixed, enabled=False, **{
        "auto-redirect": True,
        "route-address": [TARGETS[0] + "/32", TARGETS[1] + "/128"],
    })
    config["interface-name"] = base["VETH"]
    checks = []
    with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
        config["tun"]["enable"] = True
        for field, label in [("route-address-set", "route-address-set"),
                             ("route-exclude-address-set", "route-exclude_address-set")]:
            config["tun"][field] = ["missing-provider"]
            assert strict["update"](ctl, config).get("enable") is False
            assert not table() and device() is None and strict["policy"]() == baseline
            diagnostic = f"parse {label}: rule-set not found: missing-provider"
            assert diagnostic in Path(home, "process.log").read_text()
            checks.append([field, diagnostic])
            del config["tun"][field]
        assert strict["update"](ctl, config)["enable"]
        verify_tcp(ctl, TARGETS[0], "127.0.0.1")
    assert not table() and device() is None and strict["policy"]() == baseline
    return checks


def run(binary, parent, native, without_nft_dependencies=False):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    with base["network"]() as peer_pid, tempfile.TemporaryDirectory(prefix="mahoro-tun-nft-redirect-") as directory:
        fallback = Path(directory, "fallback.log")
        resolver = Path(directory, "resolvectl")
        resolver.write_text("#!/bin/sh\nexit 0\n")
        resolver.chmod(0o755)
        env = {"DISABLE_NFTABLES": "false", "PATH": directory + os.pathsep + os.environ["PATH"],
               "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if without_nft_dependencies:
            isolate_nft_dependencies(directory, env)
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
                "route-address": [*config["tun"]["route-address"], DNS_PROBE + "/32"],
                "route-exclude-address": ["192.0.2.0/24", "2001:db8:44:4::/64"],
            })
            config["dns"] = {"enable": True, "use-hosts": True, "nameserver": [tun["PEER"]]}
            config["hosts"] = {"nft-local.test": "192.0.2.93"}
            assert strict["update"](ctl, config)["enable"]
            assert device()["ifindex"] != index and not addresses_added()
            verified = table()
            assert any("dnat" in expression for row in verified
                       for expression in row.get("rule", {}).get("expr", []))
            verify_ingress_dns(peer_pid)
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
        checks.append(["shutdown", table()])
        checks.extend(verify_strict(binary, peer_pid, ctl, mixed, env))
        checks.extend(verify_loopback(binary, ctl, mixed, env))
        checks.extend(verify_provider_dependencies(binary, ctl, mixed, env))
        checks.extend(verify_mac(binary, peer_pid, ctl, mixed, env))
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(json.dumps(checks), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--without-nft-dependencies", action="store_true")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    backend = "netlink" if args.without_nft_dependencies else "path"
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if binary is None:
            continue
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", str(Path(binary).resolve()), parent, kind,
                                 backend], capture_output=True, text=True)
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
        case ["--isolated", binary, parent, kind, backend]:
            run(binary, parent, kind != "reference", backend == "netlink")
        case _:
            main()
