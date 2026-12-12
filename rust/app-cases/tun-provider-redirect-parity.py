#!/usr/bin/env python3
"""Compare live nftables rule-provider redirection inside private namespaces."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile

nft = runpy.run_path(str(Path(__file__).with_name("tun-auto-redirect-nft-parity.py")))
base, strict, tun = (nft[key] for key in ("base", "strict", "tun"))
controller, device = base["controller"], base["device"]
V4, V6 = nft["TARGETS"]
TARGETS = [(socket.AF_INET, V4), (socket.AF_INET6, V6)]
IN4, IN6 = "inet4_route_address_set", "inet6_route_address_set"
OUT4, OUT6 = "inet4_route_exclude_address_set", "inet6_route_exclude_address_set"
EXCLUDE_V4 = [{"prefix": {"addr": "192.0.2.0", "len": 24}}]


def check_flow(ctl, family, target, transport, expected):
    kind = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
    port = tun["TCP_PORT"] if transport == "tcp" else tun["UDP_PORT"]
    with socket.socket(family, kind) as stream:
        stream.settimeout(5)
        stream.connect((target, port))
        sent = b"provider route echo"
        stream.sendall(sent)
        assert stream.recv(64) == sent
        source = stream.getsockname()[1]

        def metadata():
            code, _, stats = controller["request"](ctl, "GET", "/connections")
            assert code == 200
            return [row["metadata"]["type"] for row in stats["connections"] or []
                    if row["metadata"]["destinationIP"] == target
                    and row["metadata"]["network"] == transport
                    and int(row["metadata"]["sourcePort"]) == source]

        if expected:
            assert tun["wait_for"](metadata, f"{transport} to {target}") == [expected]
        else:
            assert not metadata()


def check_traffic(ctl, ipv4, ipv6):
    for (family, target), redirected in zip(TARGETS, [ipv4, ipv6], strict=True):
        check_flow(ctl, family, target, "tcp", "Redir" if redirected else None)
        check_flow(ctl, family, target, "udp", "Tun" if redirected else None)


def await_sets(expected):
    def current():
        sets = nft["own_networks"]()
        return all(sets.get(name) == entries for name, entries in expected.items())

    tun["wait_for"](current, f"provider sets {expected}")


def check_sets(ctl, home, name, prefixes, expected):
    path = Path(home, name + ".txt")
    temporary = path.with_suffix(".tmp")
    temporary.write_text("".join(prefix + "\n" for prefix in prefixes))
    temporary.replace(path)
    result = controller["request"](ctl, "PUT", "/providers/rules/" + name)
    assert result[0] == 204, result
    await_sets(expected)


def snapshot(label):
    # nft lists named sets either before or after base chains depending on creation batches.
    # Preserve the registration order of chains and the rule order within a chain.
    ranks = {"table": 0, "set": 1, "chain": 2, "rule": 3}
    def identity(row):
        kind, item = next(iter(row.items()))
        name = item["name"] if kind == "set" else item["chain"] if kind == "rule" else ""
        return ranks[kind], name
    return [label, sorted(nft["table"](), key=identity)]


def check_loopback(ctl, config):
    loopback = nft["loopback"]
    checks = []
    with ExitStack() as servers:
        port4 = servers.enter_context(controller["serving"](
            socketserver.ThreadingTCPServer(("0.0.0.0", 0), loopback["Echo"])))
        port6 = servers.enter_context(controller["serving"](
            base["TcpServerV6"](("::", 0), loopback["Echo"])))
        for selectors, label in [([V4], "marked-ipv4-loopback"), ([V4, V6], "marked-dual-stack-loopback")]:
            old_index = device()["ifindex"]
            config["tun"].update({"loopback-address": selectors, "mtu": 1420 - len(selectors)})
            assert strict["update"](ctl, config)["enable"] and device()["ifindex"] != old_index
            await_sets({OUT4: EXCLUDE_V4, OUT6: []})
            for (family, target), port in zip(TARGETS, (port4, port6), strict=True):
                if target in selectors:
                    loopback["check_tcp"](target, None, port, device_name=base["VETH"])
                else:
                    check_flow(ctl, family, target, "tcp", "Redir")
                check_flow(ctl, family, target, "udp", "Tun")
            for chain in ("output_route", "prerouting_filter"):
                raw = nft["nft"]("-j", "list", "chain", "inet", "mihomo", chain)
                rules = [row["rule"]["expr"] for row in json.loads(raw.stdout)["nftables"] if "rule" in row]
                assert len(rules) == len(selectors)
                if chain == "output_route":
                    assert all(expr[-1]["counter"]["packets"] > 0 for expr in rules)
            checks.append(snapshot(label))
    return checks


def check_uids(ctl, config, home, baseline):
    checks = []
    for i, (label, include, ranges, exclude, routed) in enumerate([
        ("include-uid", [0], [], [], True),
        ("exclude-uid", [], [], [0], False),
        ("include-uid-ranges", [], ["0:4", "12:13"], [42], True),
        ("uid-range-byte-boundary", [], ["254:256", "260:262"], [], False),
    ]):
        config["tun"].update({
            "include-uid": include,
            "include-uid-range": ranges,
            "exclude-uid": exclude,
            "mtu": 1410 - i,
        })
        assert strict["update"](ctl, config)["enable"]
        await_sets({OUT4: EXCLUDE_V4, OUT6: []})
        check_traffic(ctl, routed, routed)
        rules = [row["rule"] for row in nft["table"]() if "rule" in row and "skuid" in str(row)]
        assert {rule["chain"] for rule in rules} == {"output", "output_udp_icmp"}
        checks.append(snapshot(label))

    config["tun"].update({"include-uid-range": ["2:5", "4:9"], "mtu": 1401})
    assert strict["update"](ctl, config).get("enable") is False
    assert "netlink receive: file exists" in Path(home, "process.log").read_text()
    assert device() is None and not nft["table"]() and strict["policy"]() == baseline
    checks.append(snapshot("overlapping-nft-uid-intervals"))

    for option in ("include-uid", "include-uid-range", "exclude-uid"):
        del config["tun"][option]
    assert strict["update"](ctl, config)["enable"]
    await_sets({OUT4: EXCLUDE_V4, OUT6: []})
    check_traffic(ctl, True, True)
    return checks


def run(binary, parent, backend):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-provider-") as directory:
        fallback = Path(directory, "fallback.log")
        resolver = Path(directory, "resolvectl")
        resolver.write_text("#!/bin/sh\nexit 0\n")
        resolver.chmod(0o755)
        path = directory if backend != "path" else directory + os.pathsep + os.environ["PATH"]
        env = {"DISABLE_NFTABLES": "false", "PATH": path,
               "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if backend == "netlink":
            nft["isolate_nft_dependencies"](directory, env)
        ctl, mixed = controller["free_ports"](2)
        config = strict["config"](mixed, enabled=False, **{
            "auto-redirect": True,
            "route-address-set": ["include"],
            "route-exclude-address-set": ["exclude"],
        })
        config["interface-name"] = base["VETH"]
        config["rule-providers"] = {
            name: {"type": "file", "behavior": "ipcidr", "format": "text", "path": f"{name}.txt"}
            for name in ("include", "exclude")
        }
        files = {"include.txt": f"{V4}/32\n{V6}/128\n".encode(), "exclude.txt": b"192.0.2.0/24\n"}
        baseline = strict["policy"]()
        checks = []
        with controller["daemon"](binary, json.dumps(config), ctl, mixed, files, env=env) as home:
            config["tun"]["enable"] = True
            assert strict["update"](ctl, config)["enable"]
            index = device()["ifindex"]
            policy = strict["policy"]()
            assert policy != baseline
            await_sets({IN4: [V4], IN6: [V6], OUT4: EXCLUDE_V4, OUT6: []})
            check_traffic(ctl, True, True)
            checks.append(snapshot("initial-dual-stack"))

            check_sets(ctl, home, "include", ["192.0.2.88/32", f"{V6}/128"],
                       {IN4: ["192.0.2.88"], IN6: [V6]})
            check_traffic(ctl, False, True)
            checks.append(snapshot("updated-inclusion"))

            check_sets(ctl, home, "exclude", [f"{V6}/128"], {OUT4: [], OUT6: [V6]})
            check_traffic(ctl, False, False)
            checks.append(snapshot("updated-exclusion"))

            check_sets(ctl, home, "include", [f"{V6}/128"],
                       {IN4: [{"prefix": {"addr": "0.0.0.0", "len": 0}}]})
            check_traffic(ctl, True, False)
            checks.append(snapshot("empty-inclusion-family"))
            assert device()["ifindex"] == index and strict["policy"]() == policy

            assert strict["update"](ctl, config)["enable"] and device()["ifindex"] == index
            check_sets(ctl, home, "exclude", ["192.0.2.0/24"], {OUT4: EXCLUDE_V4, OUT6: []})
            check_traffic(ctl, True, True)
            checks.append(snapshot("provider-update-after-config-reload"))

            checks.extend(check_loopback(ctl, config))
            config["tun"]["loopback-address"] = []
            checks.extend(check_uids(ctl, config, home, baseline))
            index = device()["ifindex"]
            config["tun"]["dns-mode"] = "hijack"
            assert strict["update"](ctl, config)["enable"] and device()["ifindex"] != index
            await_sets({OUT4: EXCLUDE_V4, OUT6: []})
            active = nft["table"]()
            assert {row["rule"]["chain"] for row in active if "rule" in row
                    and any("dnat" in expression for expression in row["rule"]["expr"])} == {"output", "prerouting"}
            checks.append(snapshot("dns-hijack-chains"))

            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204
            assert device() is None and not nft["table"]() and strict["policy"]() == baseline
            checks.append(snapshot("disabled"))
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        assert device() is None and not nft["table"]() and strict["policy"]() == baseline
    print(json.dumps(checks), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    backends = parser.add_mutually_exclusive_group()
    backends.add_argument("--without-nft-command", action="store_true")
    backends.add_argument("--without-nft-dependencies", action="store_true")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    backend = "path"
    if args.without_nft_dependencies:
        backend = "netlink"
    elif args.without_nft_command:
        backend = "library"
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        command = ["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                   "--isolated", str(Path(binary).resolve()), parent, backend]
        result = subprocess.run(command, capture_output=True, text=True)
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
        print(f"{binary}: {len(observed)} TUN nftables provider checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent, backend]:
            run(binary, parent, backend)
        case _:
            main()
