#!/usr/bin/env python3
"""Measure Linux WireGuard underlay marks while forwarding ordinary TCP and UDP."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import shutil
import socketserver
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
wg = runpy.run_path(str(CASES / "wireguard-parity.py"))
marks = runpy.run_path(str(CASES / "outbound-routing-mark-parity.py"))
association = runpy.run_path(str(CASES / "config-reload-forwarding-parity.py"))["udp_client"]
LOOPBACK = wg["LOOPBACK"]
PRIVATE = "10.241.73.2"
MARK = 0x80006353


def install_observer(label, endpoints, response_port):
    table = "mahoro_wg_" + label.replace("-", "_")
    rules = []
    for index, (address, port, _) in enumerate(endpoints):
        family = "ip6" if ":" in address else "ip"
        frame = f"{family} daddr {address} udp dport {port}"
        if response_port is not None:
            # The loopback peer replies to the private forwarder's receive port too.
            frame += f" udp sport != {response_port}"
        rules.append(f'{frame} counter comment "{index}:total";')
        for mark in (0, MARK):
            rules.append(f'{frame} meta mark {mark:#x} counter comment "{index}:{mark:#x}";')
    body = "\n".join(rules)
    subprocess.run(["nft", "-f", "-"], check=True, text=True, timeout=5,
                   input=f"table inet {table} {{\nchain observe {{\n"
                         f"type filter hook output priority filter; policy accept;\n{body}\n}}\n}}\n")
    return table


def check_udp(mixed, services):
    with ExitStack() as stack:
        client = association(stack, mixed)
        client.settimeout(4)
        for service in services:
            payload = b"ordinary WireGuard UDP echo"
            packet = b"\0\0\0" + wg["target"](service["ip"], service["udp"]) + payload
            client.sendto(packet, (LOOPBACK, mixed))
            assert client.recvfrom(4096) == (packet, (LOOPBACK, mixed)), service


def check_marks(binary, label, endpoints, counts):
    failures = []
    for index, (address, port, expected) in enumerate(endpoints):
        total = counts[f"{index}:total"]
        observed = {
            f"{mark:#x}": count
            for mark in (0, MARK)
            if (count := counts[f"{index}:{mark:#x}"])
        }
        print(f"{binary}: {label} [{address}]:{port}: TCP/UDP echo, "
              f"packets={total} marks={observed} expected={expected:#x}", flush=True)
        if not total or observed != {f"{expected:#x}": total}:
            failures.append((label, address, observed, expected))
    return failures


def verify_case(binary, peer, label, addresses, *, explicit=False):
    mixed, controller = wg["free_ports"](2)
    with ExitStack() as stack:
        start_peer = wg["peer"]
        first = stack.enter_context(start_peer(peer, "10.173.0.1", "fd73::1", outer_ipv6=":" in addresses[0]))
        second = None
        if len(addresses) == 2:
            second = stack.enter_context(start_peer(peer, "10.173.0.3", "fd73::3", first["client-public"],
                                                    outer_ipv6=":" in addresses[1]))
        services = [first["echo"][0], second["echo"][1]] if second else first["echo"]
        response_port = None
        if addresses[0] == PRIVATE:
            response_port = first["port"]
            forwarder = socketserver.UDPServer((PRIVATE, 0), wg["EndpointForwarder"])
            forwarder.peer = LOOPBACK, response_port
            forwarder.client = None
            forwarder.forwarded = 0
            port = stack.enter_context(wg["serving"](forwarder))
            first = first | {"port": port}

        config = json.loads(wg["config"](mixed, first, second=second))
        config["routing-mark"] = MARK - (1 << 32)
        config["log-level"] = "warning"
        config["find-process-mode"] = "off"
        node = config["proxies"][0]
        if explicit:
            node["peers"] = [{**wg["node"](first), "allowed-ips": ["10.173.0.1/32", "fd73::1/128"]}]
            for field in ("server", "port", "public-key", "pre-shared-key"):
                del node[field]
        endpoints = []
        configured = node.get("peers", [node])
        for endpoint, address in zip(configured, addresses, strict=True):
            endpoint["server"] = address
            expected = MARK if len(addresses) > 1 or address == PRIVATE else 0
            endpoints.append((address, endpoint["port"], expected))
        table = install_observer(label, endpoints, response_port)
        body = json.dumps(config)
        stack.enter_context(wg["daemon"](binary, body, controller, mixed))
        # The controller can report ready before the pinned daemon enables forwarding.
        status, _, reply = wg["request"](controller, "PUT", "/configs", {"payload": body})
        assert status == 204, (binary, label, status, reply)
        for service in services:
            wg["check_tcp"](mixed, service)
        check_udp(mixed, services)
        return check_marks(binary, label, endpoints, marks["counters"](table))


def verify(binary, peer):
    failures = []
    failures += verify_case(binary, peer, "single-loopback", [LOOPBACK])
    failures += verify_case(binary, peer, "explicit-single-ipv6", ["::1"], explicit=True)
    failures += verify_case(binary, peer, "dual-family-multi-peer", [LOOPBACK, "::1"])
    failures += verify_case(binary, peer, "private-unicast", [PRIVATE])
    if failures:
        print(f"{binary}: {len(failures)} WireGuard underlay mark mismatches: {failures}",
              file=sys.stderr, flush=True)
    return bool(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--wireguard-peer", help="use the existing pinned Go WireGuard peer fixture binary")
    parser.add_argument("--isolated", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux" or any(shutil.which(tool) is None for tool in ("unshare", "ip", "nft")):
        parser.error("requires Linux, unshare, ip and nft")
    namespace = os.readlink("/proc/self/ns/net")
    if args.isolated:
        assert args.wireguard_peer and namespace != args.isolated, "requires a private network namespace"
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
        subprocess.run(["ip", "address", "add", f"{PRIVATE}/32", "dev", "lo"], check=True, timeout=5)
        return verify(args.original, args.wireguard_peer)

    candidates = [(args.original, False)]
    if not args.reference_only:
        candidates.append((args.build, False))
        if args.front_door:
            candidates.append((args.front_door, True))
    failures = []
    with tempfile.TemporaryDirectory(prefix="mahoro-wg-mark-") as work:
        peer = Path(args.wireguard_peer).resolve() if args.wireguard_peer else Path(work, "peer")
        if not args.wireguard_peer:
            reference = CASES.parents[1] / "reference" / "mihomo"
            subprocess.run(["go", "build", "-mod=readonly", "-tags", "with_gvisor", "-o", str(peer),
                            str(CASES.parent / "fixtures" / "wireguard-peer.go")], cwd=reference, check=True, timeout=60)
        fallback = Path(work, "fallback.jsonl")
        for binary, front_door in candidates:
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else {}
            result = subprocess.run([
                "unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                "--isolated", namespace, "--original", str(Path(binary).resolve()), "--wireguard-peer", str(peer),
            ], env={**os.environ, **env}, timeout=70)
            if result.returncode:
                failures.append((binary, result.returncode))
            if front_door:
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    assert not failures, failures
    return 0


if __name__ == "__main__":
    sys.exit(main())
