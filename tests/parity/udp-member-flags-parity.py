#!/usr/bin/env python3
"""Check UDP member selection, datagram arrival and reply, including intentionally stricter flags.

Mahoro requires udp: true even when a group or dialer-proxy bypasses the
ordinary rule check. Mihomo v1.19.36 ignores the member flag on these paths.

Linux; runs in a new user/network namespace. --fixture is the Go control/peer
binary built by tailscale-routes-parity.py. Use a build with proto-tailscale
or supply it separately via --tailscale-build.
A second MATCH to a recording SS-none proxy witnesses a skipped first rule.
An echoed fallback is NOT a successful trip through the member.
"""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
anytls = runpy.run_path(str(CASES / "anytls-outbound-parity.py"))
snell_udp = runpy.run_path(str(CASES / "snell-udp-parity.py"))
tail = runpy.run_path(str(CASES / "tailscale-routes-parity.py"))
socks = anytls["udp"]
LOOPBACK = socks["LOOPBACK"]
SUBNET = "10.90.0.0/24"
TARGET = "10.90.0.10"
WINDOW = 6


def ss(name, host, port):
    return {"name": name, "type": "ss", "server": host, "port": port,
            "udp": True, "cipher": "none", "password": "fixture"}


def stream_members(stack, original, tap):
    # Only the real Mihomo listeners know the Tap address. Its SS header
    # records the destination decoded by the AnyTLS or Snell server.
    ctl, mixed, tls_port, snell_port = socks["free_ports"](4)
    cert, key = stack.enter_context(anytls["provider"]["loopback_certificate"](anytls["CERTIFICATE_NAME"]))
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    tls = anytls["node"]("Member", tls_port, fingerprint)
    del tls["udp"]
    snell = {"type": "snell", "name": "Member", "version": 3, "psk": "snell-fixture", "port": snell_port}
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "listeners": [anytls["listener"](tls_port), snell | {"listen": LOOPBACK, "udp": True}],
        "proxies": [ss("Tap", *tap.getsockname())], "rules": ["DST-PORT,1,REJECT", "MATCH,Tap"],
    }
    files = {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}
    stack.enter_context(socks["daemon"](original, json.dumps(config), ctl, mixed, files))
    return [tls, snell | {"server": LOOPBACK}]


def selection(ctl, home, source_port, port):
    state = socks["snapshot"](ctl)
    chains = [row["chains"] for row in state["connections"] or []
              if row["metadata"]["network"] == "udp" and row["metadata"]["sourcePort"] == str(source_port)]
    assert len(chains) <= 1, chains
    if chains:
        return "/".join(reversed(chains[0]))
    # A rejected dial has no live tracker. Require an explicit error for
    # this source and destination, not a conclusion based on a timeout.
    flow = f"{LOOPBACK}:{source_port} --> {TARGET}:{port} error: "
    for line in (home / "process.log").read_text().splitlines():
        if "[UDP] dial " in line and flow in line:
            route = line.split("[UDP] dial ", 1)[1].split()[0]
            error = line.split(flow, 1)[1].removesuffix('"')
            return f"{route} dial error: {error}"
    return "unknown"


def exchange(client, mixed, fallback, tap, data, via):
    wire = b"\0\0\0" + data
    client.sendto(wire, (LOOPBACK, mixed))
    received = []
    reply = False
    deadline = time.monotonic() + WINDOW
    while (remaining := deadline - time.monotonic()) > 0:
        ready, _, _ = select.select([client, fallback, tap], [], [], remaining)
        for sock in ready:
            packet, source = sock.recvfrom(65535)
            if sock is client:
                assert source == (LOOPBACK, mixed) and packet == wire, (source, packet, wire)
                reply = True
            else:
                expected = data if sock is fallback else via
                assert packet == expected, (packet, expected)
                received.append("Fallback" if sock is fallback else "Member")
                sock.sendto(packet, source)
        if reply:
            break
    return received, reply


def observe(binary, node, route, number, network, tap, ready):
    # Distinct ports correlate the peer's UDP ReadFrom events even when
    # no reply comes back. Outer sends SS-none to the member's peer.
    port, carrier = 11000 + number, 12000 + number
    # Keep listeners below ephemeral ports in this private namespace:
    # the local relays also allocate new UDP sockets during daemon startup.
    ctl, mixed = 13000 + number, 14000 + number
    with ExitStack() as stack:
        fallback = socks["start_client"](stack)
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "debug", "find-process-mode": "off",
            "proxies": [node, ss("Fallback", *fallback.getsockname())],
            "rules": [f"DST-PORT,{ready},DIRECT", f"MATCH,{route}", "MATCH,Fallback"],
        }
        if route == "Pool":
            config["proxy-groups"] = [{"name": "Pool", "type": "load-balance", "proxies": ["Member"],
                                       "url": "http://127.0.0.1:1/health", "interval": 0}]
        elif route == "Outer":
            config["proxies"].append(ss("Outer", TARGET, carrier) | {"dialer-proxy": "Member"})
        env = {}
        if node["type"] == "tailscale":
            env = network["env"]
            # Establish the overlay and the advertised route via TCP before
            # measuring UDP. This rule cannot match any UDP test port.
            config["rules"].insert(0, "DST-PORT,9010,Member")
        home = stack.enter_context(socks["daemon"](binary, json.dumps(config), ctl, mixed, env=env))
        client = socks["start_client"](stack)
        snell_udp["wait_for_route"](mixed, socks["target"](LOOPBACK, ready), "DIRECT")
        if node["type"] == "tailscale":
            tail["socks_tcp_echo"](mixed, TARGET, 9010, b"ready")

        data = socks["target"](TARGET, port) + f"member-probe-{number}".encode()
        via = socks["target"](TARGET, carrier) + data if route == "Outer" else data
        received, reply = exchange(client, mixed, fallback, tap, data, via)
        if node["type"] == "tailscale":
            endpoint = f"{TARGET}:{carrier if route == 'Outer' else port}"
            for event in tail["read_events"](network["logs"]["router"]):
                if event.get("event") == "flow" and event["proto"] == "udp" and event["dst"] == endpoint:
                    received.append("Member")
        selected = selection(ctl, home, client.getsockname()[1], port)
        return selected, "+".join(received) or "unobserved", reply


def compare(args):
    tail["tail_helpers"]["setup_network"]()
    os.umask(0o077)
    number = differences = 0
    print(f"Observed over up to {WINDOW}s: route | recording peer | exact SOCKS reply.", flush=True)
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-member-")))
        tap = socks["start_client"](stack)
        ready = stack.enter_context(socks["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        nodes = stream_members(stack, args.original, tap)
        network = stack.enter_context(tail["start_network"](
            work, args.fixture, "offline", dns_spec={}, node_routes={"router": [SUBNET]},
            suggest_exit_nodes=[], node_peerapi_ports={},
            peers=[{"hostname": "router", "advertise": SUBNET, "echo": SUBNET}],
        ))
        nodes.append({"name": "Member", "type": "tailscale", "control-url": network["url"],
                      "auth-key": tail["AUTH_KEY"], "accept-routes": True, "state-dir": "ts-state"})
        for node in nodes:
            build = args.tailscale_build if node["type"] == "tailscale" and args.tailscale_build else args.build
            for flag in (None, False, True):
                for route in ("Member", "Pool", "Outer"):
                    pair = []
                    for binary in (args.original, build):
                        number += 1
                        member = node.copy()
                        if flag is not None:
                            member["udp"] = flag
                        if member["type"] == "tailscale":
                            member["hostname"] = f"client-{number}"
                        result = observe(binary, member, route, number, network, tap, ready)
                        pair.append(result)
                    mode = "omitted" if flag is None else str(flag).lower()
                    label = f"{node['type']} udp={mode} MATCH,{route}"
                    expected = ("Pool/Member" if route == "Pool" else route, "Member", True)
                    if not flag and route == "Member":
                        expected = ("Fallback", "Fallback", True)
                    assert pair[0] == expected, (label, "reference", pair[0], expected)
                    if not flag and route != "Member":
                        selected, observed, reply = pair[1]
                        assert selected.startswith(f"{route} dial error: ") and "disabled" in selected, (label, selected)
                        assert observed == "unobserved" and not reply, (label, pair[1])
                        differences += 1
                    else:
                        assert pair[1] == expected, (label, "Mahoro", pair[1], expected)
                    print(f"{label}: Mihomo={pair[0]} Mahoro={pair[1]}", flush=True)
    print(f"{number // 2} flag cases passed, including {differences} intentional differences")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path, default=Path("target/debug/mahoro"))
    parser.add_argument("--tailscale-build", type=Path)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.in_namespace:
        compare(args)
        return
    env = os.environ | {"MAHORO_TAIL_PARENT_NET": os.readlink("/proc/self/ns/net"),
                        "RUST_MIN_STACK": "16777216"}
    subprocess.run(["unshare", "-Urn", sys.executable, __file__, *sys.argv[1:], "--in-namespace"],
                   env=env, check=True, timeout=240)


if __name__ == "__main__":
    main()
