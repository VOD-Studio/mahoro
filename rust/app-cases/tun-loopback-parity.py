#!/usr/bin/env python3
"""Compare live Linux TUN loopback TCP and ordinary UDP routing with Mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile


strict = runpy.run_path(str(Path(__file__).with_name("tun-strict-route-parity.py")))
base, tun = strict["base"], strict["tun"]
controller, device = base["controller"], base["device"]
PAYLOAD = bytes(range(251)) * 544
DESTINATIONS = (strict["TARGET4"], strict["TARGET6"])
LOCAL = ("198.18.0.1", "fdfe:dcba:9876::1")
STACKS = ("mips", "system", "mixed", "gvisor")


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = self.rfile.read(len(PAYLOAD))
        if data:
            peers = (self.client_address[0], self.request.getsockname()[0])
            self.wfile.write(json.dumps(peers).encode() + b"\n" + data)


def check_tcp(target, local, port, *, device_name=base["TUN"]):
    assert base["route"]("-6" if ":" in target else "-4", target, "tcp", port)["dev"] == device_name
    with socket.create_connection((target, port), timeout=5) as client, client.makefile("rb") as reader:
        client.sendall(PAYLOAD)
        assert json.loads(reader.readline()) == [target, local or client.getsockname()[0]]
        assert reader.read(len(PAYLOAD)) == PAYLOAD


def check_udp(control, family, target):
    port = tun["UDP_PORT"]
    assert base["route"]("-6" if family == socket.AF_INET6 else "-4", target, "udp", port)["dev"] == base["TUN"]
    with socket.socket(family, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(b"UDP to the peer", (target, port))
        data, source = client.recvfrom(64)
        assert data == b"UDP to the peer" and source[:2] == (target, port)

    status, _, stats = controller["request"](control, "GET", "/connections")
    assert status == 200
    assert any(row["metadata"]["network"] == "udp"
               and row["metadata"]["type"] == "Tun"
               and row["metadata"]["destinationIP"] == target
               for row in stats["connections"]), stats


def run(binary, parent):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    results = []
    with (base["network"](), ExitStack() as servers,
          tempfile.TemporaryDirectory(prefix="mahoro-tun-loopback-") as directory):
        port4 = servers.enter_context(controller["serving"](
            socketserver.ThreadingTCPServer(("0.0.0.0", 0), Echo)))
        port6 = servers.enter_context(controller["serving"](
            base["TcpServerV6"](("::", 0), Echo)))
        ctl, mixed = controller["free_ports"](2)
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        start = strict["config"](mixed, enabled=False)
        before = strict["policy"]()
        with controller["daemon"](binary, json.dumps(start), ctl, mixed, env=env):
            for stack in STACKS:
                for gso in (False, True):
                    config = strict["config"](mixed, stack=stack, gso=gso, **{
                        "loopback-address": list(DESTINATIONS),
                        "route-address": [DESTINATIONS[0] + "/32", DESTINATIONS[1] + "/128"],
                    })
                    config["rules"] = ["NETWORK,udp,DIRECT", "MATCH,REJECT"]
                    config["interface-name"] = base["VETH"]
                    state = strict["update"](ctl, config)
                    assert state["enable"] and device() is not None, state
                    for target, local, port in zip(DESTINATIONS, LOCAL, (port4, port6), strict=True):
                        check_tcp(target, local, port)
                    for family, target in zip((socket.AF_INET, socket.AF_INET6), DESTINATIONS, strict=True):
                        check_udp(ctl, family, target)
                    results.append([stack, gso])

            old_interface = device()["ifindex"]
            response = controller["request"](
                ctl, "PATCH", "/configs", {"tun": {"enable": True, "loopback-address": []}},
            )
            assert response[0] == 204
            assert device()["ifindex"] == old_interface
            for target, local, port in zip(DESTINATIONS, LOCAL, (port4, port6), strict=True):
                check_tcp(target, local, port)
            results.append("loopback-only-patch-retains-interface")

            response = controller["request"](
                ctl, "PATCH", "/configs", {"tun": {"enable": True, "mtu": 8400}},
            )
            assert response[0] == 204
            assert device()["mtu"] == 8400 and device()["ifindex"] != old_interface
            for port, target in zip((port4, port6), DESTINATIONS, strict=True):
                try:
                    with socket.create_connection((target, port), timeout=2) as client:
                        client.sendall(PAYLOAD)
                        assert not client.recv(1), "cleared loopback still reaches the local server"
                except (ConnectionError, TimeoutError):
                    pass
            results.append("clear-with-patch")
        assert device() is None and strict["policy"]() == before
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(json.dumps(results), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", str(Path(binary).resolve()), parent],
                                capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        observed = json.loads(result.stdout)
        if expected is None:
            expected = observed
        else:
            assert observed == expected, (binary, expected, observed)
        print(f"{binary}: {len(observed)} TUN loopback cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent]:
            run(binary, parent)
        case _:
            main()
