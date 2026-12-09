#!/usr/bin/env python3
"""Exercise native WireGuard against peers built from Mihomo's pinned Go dependencies."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile
import threading


CASES = Path(__file__).resolve().parent
ROOT = CASES.parent.parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOOPBACK = socks["LOOPBACK"]
daemon = socks["daemon"]
free_ports = socks["free_ports"]
read = socks["read"]
request = socks["request"]
serving = socks["serving"]
target = socks["target"]


@contextmanager
def peer(binary, v4, v6, client_public=None):
    args = [str(binary), v4, v6] + ([client_public] if client_public else [])
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    with process:
        try:
            assert select.select([process.stdout], [], [], 5)[0], "WireGuard peer startup timed out"
            yield json.loads(process.stdout.readline())
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


class WireGuardRelay(socketserver.BaseRequestHandler):
    def handle(self):
        data, udp = self.request
        state = self.server
        header = b"\0\0\0" + target(*state.peer)
        if self.client_address == state.peer:
            if state.client is not None:
                udp.sendto(header + data, state.client)
        elif data.startswith(header):
            state.client = self.client_address
            state.forwarded += 1
            udp.sendto(data[len(header):], state.peer)


@contextmanager
def relay(peer_port):
    udp = socketserver.UDPServer((LOOPBACK, 0), WireGuardRelay)
    udp.peer = (LOOPBACK, peer_port)
    udp.client = None
    udp.forwarded = 0
    control = socketserver.ThreadingTCPServer((LOOPBACK, 0), socks["RelayControl"])
    control.relay_port = udp.server_address[1]
    control.retire_control = threading.Event()
    with serving(udp), serving(control):
        try:
            yield udp, dict(name="upstream", type="socks5", server=LOOPBACK,
                            port=control.server_address[1], udp=True, username="user", password="pass")
        finally:
            control.retire_control.set()


def node(peer):
    return {"server": LOOPBACK, "port": peer["port"], "public-key": peer["public"],
            "pre-shared-key": peer["psk"]}


def config(mixed, first, second=None, upstream=None):
    wg = {"name": "wg", "type": "wireguard", "private-key": first["private"],
          "ip": "10.173.0.2/32", "ipv6": "fd73::2/128", "udp": True, "mtu": 1408,
          "persistent-keepalive": 1}
    proxies = [wg]
    if second:
        wg["peers"] = [dict(node(first), **{"allowed-ips": ["10.173.0.1/32"]}),
                       dict(node(second), **{"allowed-ips": ["fd73::3/128"]})]
    else:
        wg.update(node(first))
    if upstream:
        wg["dialer-proxy"] = upstream["name"]
        proxies.append(upstream)
    return json.dumps({"mixed-port": mixed, "ipv6": True, "proxies": proxies,
                       "log-level": "debug", "rules": ["MATCH,wg"]})


def check_tcp(mixed, service):
    with socket.create_connection((LOOPBACK, mixed), timeout=7) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + target(service["ip"], service["tcp"]))
        reply = read(stream, 4)
        assert reply[:3] == b"\x05\x00\x00", f"SOCKS connect failed: {reply.hex()}"
        read(stream, {1: 4, 4: 16}[reply[3]] + 2)
        for data in (b"wireguard", bytes(range(256)) * 256, b"echo again"):
            stream.sendall(data)
            assert read(stream, len(data)) == data


def check_udp(mixed, services):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(7)
        for service in [*services, services[0]]:
            packet = b"\0\0\0" + target(service["ip"], service["udp"]) + bytes(range(240)) * 5
            client.sendto(packet, (LOOPBACK, mixed))
            assert client.recvfrom(4096) == (packet, (LOOPBACK, mixed))


def verify(binary, first, fallback_log, second=None, upstream=None):
    mixed, controller_port = free_ports(2)
    name = "multi-peer" if second else "SOCKS5 upstream" if upstream else "single peer"
    print(f"{binary.name}: testing {name}", flush=True)
    services = [first["echo"][0], second["echo"][1]] if second else first["echo"]
    with daemon(str(binary), config(mixed, first, second, upstream), controller_port, mixed,
                env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}):
        status, _, description = request(controller_port, "GET", "/proxies/wg")
        assert status == 200 and description["type"] == "WireGuard" and description["udp"] is True
        for service in services:
            check_tcp(mixed, service)
        check_udp(mixed, services)
    assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
    print(f"{binary.name}: {name} IPv4/IPv6 TCP and UDP passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-wireguard-") as directory:
        fixture = Path(directory, "peer")
        fallback_log = Path(directory, "fallback.log")
        subprocess.run(["go", "-C", str(ROOT / "reference/mihomo"), "build", "-mod=readonly",
                        "-tags", "with_gvisor", "-o", str(fixture),
                        str(CASES / "fixtures/wireguard-peer.go")], check=True)
        for binary in (Path(path).resolve() for path in (args.original, args.build, args.front_door) if path):
            with peer(fixture, "10.173.0.1", "fd73::1") as first:
                verify(binary, first, fallback_log)
                with peer(fixture, "10.173.0.3", "fd73::3", first["client-public"]) as second:
                    verify(binary, first, fallback_log, second=second)
                with relay(first["port"]) as (udp, upstream):
                    verify(binary, first, fallback_log, upstream=upstream)
                    assert udp.forwarded > 0, "peer traffic bypassed the named upstream"


if __name__ == "__main__":
    main()
