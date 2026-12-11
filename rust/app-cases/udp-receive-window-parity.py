#!/usr/bin/env python3
"""Check how socket listeners read UDP datagrams near the reference receive limit."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile
import time

socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, serving = (socks[key] for key in ("daemon", "free_ports", "serving"))
target = socks["target"]


def fingerprint(data):
    return struct.pack("!I", len(data)) + hashlib.sha256(data).digest()


def payload_bytes(size):
    return (bytes(range(251)) * (size // 251 + 1))[:size]


class DatagramPeer(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        if len(data) == 5 and data.startswith(b"\xff"):
            reply = payload_bytes(int.from_bytes(data[1:], "big"))
        else:
            reply = fingerprint(data)
        sock.sendto(reply, self.client_address)


class UdpServer(socketserver.UDPServer):
    max_packet_size = 65535


class UdpServerV6(UdpServer):
    address_family = socket.AF_INET6


def wait_for_udp(port, header):
    deadline = time.monotonic() + 5
    probe = b"listener readiness"
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(0.2)
            client.connect(("127.0.0.1", port))
            client.send(header + probe)
            try:
                response = client.recv(128)
            except (ConnectionRefusedError, TimeoutError):
                continue
            assert response == header + fingerprint(probe)
            return
    raise AssertionError(f"UDP listener {port} did not route the readiness datagram")


def exercise(binary, limit):
    checks = []
    with ExitStack() as stack:
        echo4 = stack.enter_context(serving(UdpServer(("127.0.0.1", 0), DatagramPeer)))
        echo6 = stack.enter_context(serving(UdpServerV6(("::1", 0), DatagramPeer)))
        ctl, socks_port, mixed, raw = free_ports(4)
        config = {
            "socks-port": socks_port, "mixed-port": mixed, "mode": "rule", "ipv6": True,
            "log-level": "warning", "rules": ["MATCH,DIRECT"],
            "tunnels": [{"network": ["udp"], "address": f"127.0.0.1:{raw}",
                         "target": f"127.0.0.1:{echo4}"}],
        }
        with tempfile.TemporaryDirectory(prefix="mahoro-udp-window-") as directory:
            fallback = Path(directory, "fallback.log")
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            with daemon(binary, json.dumps(config), ctl, mixed, env=env):
                for listener, port, headers in [
                    ("socks", socks_port, [b"\0\0\0" + target("127.0.0.1", echo4),
                                          b"\0\0\0" + target("::1", echo6)]),
                    ("mixed", mixed, [b"\0\0\0" + target("127.0.0.1", echo4),
                                      b"\0\0\0" + target("::1", echo6)]),
                    ("tunnel", raw, [b""]),
                ]:
                    for header in headers:
                        wait_for_udp(port, header)
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                            client.settimeout(3)
                            client.connect(("127.0.0.1", port))
                            window = limit - len(header)
                            for size in (0, 1, window - 1, window, window + 1, 32769, 65000, 3):
                                payload = payload_bytes(size)
                                client.send(header + payload)
                                try:
                                    response = client.recv(128)
                                except OSError as error:
                                    raise AssertionError((listener, len(header), size, window)) from error
                                received = response[len(header):]
                                expected = fingerprint(payload[:window])
                                assert response.startswith(header) and received == expected, (
                                    listener, len(header), size, window,
                                    struct.unpack("!I", received[:4])[0],
                                )
                                checks.append(["ingress", listener, len(header), size, received.hex()])
                            for size in (0, 1, limit - 1, limit, limit + 1, 32769, 65000, 3):
                                client.send(header + b"\xff" + size.to_bytes(4, "big"))
                                response = client.recv(65535)
                                expected = payload_bytes(min(size, limit))
                                assert response == header + expected, (
                                    "DIRECT reply", listener, len(header), size, len(response) - len(header),
                                )
                                checks.append(["direct-reply", listener, len(header), size, fingerprint(expected).hex()])
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        observed = exercise(str(Path(binary).resolve()), args.limit)
        if expected is None:
            expected = observed
        else:
            assert observed == expected, (binary, observed, expected)
        print(f"{binary}: {len(observed)} UDP receive window checks passed", flush=True)


if __name__ == "__main__":
    main()
