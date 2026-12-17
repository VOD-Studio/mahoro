#!/usr/bin/env python3
"""Check how socket listeners read UDP datagrams near the reference receive limit."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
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


def receive(client, length, expected, header, context):
    try:
        response = client.recv(length)
    except TimeoutError:
        assert expected is None, context
        return "oversized datagram dropped"
    except OSError as error:
        raise AssertionError(context) from error
    assert response == expected, (context, len(response), len(expected) if expected is not None else None)
    return fingerprint(response[len(header):]).hex()


def exercise(binary, limit, wine=None):
    windows = os.name == "nt" or wine is not None
    checks = []
    with ExitStack() as stack:
        echo4 = stack.enter_context(serving(UdpServer(("127.0.0.1", 0), DatagramPeer)))
        headers = [b"\0\0\0" + target("127.0.0.1", echo4)]
        if not windows:
            echo6 = stack.enter_context(serving(UdpServerV6(("::1", 0), DatagramPeer)))
            headers.append(b"\0\0\0" + target("::1", echo6))
        ctl, socks_port, mixed, raw = free_ports(4)
        config = {
            "socks-port": socks_port, "mixed-port": mixed, "mode": "rule", "ipv6": True,
            "log-level": "warning", "rules": ["MATCH,DIRECT"],
            "tunnels": [{"network": ["udp"], "address": f"127.0.0.1:{raw}",
                         "target": f"127.0.0.1:{echo4}"}],
        }
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-udp-window-")))
        fallback = home / "fallback.log"
        if wine:
            upgrade = runpy.run_path(str(Path(__file__).with_name("controller-core-upgrade-parity.py")))
            executable = home / f"{home.name}.exe"
            shutil.copy2(binary, executable)
            env = {"RUST_ANYTHING_FALLBACK_LOG": upgrade["wine_path"](fallback)}
            stack.enter_context(upgrade["upgrade_daemon"](executable, json.dumps(config), ctl, mixed, home, env, wine))
        else:
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env=env))
        for listener, port, prefixes in [("socks", socks_port, headers), ("mixed", mixed, headers), ("tunnel", raw, [b""])]:
            for header in prefixes:
                wait_for_udp(port, header)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.settimeout(0.5 if windows else 3)
                    client.connect(("127.0.0.1", port))
                    window = limit - len(header)
                    for size in (0, 1, window - 1, window, window + 1, 32769, 65000, 3):
                        payload = payload_bytes(size)
                        client.send(header + payload)
                        expected = None if windows and size > window else header + fingerprint(payload[:window])
                        context = ("ingress", listener, len(header), size)
                        checks.append([*context, receive(client, 128, expected, header, context)])
                    for size in (0, 1, limit - 1, limit, limit + 1, 32769, 65000, 3):
                        client.send(header + b"\xff" + size.to_bytes(4, "big"))
                        expected = None if windows and size > limit else header + payload_bytes(min(size, limit))
                        context = ("direct reply", listener, len(header), size)
                        checks.append([*context, receive(client, 65535, expected, header, context)])
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--wine", help="run Windows executables with this Wine binary")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        if args.wine and Path(binary).suffix.lower() != ".exe":
            parser.error("--wine requires Windows .exe candidates")
        observed = exercise(str(Path(binary).resolve()), args.limit, args.wine)
        if expected is None:
            expected = observed
        else:
            for actual, baseline in zip(observed, expected, strict=True):
                assert actual == baseline, (binary, actual, baseline)
        print(f"{binary}: {len(observed)} UDP receive window checks passed", flush=True)


if __name__ == "__main__":
    main()
