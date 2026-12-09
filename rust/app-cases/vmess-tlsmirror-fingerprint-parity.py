#!/usr/bin/env python3
"""Compare the Safari 16 ClientHello on live TLSMirror carriers."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import queue
import runpy
import select
import socket
import socketserver
import struct
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
fixture = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
LOOPBACK, UUID, daemon, serving, free_ports, config, inspect = (
    fixture[name] for name in ("LOOPBACK", "UUID", "daemon", "serving", "free_ports", "config", "inspect")
)
mux, udp, vmess = fixture["mux"], fixture["udp"], fixture["vmess"]


def grease(value):
    if value >> 8 == value & 0xFF and value & 0x0F == 0x0A:
        return 0x0A0A
    return value


def vector16(body):
    return tuple(grease(value) for value, in struct.iter_unpack("!H", body))


def extensions(wire):
    entries = []
    while wire:
        kind, size = struct.unpack("!HH", wire[:4])
        assert len(wire) >= size + 4
        data, wire = wire[4:size + 4], wire[size + 4:]
        if kind in (10, 43):
            prefix = 2 if kind == 10 else 1
            assert int.from_bytes(data[:prefix]) == len(data) - prefix
            data = vector16(data[prefix:])
        elif kind == 51:
            assert int.from_bytes(data[:2]) == len(data) - 2
            groups = []
            data = data[2:]
            while data:
                group, size = struct.unpack("!HH", data[:4])
                assert len(data) >= size + 4
                groups.append((grease(group), size, data[4:size + 4].hex() if grease(group) == 0x0A0A else ""))
                data = data[size + 4:]
            data = tuple(groups)
        else:
            data = data.hex()
        entries.append((grease(kind), data))
    return tuple(entries)


def client_hello(header, message):
    assert header[0] == 22 and message[0] == 1
    assert int.from_bytes(message[1:4]) == len(message) - 4
    offset = 39 + message[38]
    size = int.from_bytes(message[offset:offset + 2])
    cipher_suites = vector16(message[offset + 2:offset + 2 + size])
    offset += 2 + size
    size = message[offset]
    compression = message[offset + 1:offset + 1 + size]
    offset += 1 + size
    assert int.from_bytes(message[offset:offset + 2]) == len(message) - offset - 2
    return (header[1:3].hex(), message[4:6].hex(), message[38], cipher_suites,
            compression.hex(), extensions(message[offset + 2:]))


class Capture(socketserver.BaseRequestHandler):
    def handle(self):
        reader = mux["read"]
        self.request.settimeout(5)
        header = reader(self.request, 5)
        hello = reader(self.request, int.from_bytes(header[3:]))
        self.server.hellos.put(client_hello(header, hello))
        with socket.create_connection(self.server.upstream, timeout=5) as cover:
            cover.sendall(header + hello)
            # Propagate half-closes and keep the other direction available for replies.
            routes = {self.request: cover, cover: self.request}
            while routes:
                readable, _, _ = select.select(routes, (), (), 5)
                if not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if data:
                        routes[source].sendall(data)
                    else:
                        routes.pop(source).shutdown(socket.SHUT_WR)


def exercise(client, server, peer, tcp, target, profile):
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-safari16-") as home, ExitStack() as stack:
        address, pin = fixture["cover"](stack, peer, profile)
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), Capture)
        capture.daemon_threads = True
        host, port = address.rsplit(":", 1)
        capture.upstream = host, int(port)
        capture.hellos = queue.Queue()
        capture_port = stack.enter_context(serving(capture))
        ctl, mixed, remote_ctl, remote_mixed, port = free_ports(5)
        options = {"primary-key": fixture["KEY"], "transport-layer-padding": {"enabled": True},
                   "sequence-watermarking-enabled": True}
        if profile == "tls12":
            options["explicit-nonce-ciphersuites"] = [49195]
        node = fixture["node"]("Safari", port) | {
            "client-fingerprint": "safari16", "tlsmirror-opts": options, "fingerprint": pin,
            "name-cert-verify": "localhost", "alpn": ["http/1.1"],
        }
        listener = {"type": "vmess", "name": "Safari", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "inside", "uuid": UUID}],
                    "tlsmirror-config": options | {"dest": f"{LOOPBACK}:{capture_port}", "proxy": "DIRECT"}}
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, config(remote_mixed, listeners=[listener],
                                                  rules=["IN-USER,inside,DIRECT", "MATCH,REJECT"]),
                                   remote_ctl, remote_mixed, env=env))
        stack.enter_context(daemon(client, config(mixed, proxies=[node], rules=["MATCH,Safari"]),
                                   ctl, mixed, env=env))
        with mux["grpc"]["tunnel"](mixed, tcp, b"TLSMirror with Safari 16") as conn, ExitStack() as association:
            tcp_hello = capture.hellos.get(timeout=5)
            payload = bytes(range(256)) * 512
            conn.sendall(payload)
            assert mux["read"](conn, len(payload)) == payload
            inspect(remote_ctl, "tcp", "Safari", "inside", tcp)
            sock = udp["start_client"](association, seconds=5)
            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, target), b"Safari 16 UDP")
            inspect(remote_ctl, "udp", "Safari", "inside", target)
            assert capture.hellos.get(timeout=5) == tcp_hello
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        return tcp_hello


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with tempfile.TemporaryDirectory(prefix="mahoro-safari16-peer-") as home, ExitStack() as stack:
        peer = str(Path(home, "peer"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                        str(CASES / "fixtures/tlsmirror-stream-probe.go")],
                       cwd=fixture["ROOT"] / "reference/mihomo", check=True)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        target = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        for profile in ("tls12", "ca"):
            expected = exercise(original, original, peer, tcp, target, profile)
            print(f"{original}: Safari 16 TCP and UDP passed ({profile})", flush=True)
            for binary in (args.build, args.front_door):
                if binary:
                    client = str(Path(binary).resolve())
                    actual = exercise(client, original, peer, tcp, target, profile)
                    assert actual == expected, (profile, actual, expected)
                    print(f"{client}: Safari 16 ClientHello, TCP and UDP passed ({profile})", flush=True)


if __name__ == "__main__":
    main()
