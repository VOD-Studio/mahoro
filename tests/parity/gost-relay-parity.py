#!/usr/bin/env python3
"""Verify GOST relay outbounds with an independent loopback wire peer."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import struct
import subprocess
from tempfile import TemporaryDirectory
from threading import Event
import time


dns = runpy.run_path(str(Path(__file__).with_name("dns-outbound-parity.py")))
daemon, free_ports, request, serving = (
    dns["dns"][name] for name in ("daemon", "free_ports", "request", "serving")
)
LOOPBACK, connect_socks, read, target = (
    dns[name] for name in ("LOOPBACK", "connect_socks", "read", "target")
)


class Smux:
    """Expose the byte stream carried by the first client SMUX v1 stream."""

    def __init__(self, stream):
        self.stream = stream
        version, command, size, self.stream_id = struct.unpack("<BBHI", read(stream, 8))
        assert (version, command, size, self.stream_id) == (1, 0, 0, 3)
        self.pending = bytearray()

    def recv(self, size):
        while not self.pending:
            first = self.stream.recv(1)
            if not first:
                return b""
            version, command, length, stream_id = struct.unpack("<BBHI", first + read(self.stream, 7))
            assert version == 1 and stream_id == self.stream_id, (version, command, stream_id)
            if command == 1:
                assert length == 0
                return b""
            assert command == 2 and length
            self.pending.extend(read(self.stream, length))
        data = bytes(self.pending[:size])
        del self.pending[:size]
        return data

    def sendall(self, data):
        self.stream.sendall(struct.pack("<BBHI", 1, 2, len(data), self.stream_id) + data)


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        with ExitStack() as cleanup:
            wire = self.request
            wire.settimeout(5)
            if self.server.tls:
                wire = cleanup.enter_context(self.server.tls.wrap_socket(wire, server_side=True))
            if self.server.mux:
                wire = Smux(wire)
            self.exchange(wire)

    def exchange(self, wire):
        version, cmd, size = struct.unpack("!BBH", read(wire, 4))
        assert version == 1 and cmd in (1, 129), (version, cmd)
        payload = read(wire, size)
        features = []
        while payload:
            tag, length = struct.unpack_from("!BH", payload)
            assert len(payload) >= length + 3, payload.hex()
            features.append((tag, payload[3:3 + length]))
            payload = payload[3 + length:]
        self.server.requests.append((cmd, features))
        wire.sendall(bytes((1, self.server.status, 0, 3)))
        if self.server.status:
            return
        wire.sendall(b"ext")
        if cmd == 129:
            first_size = read(wire, 2)
            first = read(wire, int.from_bytes(first_size, "big"))
            wire.sendall(first_size[:1])
            self.server.partial_ready.set()
            second_size = read(wire, 2)
            second = read(wire, int.from_bytes(second_size, "big"))
            wire.sendall(first_size[1:] + first + second_size + second)
        else:
            wire.sendall(read(wire, 5))
            # Let the client receive the echo before closing the relay carrier.
            assert not wire.recv(1)


def config(node, mixed):
    return f"""
mixed-port: {mixed}
log-level: warning
ipv6: false
hosts:
  relay-target.test: 192.0.2.23
proxies: {json.dumps([node])}
rules: ['MATCH,{node["name"]}']
"""


def verify(binary, upstream, name, options, fallback):
    ctl, mixed = free_ports(2)
    node = {"type": "gost-relay", "name": name, "server": LOOPBACK,
            "port": upstream.server_address[1], "udp": True, **options}
    upstream.requests = []
    upstream.partial_ready = Event()
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if fallback else None
    with daemon(binary, config(node, mixed), ctl, mixed, env=env):
        status, _, info = request(ctl, "GET", f"/proxies/{name}")
        assert status == 200
        assert info["type"] == "GostRelay" and info["udp"] is True, info
        assert info.get("smux", False) == node.get("mux", False), info
        destinations = [target("192.0.2.23", 53), target("tcp-target.test", 53),
                        target("2001:db8::23", 53)]
        for address in destinations:
            stream, _ = connect_socks(mixed, 1, address)
            with stream:
                stream.sendall(b"hello")
                assert read(stream, 5) == b"hello"

        control, relay = connect_socks(mixed, 3, target("0.0.0.0", 0))
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(4)
            udp.connect((LOOPBACK, relay[1]))
            name_target = target("relay-target.test", 53)
            dns["udp_send"](udp, name_target, b"first")
            assert upstream.partial_ready.wait(4), "relay never received the first datagram"
            dns["udp_send"](udp, target("192.0.2.99", 53), b"wrong-destination")
            dns["udp_send"](udp, name_target, b"second")
            for packet in (b"first", b"second"):
                assert dns["udp_recv"](udp, destinations[0]) == packet
    auth = []
    if node.get("username") or node.get("password"):
        user, password = (node.get(key, "").encode() for key in ("username", "password"))
        auth = [(1, bytes((len(user),)) + user + bytes((len(password),)) + password)]
    expected = []
    for index, address in enumerate([*destinations, destinations[0]]):
        udp = index == len(destinations)
        encoded = [] if node.get("forward") else [(2, address)]
        expected.append((129 if udp else 1, auth + encoded + [(4, bytes((0, udp)))]))
    assert upstream.requests == expected, upstream.requests


def verify_rejection(binary, upstream, fallback):
    ctl, mixed = free_ports(2)
    upstream.requests = []
    upstream.status = 2
    node = {"name": "denied", "type": "gost-relay", "server": LOOPBACK,
            "port": upstream.server_address[1], "password": "bad", "udp": True}
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if fallback else None
    with daemon(binary, config(node, mixed), ctl, mixed, env=env) as home:
        with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
            tcp_port = client.getsockname()[1]
            client.sendall(b"\x05\x01\x00")
            assert read(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00" + target("192.0.2.23", 53))
            reply = bytearray()
            try:
                while chunk := client.recv(4096):
                    reply.extend(chunk)
            except ConnectionResetError:
                pass
            if reply:
                assert len(reply) == 10 and reply[0] == 5, reply.hex()

        control, relay = connect_socks(mixed, 3, target("0.0.0.0", 0))
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams:
            datagrams.connect((LOOPBACK, relay[1]))
            udp_port = datagrams.getsockname()[1]
            dns["udp_send"](datagrams, target("192.0.2.23", 53), b"rejected")
            prefix = "dial denied (match Match/) "
            failure = "gost relay connect failed with status 0x02 (unauthorized)"
            expected = [
                f"[TCP] {prefix}{LOOPBACK}:{tcp_port} --> 192.0.2.23:53 error: {LOOPBACK}:{node['port']} connect error: {failure}",
                f"[UDP] {prefix}{LOOPBACK}:{udp_port} --> 192.0.2.23:53 error: {LOOPBACK}:{node['port']} udp connect error: {failure}",
            ]
            deadline = time.monotonic() + 4
            while True:
                logs = (home / "process.log").read_text()
                if all(line in logs for line in expected):
                    break
                assert time.monotonic() < deadline, (expected, logs)
                time.sleep(0.02)
        assert {command for command, _ in upstream.requests} == {1, 129}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", nargs="?", const="rust/app/target/debug/mihomo")
    args = parser.parse_args()
    matrix = [
        ("plain", {}),
        ("auth", {"username": "user", "password": "pass"}),
        ("forward", {"forward": True, "password": "secret"}),
        ("tls", {"tls": True, "sni": "relay.test"}),
        ("mux", {"mux": True}),
        ("tls-mux", {"tls": True, "mux": True, "sni": "relay.test",
                     "client-fingerprint": "chrome"}),
    ]
    with TemporaryDirectory(prefix="mahoro-gost-") as directory:
        path = Path(directory)
        cert, key = path / "cert.pem", path / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-keyout", key, "-out", cert, "-subj", "/CN=relay.test",
            "-addext", "subjectAltName=DNS:relay.test",
        ], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        fingerprint = subprocess.check_output([
            "openssl", "x509", "-in", cert, "-noout", "-fingerprint", "-sha256",
        ], text=True).strip().split("=")[1]
        for binary in (args.original, args.build, args.front_door):
            if not binary:
                continue
            binary = str(Path(binary).resolve())
            fallback = path / "fallback.log" if binary == str(Path(args.front_door or ".").resolve()) else None
            for name, options in matrix:
                with socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay) as relay:
                    relay.tls = tls if options.get("tls") else None
                    relay.mux = options.get("mux", False)
                    relay.status = 0
                    if relay.tls:
                        options = options | {"fingerprint": fingerprint}
                    with serving(relay):
                        verify(binary, relay, name, options, fallback)
            with socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay) as relay:
                relay.tls = relay.mux = None
                with serving(relay):
                    verify_rejection(binary, relay, fallback)
            if fallback:
                assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            print(f"{binary}: GOST relay TCP/UDP wire parity {len(matrix)}/{len(matrix)}")


if __name__ == "__main__":
    main()
