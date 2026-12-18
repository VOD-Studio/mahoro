#!/usr/bin/env python3
"""Verify GOST relay outbounds with an independent loopback wire peer."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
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
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class WebSocket:
    """Minimal RFC 6455 server stream for GOST ws/wss/mws/mwss parity checks."""

    def __init__(self, stream, expected_path, expected_host=None):
        self.stream = stream
        raw = bytearray()
        while b"\r\n\r\n" not in raw:
            chunk = stream.recv(4096)
            assert chunk, "EOF during WebSocket handshake"
            raw.extend(chunk)
        head, rest = bytes(raw).split(b"\r\n\r\n", 1)
        lines = head.decode().split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        assert method == "GET" and path == expected_path, (method, path, expected_path)
        headers = {}
        for line in lines[1:]:
            name, value = line.split(":", 1)
            headers[name.lower()] = value.strip()
        assert headers.get("upgrade", "").lower() == "websocket", headers
        if expected_host is not None:
            assert headers.get("host") == expected_host, (headers.get("host"), expected_host)
        accept = base64.b64encode(
            hashlib.sha1((headers["sec-websocket-key"] + WS_GUID).encode()).digest()
        ).decode()
        stream.sendall(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode()
        )
        self.raw = bytearray(rest)
        self.pending = bytearray()

    def _read_exact(self, size):
        while len(self.raw) < size:
            chunk = self.stream.recv(4096)
            if not chunk:
                return b""
            self.raw.extend(chunk)
        out = bytes(self.raw[:size])
        del self.raw[:size]
        return out

    def recv(self, size):
        while not self.pending:
            hdr = self._read_exact(2)
            if not hdr:
                return b""
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            length = hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            payload = bytearray(self._read_exact(length))
            if masked:
                for i in range(len(payload)):
                    payload[i] ^= mask[i & 3]
            if opcode == 8:
                return b""
            if opcode == 9:
                self._send_frame(10, bytes(payload))
                continue
            if opcode in (0, 1, 2):
                self.pending.extend(payload)
        out = bytes(self.pending[:size])
        del self.pending[:size]
        return out

    def _send_frame(self, opcode, data):
        header = bytearray([0x80 | opcode])
        n = len(data)
        if n < 126:
            header.append(n)
        elif n < 65536:
            header.append(126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(127)
            header.extend(struct.pack("!Q", n))
        self.stream.sendall(bytes(header) + data)

    def sendall(self, data):
        self._send_frame(2, data)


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
            if command == 3:
                if length:
                    read(self.stream, length)
                continue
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
            if self.server.ws_path is not None:
                wire = WebSocket(wire, self.server.ws_path, self.server.ws_host)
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
        if self.server.status:
            wire.sendall(bytes((1, self.server.status, 0, 3)))
            return
        if cmd == 129:
            first_size = read(wire, 2)
            first = read(wire, int.from_bytes(first_size, "big"))
            wire.sendall(bytes((1, 0, 0, 3)) + b"ext" + first_size[:1])
            self.server.partial_ready.set()
            second_size = read(wire, 2)
            second = read(wire, int.from_bytes(second_size, "big"))
            wire.sendall(first_size[1:] + first + second_size + second)
        else:
            if self.server.defer_reply:
                # Simulate GOST's default nodelay=false: hold CONNECT reply until client data arrives.
                echo = read(wire, 5)
                wire.sendall(bytes((1, 0, 0, 3)) + b"ext" + echo)
            else:
                wire.sendall(bytes((1, 0, 0, 3)) + b"ext")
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


def verify(binary, upstream, name, options):
    ctl, mixed = free_ports(2)
    node = {"type": "gost-relay", "name": name, "server": LOOPBACK,
            "port": upstream.server_address[1], "udp": True, **options}
    upstream.requests = []
    upstream.partial_ready = Event()
    env = None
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


def verify_rejection(binary, upstream):
    ctl, mixed = free_ports(2)
    upstream.requests = []
    upstream.status = 2
    node = {"name": "denied", "type": "gost-relay", "server": LOOPBACK,
            "port": upstream.server_address[1], "password": "bad", "udp": True}
    env = None
    with daemon(binary, config(node, mixed), ctl, mixed, env=env):
        # With lazy CONNECT response reading, SOCKS5 CONNECT succeeds and the
        # rejection closes the tunnel on the first relay read.
        stream, _ = connect_socks(mixed, 1, target("192.0.2.23", 53))
        with stream:
            try:
                stream.sendall(b"probe")
                assert stream.recv(4096) == b""
            except ConnectionResetError:
                pass

        control, relay = connect_socks(mixed, 3, target("0.0.0.0", 0))
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams:
            datagrams.settimeout(0.5)
            datagrams.connect((LOOPBACK, relay[1]))
            dns["udp_send"](datagrams, target("192.0.2.23", 53), b"rejected")
            deadline = time.monotonic() + 4
            while {command for command, _ in upstream.requests} != {1, 129}:
                assert time.monotonic() < deadline, upstream.requests
                time.sleep(0.02)
            try:
                unexpected = datagrams.recv(4096)
                raise AssertionError(f"unexpected UDP reply after rejection: {unexpected!r}")
            except TimeoutError:
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    matrix = [
        ("plain", {}, False),
        ("deferred-reply", {}, True),
        ("auth", {"username": "user", "password": "pass"}, False),
        ("forward", {"forward": True, "password": "secret"}, False),
        ("tls", {"tls": True, "sni": "relay.test"}, False),
        ("mux", {"mux": True}, False),
        ("tls-mux", {"tls": True, "mux": True, "sni": "relay.test",
                     "client-fingerprint": "chrome"}, False),
        ("ws", {"ws": True}, False),
        ("ws-custom", {"ws": True, "ws-opts": {"path": "/relay", "headers": {"Host": "relay.test"}}}, True),
        ("wss", {"ws": True, "tls": True, "ws-opts": {"headers": {"Host": "relay.test"}}}, False),
        ("ws-mux", {"ws": True, "mux": True}, True),
        ("wss-mux", {"ws": True, "tls": True, "mux": True, "sni": "relay.test",
                     "client-fingerprint": "chrome"}, True),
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
        for binary in (args.original, args.build):
            if not binary:
                continue
            binary = str(Path(binary).resolve())
            for name, options, defer_reply in matrix:
                with socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay) as relay:
                    relay.tls = tls if options.get("tls") else None
                    relay.mux = options.get("mux", False)
                    relay.ws_path = (
                        options.get("ws-opts", {}).get("path", "/ws")
                        if options.get("ws")
                        else None
                    )
                    relay.ws_host = options.get("ws-opts", {}).get("headers", {}).get("Host")
                    relay.defer_reply = defer_reply
                    relay.status = 0
                    if relay.tls:
                        options = options | {"fingerprint": fingerprint}
                    with serving(relay):
                        verify(binary, relay, name, options)
            with socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay) as relay:
                relay.tls = relay.mux = relay.ws_path = relay.ws_host = None
                relay.defer_reply = False
                with serving(relay):
                    verify_rejection(binary, relay)
            print(f"{binary}: GOST relay TCP/UDP wire parity {len(matrix)}/{len(matrix)}")


if __name__ == "__main__":
    main()
