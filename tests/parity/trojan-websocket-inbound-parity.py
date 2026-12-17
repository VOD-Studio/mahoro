#!/usr/bin/env python3
"""Verify named WebSocket and raw HTTPUpgrade against a reference listener."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import http.client
from io import BytesIO
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import struct
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
grpc = runpy.run_path(str(CASES / "trojan-grpc-inbound-parity.py"))
trojan = grpc["trojan"]
LOOPBACK, daemon, free_ports, read, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "serving", "target")
)
KEY = "dGhlIHNhbXBsZSBub25jZQ=="


def credentials(password, address, command=1):
    password_hash = hashlib.sha224(password.encode()).hexdigest().encode()
    return password_hash + b"\r\n" + bytes([command]) + address + b"\r\n"


def frame(payload, opcode=2, *, final=True):
    mask = b"test"
    size = len(payload)
    first = (128 if final else 0) | opcode
    if size < 126:
        header = bytes([first, 128 | size])
    elif size < 65536:
        header = bytes([first, 128 | 126]) + struct.pack("!H", size)
    else:
        header = bytes([first, 128 | 127]) + struct.pack("!Q", size)
    return header + mask + bytes(byte ^ mask[i % 4] for i, byte in enumerate(payload))


def read_frame(stream):
    kind, size = read(stream, 2)
    assert not size & 128, "server frames are unmasked"
    if size == 126:
        size = struct.unpack("!H", read(stream, 2))[0]
    elif size == 127:
        size = struct.unpack("!Q", read(stream, 8))[0]
    return kind & 15, read(stream, size)


class WebSocket:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = b""

    def sendall(self, data):
        self.stream.sendall(frame(data))

    def recv(self, size):
        while not self.remaining:
            opcode, data = read_frame(self.stream)
            if opcode == 8:
                return b""
            assert opcode in (0, 2), opcode
            self.remaining = data
        data, self.remaining = self.remaining[:size], self.remaining[size:]
        return data


def upgrade(stream, path, *, framed, prior=b"", early=b"", status=101, method="GET", host="localhost",
            protocol="websocket", key=KEY):
    request = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
    if protocol is not None:
        request += f"Connection: upgrade\r\nUpgrade: {protocol}\r\n"
    if framed:
        request += f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    if early:
        request += "Sec-WebSocket-Protocol: " + base64.b64encode(early).decode() + "\r\n"
    stream.sendall((request + "\r\n").encode() + prior)
    # A buffered HTTP reader could take bytes that already belong to the upgraded stream.
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        head += read(stream, 1)
    headers = BytesIO(head)
    line = headers.readline()
    assert int(line.split()[1]) == status, head
    parsed = http.client.parse_headers(headers)
    if status == 101:
        assert parsed["Upgrade"].lower() == "websocket"
        assert parsed["Connection"].lower() == "upgrade"
        nonce = (key if framed else "").encode()
        if nonce or protocol != "websocket":
            nonce = nonce[:24].ljust(24, b"\0")
            digest = hashlib.sha1(nonce + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
            assert parsed.get("Sec-WebSocket-Accept") == base64.b64encode(digest).decode(), parsed
        else:
            assert parsed.get("Sec-WebSocket-Accept") is None, parsed
        assert parsed.get("Sec-WebSocket-Protocol") is None
    return parsed


def payload(stream, expected):
    received = bytearray()
    while len(received) < len(expected):
        chunk = stream.recv(4096)
        assert chunk, received
        received.extend(chunk.replace(b"T", b""))
    assert received == expected, (len(received), len(expected))


def check_http2_routes(executable, port):
    text = {"content": "text/plain; charset=utf-8"}
    matched = {"status": 200, "content": "", "accept": "X7sdFi1aZDLMcFz+yURsFmFjwvU="}
    cases = [
        ("GET", "/bridge/", matched | {"body": "invalid connection, maybe HTTP/2\n"}),
        ("HEAD", "/bridge/", matched | {"body": ""}),
        ("POST", "/bridge/", text | {"status": 405, "body": "Method Not Allowed\n", "allow": "GET, HEAD"}),
        ("GET", "/bridge", {"status": 307, "content": "text/html; charset=utf-8", "location": "/bridge/",
                            "body": '<a href="/bridge/">Temporary Redirect</a>.\n\n'}),
        ("GET", "/bridge//child?a=1&b=2", {"status": 307, "content": "text/html; charset=utf-8",
                                          "location": "/bridge/child?a=1&b=2",
                                          "body": '<a href="/bridge/child?a=1&amp;b=2">Temporary Redirect</a>.\n\n'}),
        ("GET", "/other", text | {"status": 404, "body": "404 page not found\n"}),
    ]
    for method, path, expected in cases:
        args = grpc["arguments"](executable, port, path, False, "")
        actual = json.loads(subprocess.check_output(args + ["-method", method, "-content", "text/plain"], timeout=5))
        assert actual == expected | {"http": "HTTP/2.0"}, (method, path, actual)


def verify(binary, executable, tcp, udp, cert, key, ech_keys, protocol="trojan"):
    ctl, mixed, clear, secure, lone = free_ports(5)
    common = {"type": protocol, "listen": LOOPBACK}
    if protocol == "vless":
        vless = runpy.run_path(str(CASES / "vless-inbound-parity.py"))
        common["users"] = [{"username": "ws", "uuid": vless["ALIAS"]}]
        tcp_header = vless["request_header"](vless["ALIAS"], vless["TCP"], vless["address"](LOOPBACK, tcp))
        udp_header = vless["request_header"](vless["ALIAS"], vless["UDP"], vless["address"](LOOPBACK, udp))
        reply = vless["Reply"]
    else:
        common["users"] = [{"username": "ws", "password": "local"}]
        tcp_header = credentials("local", target(LOOPBACK, tcp))
        udp_header = credentials("local", target(LOOPBACK, udp), 3)

        def reply(stream):
            return stream

    def udp_echo(stream, data):
        if protocol == "vless":
            return vless["udp_echo"](stream, data, b"U")
        return trojan["udp"](stream, target(LOOPBACK, udp), data, b"U")

    def expect_route(stream, network, name, port):
        if protocol == "vless":
            vless["expect_route"](ctl, stream, name, network, port, user="ws")
        else:
            trojan["expect_route"](ctl, stream, network, name, "ws", "DIRECT", "InUser")

    listeners = [
        common | {"name": "Clear", "port": clear, "allow-insecure": True, "ws-path": "GET /bridge/",
                  "grpc-service-name": "Coexist"},
        common | {"name": "Secure", "port": secure, "ws-path": "/secure",
                  "certificate": "server.pem", "private-key": "server.key", "grpc-service-name": "Coexist"},
        common | {"name": "OnlyWS", "port": lone, "allow-insecure": True,
                  "ws-path": "GET localhost/single/{name}/{$}"},
    ]
    ech_config = ""
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    if ech_keys:
        ech_config, ech_key = ech_keys
        listeners[1]["ech-key"] = "server.ech"
        fixtures["server.ech"] = ech_key.encode()
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
rules: ["IN-USER,ws,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols(["http/1.1"])
    with tempfile.TemporaryDirectory(prefix=f"mahoro-{protocol}-ws-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, fixtures, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            check_http2_routes(executable, clear)
            with trojan["connect"](clear) as stream:
                split = len(tcp_header) // 2
                prefix, rest = tcp_header[:split], tcp_header[split:]
                upgrade(stream, "/bridge/child?test=1", framed=True, early=prefix, prior=frame(rest))
                ws = reply(WebSocket(stream))
                trojan["tcp_echo"](ws, b"T", b"headers then buffered frame")
                stream.sendall(frame(b"health", opcode=9))
                assert read_frame(stream) == (10, b"health")
                stream.sendall(frame(b"frag", final=False) + frame(b"mented", opcode=0))
                # The origin can receive each fragment in a separate TCP read.
                payload(ws, b"fragmented")
                large = b"x" * 70000
                packet = frame(large)
                stream.sendall(packet[:14 + 23])
                payload(ws, large[:23])
                stream.sendall(packet[14 + 23:])
                payload(ws, large[23:])
                expect_route(stream, "tcp", "Clear", clear)

            with trojan["connect"](secure, context) as stream:
                assert stream.selected_alpn_protocol() == "http/1.1"
                upgrade(stream, "/secure", framed=True, prior=frame(udp_header))
                ws = reply(WebSocket(stream))
                source = udp_echo(ws, b"one")
                assert udp_echo(ws, b"") == source
                expect_route(stream, "udp", "Secure", secure)

            with trojan["connect"](clear) as stream:
                split = len(tcp_header) // 2
                upgrade(stream, "/bridge/", framed=False, early=tcp_header[:split], prior=tcp_header[split:])
                trojan["tcp_echo"](reply(stream), b"T", b"raw HTTPUpgrade with pipelining")
            with trojan["connect"](secure, context) as stream:
                upgrade(stream, "/secure", framed=False, prior=udp_header)
                udp_echo(reply(stream), b"raw UDP over TLS")

            if protocol == "vless":
                denied = vless["request_header"]("unknown", vless["TCP"], vless["address"](LOOPBACK, tcp))
                with trojan["connect"](clear) as stream:
                    upgrade(stream, "/bridge/", framed=False, early=denied, prior=b"reject unauthenticated data")
                    trojan["expect_closed"](stream)

            with trojan["connect"](clear) as stream:
                assert upgrade(stream, "/bridge", framed=True, status=307)["Location"] == "/bridge/"
            with trojan["connect"](clear) as stream:
                upgrade(stream, "/other", framed=True, status=404)
            with trojan["connect"](clear) as stream:
                assert upgrade(stream, "/bridge//child?a=1", framed=True, status=307)["Location"] == "/bridge/child?a=1"

            with trojan["connect"](lone) as stream:
                upgrade(stream, "/single/a%20b/", framed=True, prior=frame(tcp_header), protocol="WebSocket")
                trojan["tcp_echo"](reply(WebSocket(stream)), b"T", b"host and method pattern")
            for protocol_header in (None, "example", "WebSocket"):
                with trojan["connect"](clear) as stream:
                    split = len(tcp_header) // 2
                    upgrade(stream, "/bridge/", framed=False, protocol=protocol_header,
                            early=tcp_header[:split], prior=frame(tcp_header[split:]))
                    trojan["tcp_echo"](reply(WebSocket(stream)), b"T", b"matched route takes framed data")
            for key_header in ("short", KEY + "extra"):
                with trojan["connect"](secure, context) as stream:
                    upgrade(stream, "/secure", framed=True, key=key_header, prior=frame(tcp_header))
                    trojan["tcp_echo"](reply(WebSocket(stream)), b"T", b"fixed width websocket nonce")
            with trojan["connect"](lone) as stream:
                headers = upgrade(stream, "/single/name/", framed=True, method="POST", status=405)
                assert headers["Allow"] == "GET, HEAD"
            with trojan["connect"](lone) as stream:
                upgrade(stream, "/single/name/", framed=True, host="other.test", status=404)

            for port, secure_transport in ((clear, False), (secure, True)):
                config_for_probe = ech_config if secure_transport else ""
                with grpc["probe"](executable, port, "Coexist", secure_transport, config_for_probe) as (_, entry):
                    with trojan["connect"](entry) as stream:
                        stream.sendall(tcp_header)
                        h2_stream = reply(stream)
                        trojan["tcp_echo"](h2_stream, b"T", b"gRPC on the same port")
                        with trojan["connect"](port, context if secure_transport else None) as web:
                            path = "/secure" if secure_transport else "/bridge/"
                            upgrade(web, path, framed=True, prior=frame(tcp_header))
                            trojan["tcp_echo"](reply(WebSocket(web)), b"T", b"WebSocket with open gRPC stream")
                        trojan["tcp_echo"](h2_stream, b"T", b"gRPC stays open")
            if ech_keys:
                with grpc["probe"](executable, secure, "", True, ech_config, tls_bridge=True) as (_, entry):
                    for framed in (True, False):
                        with trojan["connect"](entry) as stream:
                            data = frame(tcp_header) if framed else tcp_header
                            upgrade(stream, "/secure", framed=framed, prior=data)
                            wire = WebSocket(stream) if framed else stream
                            trojan["tcp_echo"](reply(wire), b"T", b"encrypted client hello")
        assert not fallback.exists() or not fallback.read_bytes(), binary
    tls_mode = "TLS with ECH" if ech_keys else "TLS"
    print(f"{binary}: {protocol} inbound WebSocket, HTTPUpgrade, early data and gRPC coexistence passed ({tls_mode})",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("trojan", "vless"), default="trojan")
    parser.add_argument("--ech", action="store_true", help="exercise ALPN on the ECH-enabled listener")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trojan-ws-")))
        executable = directory / "probe"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/trojan-grpc-probe.go"],
                       cwd=grpc["h2"]["REFERENCE"], check=True, timeout=60)
        fixture = trojan["mtls"]["provider"]["loopback_certificate"]
        cert, key = stack.enter_context(fixture("localhost"))
        tcp_server = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tcp_server.tag = b"T"
        udp_server = socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"])
        udp_server.tag = b"U"
        tcp = stack.enter_context(serving(tcp_server))
        udp = stack.enter_context(serving(udp_server))
        ech_keys = grpc["ech"]["ech_key"](args.original) if args.ech else None
        for binary in (args.original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), executable, tcp, udp, cert, key, ech_keys, args.protocol)


if __name__ == "__main__":
    main()
