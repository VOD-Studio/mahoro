#!/usr/bin/env python3
"""Verify the named TrustTunnel TLS listener with HTTP/1 and the pinned HTTP/2 client."""

import argparse
from base64 import b64encode
from contextlib import ExitStack, contextmanager
import http.client
import ipaddress
import json
from pathlib import Path
import runpy
import socket
import ssl
import struct
import tempfile
import time


CASES = Path(__file__).resolve().parent
tcp = runpy.run_path(str(CASES / "trusttunnel-outbound-parity.py"))
udp_cases = runpy.run_path(str(CASES / "trusttunnel-udp-parity.py"))
udp = udp_cases["udp"]
vision = tcp["vision"]
daemon, free_ports, request, serving = (
    tcp[key] for key in ("daemon", "free_ports", "request", "serving")
)
LOCAL, SERVER, TARGET = (tcp[key] for key in ("LOOPBACK", "SERVER_NAME", "TARGET_NAME"))
USER, PASSWORD, LISTENER = (tcp[key] for key in ("USER", "PASSWORD", "INBOUND"))
AUTH = b"bAsIc " + b64encode(f"{USER}:{PASSWORD}".encode())
BANNER = b"SSH-2.0-VISION-TEST\r\n"
FORWARD = [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"]


@contextmanager
def connect(port, cert):
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols(["h2", "http/1.1"])
    with socket.create_connection((LOCAL, port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=SERVER) as stream:
            assert stream.selected_alpn_protocol() is None
            yield stream


def head(authority, *, method="CONNECT", version="1.1", credential=AUTH, fields=()):
    request = [f"{method} {authority} HTTP/{version}".encode(), b"Host: header.trusttunnel.test"]
    if credential is not None:
        request.append(b"Proxy-Authorization: " + credential)
    return b"\r\n".join([*request, *fields, b"", b""])


def response(stream, status, *, chunked, version=11, method=None):
    reply = http.client.HTTPResponse(stream, method=method)
    reply.begin()
    assert (reply.status, reply.chunked, reply.version) == (status, chunked, version), (
        reply.status, reply.headers, reply.version,
    )
    assert reply.getheader("Date")
    return reply


def chunk(payload):
    return f"{len(payload):x}\r\n".encode() + payload + b"\r\n"


def endpoint(address, port):
    return ipaddress.ip_address(address).packed.rjust(16, b"\0") + struct.pack("!H", port)


def packet(address, port, payload):
    name = b"parity-client"
    body = bytes(18) + endpoint(address, port) + bytes([len(name)]) + name + payload
    return struct.pack("!I", len(body)) + body


def assert_udp_reply(reply, address, port, expected):
    length, = struct.unpack("!I", reply.read(4))
    assert reply.read(length) == endpoint(address, port) + bytes(18) + expected


def check_http2_settings(port, cert):
    with connect(port, cert) as stream:
        stream.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        settings = window = None
        for _ in range(4):
            frame = vision["read"](stream, 9)
            size = int.from_bytes(frame[:3], "big")
            frame_type, flags = frame[3:5]
            assert frame[5:] == bytes(4)
            payload = vision["read"](stream, size)
            if frame_type == 4 and flags == 0:
                settings = dict(struct.iter_unpack("!HI", payload))
                stream.sendall(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00")
            if frame_type == 8:
                window = int.from_bytes(payload, "big") + 65535
            if settings is not None and window is not None:
                break
        assert settings == {1: 4096, 3: 250, 4: 1 << 20, 5: 1 << 20, 6: (1 << 20) + 320}, settings
        assert window == 1 << 20, window


def wait_for_route(port, cert, banner):
    deadline = time.monotonic() + 5
    while True:
        try:
            with connect(port, cert) as stream:
                stream.sendall(head(f"{TARGET}:{banner}", fields=(b"Connection: close",)))
                assert response(stream, 200, chunked=True).read(len(BANNER)) == BANNER
                return
        except (OSError, AssertionError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.025)


def exercise_http1(port, controller_port, config, cert, echo, banner, echo6, dest4, dest6, limit):
    with connect(port, cert) as stream:
        stream.sendall(head("/", method="HEAD"))
        reply = response(stream, 405, chunked=False, method="HEAD")
        assert reply.getheader("Content-Length") is None
        assert reply.read() == b""
        for method, target, credential, status, chunked in [
            ("OPTIONS", "/", None, 407, False),
            ("CONNECT", "_check", b"Basic " + b64encode(f"{USER}:other".encode()), 407, False),
            ("OPTIONS", "/", AUTH, 405, False),
            ("CONNECT", "_check", AUTH, 200, True),
            ("CONNECT", "_icmp", AUTH, 501, True),
        ]:
            stream.sendall(head(target, method=method, credential=credential))
            assert response(stream, status, chunked=chunked).read() == b""

    with connect(port, cert) as stream:
        stream.sendall(head("_check", fields=(b"Expect: optional-trusttunnel-extension",)))
        reply = response(stream, 417, chunked=False)
        assert reply.getheader("Connection") == "close" and reply.read() == b""

    message = b"regular TrustTunnel request body"
    last_byte = b"\n"
    streaming_length = b"Content-Length: " + str(len(message) + len(last_byte)).encode()
    for target, port_number, fields, body, end in [
        (LOCAL, echo, (streaming_length,), message, last_byte),
        ("[::1]", echo6, (b"Transfer-Encoding: chunked",),
         chunk(message[:10]) + chunk(message[10:]), b"0\r\nX-Fixture: trailer\r\n\r\n"),
    ]:
        with connect(port, cert) as stream:
            stream.sendall(head(f"{target}:{port_number}", fields=(b"Connection: close", *fields)) + body)
            reply = response(stream, 200, chunked=True)
            assert reply.getheader("Connection") == "close"
            received = reply.read(len(message))
            assert received == message, (target, port_number, received)
            stream.sendall(end)

    with connect(port, cert) as stream:
        stream.sendall(head(f"{LOCAL}:{echo}", version="1.0",
                            fields=(streaming_length,)) + message)
        assert response(stream, 200, chunked=False, version=10).read(len(message)) == message
        stream.sendall(last_byte)

    with connect(port, cert) as stream:
        stream.sendall(head(f"{LOCAL}:{echo}", fields=(
            b"Expect: 100-continue", streaming_length,
        )) + message)
        reply = response(stream, 200, chunked=True)
        assert reply.getheader("Connection") == "close" and reply.read(len(message)) == message
        stream.sendall(last_byte)

    with connect(port, cert) as stream:
        for fields, body in [
            ((b"Content-Length: " + str(len(message)).encode(),), message),
            ((b"Transfer-Encoding: chunked",), chunk(message) + b"0\r\nX-Fixture: trailer\r\n\r\n"),
        ]:
            stream.sendall(head(f"{LOCAL}:{echo}", fields=fields) + body + head("_check"))
            # Use a persistent read buffer when two responses can arrive in one read.
            reader = stream.makefile("rb")
            try:
                for _ in range(2):
                    assert reader.readline() == b"HTTP/1.1 200 OK\r\n"
                    headers = http.client.parse_headers(reader)
                    assert headers.get("Transfer-Encoding") == "chunked", headers
                    assert reader.read(5) == b"0\r\n\r\n"
            finally:
                reader.close()

        def read_banner(expected):
            stream.sendall(head(f"{TARGET}:{banner}"))
            assert response(stream, 200, chunked=True).read() == expected

        read_banner(BANNER)
        blocked = config | {"rules": ["MATCH,REJECT"]}
        assert request(controller_port, "PUT", "/configs", {"payload": json.dumps(blocked)})[0] == 204
        read_banner(b"")
        assert request(controller_port, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        read_banner(BANNER)

    with connect(port, cert) as stream:
        stream.sendall(head("_udp2", fields=(b"Connection: close", b"Transfer-Encoding: chunked")))
        reply = response(stream, 200, chunked=True)
        for address, port_number, payload in [
            (LOCAL, dest4, udp["payload_bytes"](limit)), ("::1", dest6, b"IPv6 named UDP"),
            (LOCAL, dest4, b""), ("::1", dest6, b"UDP after empty packet"),
        ]:
            stream.sendall(chunk(packet(address, port_number, payload)))
            assert_udp_reply(reply, address, port_number, udp["fingerprint"](payload))
        stream.sendall(b"0\r\n\r\n")
        assert reply.read() == b""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-inbound-")))
        cert, key, _ = vision["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        echo, banner = [
            stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), handler)))
            for handler in (vision["PlainEcho"], vision["BannerEcho"])
        ]
        echo6 = stack.enter_context(serving(tcp["EchoV6"](("::1", 0), vision["PlainEcho"])))
        dest4, alternate = [
            stack.enter_context(serving(udp["UdpServer"]((LOCAL, 0), udp["DatagramPeer"])))
            for _ in range(2)
        ]
        dest6 = stack.enter_context(serving(udp["UdpServerV6"](("::1", 0), udp["DatagramPeer"])))
        for implementation, candidate in [
            ("reference", original), ("native", args.build), ("front-door", args.front_door),
        ]:
            if not candidate:
                continue
            binary = str(Path(candidate).resolve())
            control, mixed, port = free_ports(3)
            config = {
                "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
                "hosts": {TARGET: LOCAL},
                "listeners": [{
                    "name": LISTENER, "type": "trusttunnel", "listen": LOCAL, "port": port,
                    "certificate": "cert.pem", "private-key": "key.pem",
                    "users": [{"username": USER, "password": PASSWORD}],
                }],
                "rules": FORWARD,
            }
            if implementation != "reference":
                config["listeners"][0]["network"] = ["TCP"]
            fallback = folder / f"{implementation}.fallback"
            with daemon(binary, json.dumps(config), control, mixed, {
                "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
            }, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
                tcp["assert_pinned_tls"](port, cert)
                wait_for_route(port, cert, banner)
                check_http2_settings(port, cert)
                exercise_http1(port, control, config, cert, echo, banner, echo6, dest4, dest6, args.limit)
                tcp["exercise"](original, control, port, echo, banner, echo6, cert)
                udp_cases["exercise"](original, port, dest4, alternate, dest6, cert, args.limit)
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            print(f"{binary}: named TrustTunnel TCP listener passed HTTP/1 and HTTP/2 parity", flush=True)


if __name__ == "__main__":
    main()
