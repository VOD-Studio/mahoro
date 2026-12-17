#!/usr/bin/env python3
"""Check Gun routing over persistent HTTP/1.1 connections shared with WebSocket."""

import argparse
from contextlib import ExitStack
import hashlib
import http.client
import json
from pathlib import Path
import runpy
import socket
import tempfile


startup = runpy.run_path(str(Path(__file__).with_name("named-http-preselection-parity.py")))
shared = startup["startup"]["shared"]
vless = shared["vless"]
daemon, dial, free_ports, request = (startup[key] for key in ("daemon", "dial", "free_ports", "request"))
LOOPBACK, UUID, GRPC, proxy_client = (shared[key] for key in ("LOOPBACK", "UUID", "GRPC", "proxy_client"))
MESSAGE = b"Gun POST over HTTP/1.1"
REPLY = b"hello from the routed stream"


def post(stream, body, path=GRPC, method="POST", content_type="application/grpc"):
    header = (f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\n"
              f"Content-Length: {len(body)}\r\n\r\n")
    stream.sendall(header.encode() + body)


def response(stream, status=200):
    reply = http.client.HTTPResponse(stream)
    reply.begin()
    assert reply.status == status, (reply.status, status, reply.headers)
    payload = reply.read()
    if status == 200:
        assert not reply.will_close
        assert reply.getheader("Content-Type") == "application/grpc"
        assert reply.getheader("TE") == "trailers"
        if payload:
            assert reply.chunked, reply.headers
        else:
            assert reply.getheader("Content-Length") == "0", reply.headers
    return payload


def frame(data):
    assert len(data) < 128
    message = b"\x0a" + bytes([len(data)]) + data
    return b"\x00" + len(message).to_bytes(4, "big") + message


def decode(body):
    result = bytearray()
    while body:
        count = int.from_bytes(body[1:5], "big")
        assert body[0] == 0 and body[5] == 10 and body[6] == count - 2, body
        assert 2 <= count <= len(body) - 5, body
        result.extend(body[7:5 + count])
        body = body[5 + count:]
    return bytes(result)


def client_request(stack, user, destination, vmess):
    if "password" in user:
        key = hashlib.sha224(user["password"].encode()).hexdigest().encode()
        header = key + b"\r\n\x01" + vless["trojan"]["target"](LOOPBACK, destination) + b"\r\n"
        return header + MESSAGE, None
    if not vmess:
        address = vless["address"](LOOPBACK, destination)
        return vless["request_header"](UUID, vless["TCP"], address) + MESSAGE, None
    # A pinned VMess client generates a fresh authenticated request. The none
    # cipher leaves the payload visible so we can delimit one complete write.
    mixed, peer = vmess
    client = stack.enter_context(proxy_client(mixed, destination, "socks5"))
    client.sendall(MESSAGE)
    wire = stack.enter_context(peer.accept()[0])
    wire.settimeout(5)
    data = b""
    while not data.endswith(MESSAGE):
        chunk = wire.recv(4096)
        assert chunk and len(data) < 4096
        data += chunk
    return data, (client, wire)


def routed_post(stream, ctl, listener, route, vmess):
    with ExitStack() as stack:
        target = stack.enter_context(socket.create_server((LOOPBACK, 0)))
        target.settimeout(5)
        destination = target.getsockname()[1]
        user = listener["users"][0]
        payload, client = client_request(stack, user, destination, vmess)
        post(stream, b"".join(frame(payload[i:i + 32]) for i in range(0, len(payload), 32)), "/g%75n/Tun?request=1",
             content_type="application/grpc+proto")
        with target.accept()[0] as upstream:
            upstream.settimeout(5)
            assert vless["read"](upstream, len(MESSAGE)) == MESSAGE
            status, _, info = request(ctl, "GET", "/connections")
            assert status == 200
            rows = [row for row in info["connections"] or []
                    if row["metadata"]["destinationPort"] == str(destination)]
            assert len(rows) == 1 and rows[0]["chains"] == [route], rows
            metadata = rows[0]["metadata"]
            assert metadata["inboundName"] == listener["name"], metadata
            assert metadata["inboundUser"] == user["username"], metadata
            assert metadata["sourcePort"] == str(stream.getsockname()[1]), metadata
            upstream.sendall(REPLY)
        data = decode(response(stream))
        if client:
            proxy, wire = client
            wire.sendall(data)
            assert vless["read"](proxy, len(REPLY)) == REPLY
        else:
            prefix = b"\x00\x00" if listener["type"] == "vless" else b""
            assert data == prefix + REPLY, data


def verify(binary, identity, vmess):
    profiles = [(profile, tls) for tls in (False, True)
                for profile in ("VLESS WS", "VMess Gun+WS", "Trojan Gun+WS", "Shared")]
    ctl, mixed, *ports = free_ports(2 + len(profiles))
    listeners = [startup["listener"](port, *profile) | {"grpc-service-name": GRPC}
                 for port, profile in zip(ports, profiles, strict=True)]

    def config(route):
        return json.dumps({"mixed-port": mixed, "log-level": "warning", "listeners": listeners,
                           "proxies": [{"name": route, "type": "direct"}], "rules": [f"MATCH,{route}"]})

    with ExitStack() as stack:
        home = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-gun-http1-"))
        fallback = Path(home, "fallback.log")
        files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
        stack.enter_context(daemon(binary, config("Before"), ctl, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        streams = []
        for route in ("Before", "After"):
            assert request(ctl, "PUT", "/configs", {"payload": config(route)})[0] == 204
            if not streams:
                for port, (_, tls) in zip(ports, profiles, strict=True):
                    stream = stack.enter_context(dial(port, identity if tls else None, "http/1.1"))
                    if tls:
                        assert stream.selected_alpn_protocol() == "http/1.1"
                    streams.append(stream)
                    for mismatch in ({"method": "GET"}, {"path": "/other"}, {"content_type": "text/plain"}):
                        post(stream, b"", **mismatch)
                        assert response(stream, 404) == b"404 page not found\n"
                    for malformed in (b"", b"truncated", frame(b"wrong user")):
                        post(stream, malformed)
                        assert response(stream) == b""
            for stream, listener in zip(streams, listeners, strict=True):
                peer = vmess if listener["type"] == "vmess" else None
                routed_post(stream, ctl, listener, route, peer)
        for stream in streams:
            stream.sendall(b"GET /socket HTTP/1.1\r\nHost: localhost\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n")
            assert response(stream, 101) == b""
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: eight HTTP/1.1 connections passed Gun, reload, malformed and WebSocket checks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
    with certificate("localhost") as identity, socket.create_server((LOOPBACK, 0)) as peer:
        peer.settimeout(5)
        ctl, mixed = free_ports(2)
        node = {"name": "VMess", "type": "vmess", "server": LOOPBACK, "port": peer.getsockname()[1],
                "uuid": UUID, "cipher": "none", "alterId": 0}
        config = json.dumps({"mixed-port": mixed, "log-level": "warning", "proxies": [node], "rules": ["MATCH,VMess"]})
        with daemon(binaries[0], config, ctl, mixed):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            for binary in binaries:
                verify(binary, identity, (mixed, peer))


if __name__ == "__main__":
    main()
