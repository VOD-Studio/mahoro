#!/usr/bin/env python3
"""Compare ShadowTLS v3 Trojan authentication, record framing and fallback."""

import argparse
from contextlib import ExitStack
import hashlib
import hmac
import json
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import struct
import tempfile


CASES = Path(__file__).resolve().parent
v2 = runpy.run_path(str(CASES / "trojan-shadowtls-v2-parity.py"))
v1 = v2["v1"]
LOOPBACK, connect, daemon, free_ports, read, request, serving, target, record, handshake_server = (
    v2[name] for name in (
        "LOOPBACK", "connect", "daemon", "free_ports", "read", "request", "serving", "target",
        "record", "handshake_server",
    )
)
PASSWORD = "trojan-v3"
OUTER = b"outer-v3"
RANDOM = bytes(range(32))
HANDSHAKE_BODY = b"handshake application record"
FALLBACK_BODY = b"transparent after server version selection"


def client_hello(*, authenticated, name="localhost"):
    context = ssl._create_unverified_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    stream = context.wrap_bio(incoming, outgoing, server_hostname=name)
    try:
        stream.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = bytearray(outgoing.read())
    assert hello[43] == 32, hello[:76].hex()
    hello[72:76] = bytes(4)
    if authenticated:
        hello[72:76] = hmac.digest(OUTER, hello[5:], "sha1")[:4]
    return hello


def server_hello(tls13):
    extensions = b"\x00\x2b\x00\x02\x03\x04" if tls13 else b""
    body = b"\x03\x03" + RANDOM + b"\x00\x13\x01\x00" + struct.pack("!H", len(extensions)) + extensions
    return record(22, b"\x02" + len(body).to_bytes(3, "big") + body)


def receive(stream):
    kind, version, length = struct.unpack("!BHH", read(stream, 5))
    return kind, version, read(stream, length)


def signed_payload(chain, payload):
    chain.update(payload)
    tag = chain.digest()[:4]
    chain.update(tag)
    return record(23, tag + payload)


class ScriptedTLS(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        kind, _, hello = receive(self.request)
        assert kind == 22 and hello[0] == 1
        self.request.sendall(server_hello(self.server.tls13) + record(23, HANDSHAKE_BODY))
        tail = self.request.recv(1)
        if not tail:
            self.server.completed.put("handoff")
            return
        assert tail + read(self.request, len(FALLBACK_BODY) - 1) == FALLBACK_BODY
        self.request.sendall(FALLBACK_BODY)
        self.server.completed.put("fallback")


class RoutedTLS(ScriptedTLS):
    def handle(self):
        with self.request.makefile("rb", buffering=0) as reader:
            method, authority, _ = reader.readline().decode().split()
            assert method == "CONNECT"
            while (header := reader.readline()) not in (b"", b"\r\n"):
                assert b":" in header
        self.server.destinations.put(authority)
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        super().handle()


def verify_protocol(port, script, tcp, *, name="localhost"):
    with connect(port) as stream:
        hello = client_hello(authenticated=True, name=name)
        stream.sendall(hello[:3])
        stream.sendall(hello[3:])
        assert read(stream, len(server_hello(True))) == server_hello(True)
        kind, version, body = receive(stream)
        key = hashlib.sha256(OUTER + RANDOM).digest()
        encoded = bytes(value ^ key[i % len(key)] for i, value in enumerate(HANDSHAKE_BODY))
        expected_tag = hmac.digest(OUTER, RANDOM + encoded, "sha1")[:4]
        assert (kind, version, body) == (23, 0x0303, expected_tag + encoded)

        write = hmac.new(OUTER, RANDOM + b"C", "sha1")
        verify = hmac.new(OUTER, RANDOM + b"S", "sha1")
        request_header = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
        request_header += b"\r\n\x01" + target(LOOPBACK, tcp) + b"\r\n"
        stream.sendall(signed_payload(write, request_header[:6]) + signed_payload(write, request_header[6:] + b"authenticated"))
        received = bytearray()
        while len(received) < len(b"authenticated"):
            kind, version, body = receive(stream)
            assert (kind, version) == (23, 0x0303)
            verify.update(body[4:])
            assert body[:4] == verify.digest()[:4]
            verify.update(body[:4])
            received.extend(body[4:])
        assert received == b"authenticated"
        assert script.completed.get(timeout=5) == "handoff"
        stream.sendall(record(23, b"\x00\x00\x00\x00bad tag"))
        kind, version, body = receive(stream)
        assert (kind, version, len(body)) == (21, 0x0303, 26)
        assert stream.recv(1) == b""


def verify_fallback(port, script, *, authenticated, name="localhost"):
    with connect(port) as stream:
        stream.sendall(client_hello(authenticated=authenticated, name=name))
        assert read(stream, len(server_hello(script.tls13))) == server_hello(script.tls13)
        assert receive(stream) == (23, 0x0303, HANDSHAKE_BODY)
        stream.sendall(FALLBACK_BODY)
        assert read(stream, len(FALLBACK_BODY)) == FALLBACK_BODY
        assert script.completed.get(timeout=5) == "fallback"


def run(client, binary, cover, retry, mutual, client_identity, script, legacy, wildcard, tcp, udp, *, fingerprint=None):
    carriers = ("Direct", "WebSocket", "HTTPUpgrade", "gRPC", "Retry", "Mutual")
    control, mixed, client_control, client_mixed, wire, strict, authed, public, *ports = free_ports(8 + len(carriers))
    layer = {
        "enable": True, "version": 3, "strict-mode": True,
        "users": [{"name": "unused", "password": "wrong"}, {"name": "transport", "password": OUTER.decode()}],
        "handshake": {"dest": f"{LOOPBACK}:{cover.server_address[1]}", "proxy": "Cover"},
    }
    base = {"type": "trojan", "listen": LOOPBACK, "users": [{"username": "inner", "password": PASSWORD}]}
    listeners, proxies = [], []
    for name, port in zip(carriers, ports, strict=True):
        upstream = {"Retry": retry, "Mutual": mutual}.get(name, cover)
        shadow = layer | {
            "handshake": {"dest": f"{LOOPBACK}:{upstream.server_address[1]}", "proxy": "Cover"},
            "strict-mode": name != "Mutual",
        }
        listener = base | {"name": name, "port": port, "shadow-tls": shadow}
        proxy = {
            "type": "trojan", "name": name, "server": LOOPBACK, "port": port, "password": PASSWORD,
            "sni": "localhost", "skip-cert-verify": True, "udp": True,
            "shadow-tls-opts": {"version": 3, "password": OUTER.decode()},
        }
        if name == "Direct" and fingerprint:
            proxy["client-fingerprint"] = fingerprint
        if name in ("WebSocket", "HTTPUpgrade"):
            listener["ws-path"] = "/bridge"
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/bridge", "v2ray-http-upgrade": name == "HTTPUpgrade"}
        elif name == "gRPC":
            listener["grpc-service-name"] = "Bridge"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Bridge"}
        elif name == "Mutual":
            pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(mutual.identity[0].read_text())).hexdigest()
            proxy.update({"skip-cert-verify": False, "fingerprint": pin,
                          "certificate": "client.pem", "private-key": "client.key"})
        listeners.append(listener)
        proxies.append(proxy)
    for name, port, upstream in (("Wire", wire, script), ("Strict", strict, legacy)):
        dest = {"dest": f"{LOOPBACK}:{upstream.server_address[1]}", "proxy": "Cover"}
        # Exact SNI takes precedence over the configured default upstream.
        shadow = layer | {"wildcard-sni": "all", "handshake-for-server-name": {"localhost": dest}}
        listeners.append(base | {"name": name, "port": port, "shadow-tls": shadow})
    for name, port, mode, default in (
        ("Authed", authed, "authed", f"{LOOPBACK}:{legacy.server_address[1]}"),
        ("Public", public, "all", ""),
    ):
        shadow = layer | {"wildcard-sni": mode, "handshake": {"dest": default, "proxy": "Wildcard"}}
        listeners.append(base | {"name": name, "port": port, "shadow-tls": shadow})
    rules = [f"IN-NAME,{name},DIRECT" for name in (*carriers, "Wire", "Authed")] + ["MATCH,REJECT"]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies: [{{name: Cover, type: direct}}, {{name: Wildcard, type: http, server: {LOOPBACK}, port: {wildcard.server_address[1]}}}]
rules: {json.dumps(rules)}
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
find-process-mode: off
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Route, type: select, proxies: {json.dumps(carriers)}}}]
rules: ["MATCH,Route"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-v3-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, config, control, mixed, env=env))
        cert, key = client_identity
        credentials = {"client.pem": cert.read_bytes(), "client.key": key.read_bytes()}
        stack.enter_context(daemon(client, client_config, client_control, client_mixed, credentials, env=env))
        for name in carriers:
            assert request(client_control, "PUT", "/proxies/Route", {"name": name})[0] == 204
            try:
                with v1["grpc"]["tunnel"](client_mixed, tcp, b"shadow-v3" * 3000) as stream:
                    _, _, body = request(control, "GET", "/connections")
                    flows = [flow for flow in body["connections"] if
                             (flow["metadata"]["network"], flow["metadata"]["inboundName"]) == ("tcp", name)]
                    assert len(flows) == 1 and flows[0]["metadata"]["inboundUser"] == "inner", body
                    stream.sendall(b"application")
                    assert read(stream, 11) == b"application"
                v1["h2"]["shared"]["udp_roundtrip"](client_control, client_mixed, udp)
            except (AssertionError, OSError) as error:
                error.add_note(f"carrier {name} on {binary}")
                raise
            upstream = {"Retry": retry, "Mutual": mutual}.get(name, cover)
            expected = ("TLSv1.2", True, True) if name == "Mutual" else ("TLSv1.3", True, False)
            for _ in range(1 if name == "gRPC" else 2):
                assert upstream.handshakes.get(timeout=5) == expected, (binary, name)
                if name == "Retry":
                    first, second = retry.client_hello_ids.get(timeout=5)
                    assert len(first) == 32 and first == second
        verify_protocol(wire, script, tcp)
        verify_fallback(wire, script, authenticated=False)
        verify_fallback(strict, legacy, authenticated=True)
        verify_fallback(authed, wildcard, authenticated=False, name="wild.test")
        assert wildcard.destinations.get(timeout=5) == f"{LOOPBACK}:{legacy.server_address[1]}"
        verify_protocol(authed, wildcard, tcp, name="wild.test")
        assert wildcard.destinations.get(timeout=5) == "wild.test:443"
        verify_fallback(public, wildcard, authenticated=False, name="public.test")
        assert wildcard.destinations.get(timeout=5) == "public.test:443"
        assert bool(fallback.exists() and fallback.read_bytes()) == bool(fingerprint), (client, binary)
    profile = f" ({fingerprint} via reference fallback)" if fingerprint else ""
    print(f"{client} -> {binary}{profile}: ShadowTLS v3 TCP/UDP, four carriers, TLS retry, mTLS, frame MAC, alert and fallback passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert = v1["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        cover = handshake_server(stack, identity, handler=v2["TLSHandshake"])
        cover.context.minimum_version = ssl.TLSVersion.TLSv1_3
        cover.context.num_tickets = 1
        retry = handshake_server(stack, identity, handler=v2["TLSHandshake"])
        retry.context.minimum_version = ssl.TLSVersion.TLSv1_3
        retry.context.num_tickets = 1
        retry.context.set_ecdh_curve("prime256v1")
        retry.client_hello_ids = queue.Queue()

        def observe_hello(stream, direction, _version, _type, message, data):
            if direction == "read" and message.name == "CLIENT_HELLO":
                session = data[39:39 + data[38]]
                first = getattr(stream, "first_hello_id", None)
                if first is None:
                    stream.first_hello_id = session
                else:
                    retry.client_hello_ids.put((first, session))

        retry.context._msg_callback = observe_hello
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-v3-ca-")))
        ca, client_identity, _ = v1["trojan"]["mtls"]["credentials"](home)
        mutual = handshake_server(stack, identity, ca=ca)
        mutual.context.maximum_version = ssl.TLSVersion.TLSv1_2
        scripts = []
        for tls13, handler in ((True, ScriptedTLS), (False, ScriptedTLS), (True, RoutedTLS)):
            script = socketserver.ThreadingTCPServer((LOOPBACK, 0), handler)
            script.tls13 = tls13
            script.completed = queue.Queue()
            script.destinations = queue.Queue()
            stack.enter_context(serving(script))
            scripts.append(script)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), v1["h2"]["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), v1["h2"]["vmess"]["Echo"])))
        for binary in (original, args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                run(original, binary, cover, retry, mutual, client_identity, *scripts, tcp, udp)
                if binary != original:
                    run(binary, original, cover, retry, mutual, client_identity, *scripts, tcp, udp)
                    run(binary, binary, cover, retry, mutual, client_identity, *scripts, tcp, udp)
                if args.front_door and binary == str(Path(args.front_door).resolve()):
                    run(binary, original, cover, retry, mutual, client_identity, *scripts, tcp, udp, fingerprint="chrome")


if __name__ == "__main__":
    main()
