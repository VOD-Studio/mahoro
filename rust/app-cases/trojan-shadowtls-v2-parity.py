#!/usr/bin/env python3
"""Compare ShadowTLS v2 stream handoff, SNI selection and fallback on loopback."""

import argparse
from contextlib import ExitStack
import hashlib
import hmac
import json
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import ssl
import struct
import tempfile


CASES = Path(__file__).resolve().parent
v1 = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
LOOPBACK, connect, daemon, free_ports, read, request, serving, target, record, handshake_server = (
    v1[name] for name in (
        "LOOPBACK", "connect", "daemon", "free_ports", "read", "request", "serving", "target",
        "record", "handshake_server",
    )
)
PASSWORD = "trojan-v2"
OUTER_PASSWORD = "shadow-v2"
CLIENT_HELLO = record(22, b"client hello")
CLIENT_FINISHED = record(22, b"client finished")
SERVER_HELLO = record(22, b"server hello")
SERVER_FINISHED = record(22, b"server finished")
UNMATCHED = record(23, b"") + record(23, b"a") + record(23, b"b")
FALLBACK_REPLY = b"returned through the TLS fallback"


class ScriptedTLS(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(5)
        assert read(stream, len(CLIENT_HELLO)) == CLIENT_HELLO
        stream.sendall(SERVER_HELLO)
        assert read(stream, len(CLIENT_FINISHED)) == CLIENT_FINISHED
        stream.sendall(SERVER_FINISHED)
        first = stream.recv(1)
        if not first:
            self.server.completed.put("handoff")
            return
        assert first + read(stream, len(UNMATCHED) - 1) == UNMATCHED
        assert read(stream, 13) == b"ordinary data"
        stream.sendall(FALLBACK_REPLY)
        assert stream.recv(1) == b""
        self.server.completed.put("fallback")


class TLSEcho(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as stream:
            while data := stream.recv(8192):
                stream.sendall(data)


class TLSHandshake(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as stream:
            version = stream.version()
            try:
                closed = stream.recv(1) == b""
            except (BrokenPipeError, ConnectionResetError):
                # The upstream can close before OpenSSL flushes its TLS 1.3 session ticket.
                closed = True
            self.server.handshakes.put((version, closed, False))


def exchange_records(stream):
    stream.sendall(CLIENT_HELLO[:4])
    stream.sendall(CLIENT_HELLO[4:])
    assert read(stream, len(SERVER_HELLO)) == SERVER_HELLO
    stream.sendall(CLIENT_FINISHED)
    assert read(stream, len(SERVER_FINISHED)) == SERVER_FINISHED


def verify_handoff(port, script, tcp, *, previous):
    with connect(port) as stream:
        exchange_records(stream)
        transcript = SERVER_HELLO if previous else SERVER_HELLO + SERVER_FINISHED
        tag = hmac.digest(OUTER_PASSWORD.encode(), transcript, "sha1")[:8]
        header = hashlib.sha224(PASSWORD.encode()).hexdigest().encode() + b"\r\n\x01"
        address = target(LOOPBACK, tcp)
        # Leave the Trojan request split across records after the tag.
        stream.sendall(record(23, tag + header[:5]))
        stream.sendall(record(23, header[5:] + address + b"\r\nhandoff"))
        kind, version, length = struct.unpack("!BHH", read(stream, 5))
        assert (kind, version) == (23, 0x0303)
        reply = bytearray(read(stream, length))
        while len(reply) < 7:
            kind, version, length = struct.unpack("!BHH", read(stream, 5))
            assert (kind, version) == (23, 0x0303)
            reply.extend(read(stream, length))
        assert reply == b"handoff", reply
        assert script.completed.get(timeout=5) == "handoff"


def verify_fallback(port, script):
    with connect(port) as stream:
        exchange_records(stream)
        stream.sendall(UNMATCHED + b"ordinary data")
        assert read(stream, len(FALLBACK_REPLY)) == FALLBACK_REPLY
        stream.shutdown(socket.SHUT_WR)
        assert stream.recv(1) == b""
        assert script.completed.get(timeout=5) == "fallback"


def verify_tls_fallback(port, identity):
    with connect(port, ssl.create_default_context(cafile=identity[0])) as stream:
        for payload in (b"first TLS write", b"second TLS write", b"third TLS write", b"after fallback"):
            stream.sendall(payload)
            assert read(stream, len(payload)) == payload


def run(client, server, covers, script, tls_echo, tcp, udp, fingerprint=None):
    carriers = ("Default", "Mapped", "WebSocket", "HTTPUpgrade", "gRPC")
    control, mixed, client_control, client_mixed, wire, transparent, *ports = free_ports(6 + len(carriers))
    default, mapped = covers
    default_address = f"{LOOPBACK}:{default.server_address[1]}"
    mapped_address = f"{LOOPBACK}:{mapped.server_address[1]}"
    shadow = {
        "enable": True, "version": 2, "password": OUTER_PASSWORD,
        "handshake": {"dest": default_address, "proxy": "Cover"},
        "handshake-for-server-name": {"mapped.test": {"dest": mapped_address, "proxy": "Cover"}},
    }
    base = {"type": "trojan", "listen": LOOPBACK, "users": [{"username": "v2-user", "password": PASSWORD}]}
    listeners, proxies = [], []
    for name, port in zip(carriers, ports, strict=True):
        listener = base | {"name": name, "port": port, "shadow-tls": shadow}
        proxy = {
            "type": "trojan", "name": name, "server": LOOPBACK, "port": port, "password": PASSWORD,
            "sni": "mapped.test" if name in ("Mapped", "WebSocket", "gRPC") else "localhost",
            "skip-cert-verify": True, "udp": True,
            "shadow-tls-opts": {"version": 2, "password": OUTER_PASSWORD},
        }
        if name == "Default":
            proxy["shadow-tls-opts"].pop("version")
            if fingerprint:
                proxy["client-fingerprint"] = fingerprint
        if name in ("WebSocket", "HTTPUpgrade"):
            listener["ws-path"] = "/bridge"
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/bridge", "v2ray-http-upgrade": name == "HTTPUpgrade"}
        elif name == "gRPC":
            listener["grpc-service-name"] = "Bridge"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Bridge"}
        listeners.append(listener)
        proxies.append(proxy)
    for name, port, upstream in (("Wire", wire, script), ("Transparent", transparent, tls_echo)):
        layer = shadow | {"handshake": {"dest": f"{LOOPBACK}:{upstream.server_address[1]}", "proxy": "Cover"}}
        listeners.append(base | {"name": name, "port": port, "shadow-tls": layer})
    rules = [f"IN-NAME,{name},DIRECT" for name in (*carriers, "Wire")] + ["MATCH,REJECT"]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies: [{{name: Cover, type: direct}}]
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
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-v2-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, config, control, mixed, env=env))
        stack.enter_context(daemon(client, client_config, client_control, client_mixed, env=env))
        for name in carriers:
            cover, tls = (mapped, "TLSv1.2") if name in ("Mapped", "WebSocket", "gRPC") else (default, "TLSv1.3")
            assert request(client_control, "PUT", "/proxies/Route", {"name": name})[0] == 204
            payload = b"v2 handshake" * (1800 if name == "Default" else 1)
            try:
                with v1["grpc"]["tunnel"](client_mixed, tcp, payload) as stream:
                    _, _, body = request(control, "GET", "/connections")
                    flows = [item for item in body["connections"]
                             if (item["metadata"]["network"], item["metadata"]["inboundName"]) == ("tcp", name)]
                    assert len(flows) == 1 and flows[0]["metadata"]["inboundUser"] == "v2-user", body
                    stream.sendall(b"v2 application")
                    assert read(stream, 14) == b"v2 application"
                v1["h2"]["shared"]["udp_roundtrip"](client_control, client_mixed, udp)
            except (AssertionError, OSError) as error:
                error.add_note(f"{client} -> {server}, carrier {name} ({tls})")
                raise
            for _ in range(1 if name == "gRPC" else 2):
                assert cover.handshakes.get(timeout=5) == (tls, True, False), (client, server, name)
        verify_handoff(wire, script, tcp, previous=False)
        verify_handoff(wire, script, tcp, previous=True)
        verify_fallback(wire, script)
        verify_tls_fallback(transparent, default.identity)
        assert bool(fallback.exists() and fallback.read_bytes()) == bool(fingerprint), (client, server)
    profile = f" ({fingerprint} via reference fallback)" if fingerprint else ""
    print(f"{client} -> {server}{profile}: ShadowTLS v2 TLS 1.2 and 1.3, TCP/UDP, SNI, tag handoff and fallback passed",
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
        default = handshake_server(stack, identity, handler=TLSHandshake)
        mapped = handshake_server(stack, identity)
        mapped.context.maximum_version = ssl.TLSVersion.TLSv1_2
        # A TLS 1.3-only upstream removes ambiguity in the default SNI case.
        default.context.minimum_version = ssl.TLSVersion.TLSv1_3
        default.context.num_tickets = 1
        script = socketserver.ThreadingTCPServer((LOOPBACK, 0), ScriptedTLS)
        script.completed = queue.Queue()
        stack.enter_context(serving(script))
        tls_echo = socketserver.ThreadingTCPServer((LOOPBACK, 0), TLSEcho)
        tls_echo.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_echo.context.load_cert_chain(*identity)
        stack.enter_context(serving(tls_echo))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), v1["h2"]["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), v1["h2"]["vmess"]["Echo"])))
        for binary in (original, args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                run(original, binary, (default, mapped), script, tls_echo, tcp, udp)
                if binary != original:
                    run(binary, original, (default, mapped), script, tls_echo, tcp, udp)
                    run(binary, binary, (default, mapped), script, tls_echo, tcp, udp)
                if args.front_door and binary == str(Path(args.front_door).resolve()):
                    run(binary, original, (default, mapped), script, tls_echo, tcp, udp, fingerprint="chrome")


if __name__ == "__main__":
    main()
