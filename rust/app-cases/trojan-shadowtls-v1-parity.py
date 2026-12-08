#!/usr/bin/env python3
"""Exercise a ShadowTLS v1 Trojan listener with the reference mihomo client."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import struct
import tempfile


CASES = Path(__file__).resolve().parent
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
grpc = runpy.run_path(str(CASES / "proxy-grpc-parity.py"))
h2 = grpc["h2"]
LOOPBACK, connect, daemon, free_ports, read, request, serving, target = (
    trojan[name] for name in ("LOOPBACK", "connect", "daemon", "free_ports", "read", "request", "serving", "target")
)
PASSWORD = "shadow-trojan"


class HandshakeServer(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as stream:
            version = stream.version()
            authenticated = bool(stream.getpeercert(binary_form=True))
            closed = stream.recv(1) == b""
            self.server.handshakes.put((version, closed, authenticated))


def record(kind, payload):
    return struct.pack("!BHH", kind, 0x0303, len(payload)) + payload


CLIENT_RECORDS = record(22, b"client hello") + record(20, b"\x01") + record(22, b"finished")
SERVER_RECORDS = record(22, b"server hello") + record(20, b"\x01") + record(20, b"\x01")


class ScriptedServer(socketserver.BaseRequestHandler):
    def handle(self):
        assert read(self.request, len(CLIENT_RECORDS)) == CLIENT_RECORDS
        self.request.sendall(SERVER_RECORDS)
        assert self.request.recv(1) == b""


def verify_pipeline(port, tcp):
    with connect(port) as stream:
        # Separate part of a TLS header, then put Trojan's first bytes after the
        # final handshake record in the same write.
        stream.sendall(CLIENT_RECORDS[:3])
        header = hashlib.sha224(PASSWORD.encode()).hexdigest().encode()
        stream.sendall(CLIENT_RECORDS[3:] + header + b"\r\n\x01" + target(LOOPBACK, tcp) + b"\r\npipeline")
        assert read(stream, len(SERVER_RECORDS)) == SERVER_RECORDS
        assert read(stream, 8) == b"pipeline"


def exercise(client, server, cover, mutual, client_identity, scripted, tcp, udp):
    carriers = ("TCP", "WebSocket", "HTTPUpgrade", "gRPC", "Mutual", "MutualPEM")
    ctl, mixed, client_ctl, client_mixed, pipeline, missing, conflict, *ports = free_ports(7 + len(carriers))
    listeners, proxies = [], []
    cert, key = cover.identity
    client_cert, client_key = client_identity
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    for name, port in zip(carriers, ports, strict=True):
        handshake = mutual if name in ("Mutual", "MutualPEM") else cover
        layer = {"enable": True, "version": 1, "handshake": {"dest": f"{LOOPBACK}:{handshake.server_address[1]}"}}
        if name != "gRPC":
            layer["handshake"]["proxy"] = "Handshake"
        listener = {
            "type": "trojan", "name": name, "listen": LOOPBACK, "port": port,
            "shadow-tls": layer, "users": [{"username": "local", "password": PASSWORD}],
        }
        proxy = {
            "type": "trojan", "name": name, "server": LOOPBACK, "port": port, "password": PASSWORD,
            "sni": "localhost", "skip-cert-verify": True, "udp": True, "shadow-tls-opts": {"version": 1},
        }
        if name in ("WebSocket", "HTTPUpgrade"):
            listener["ws-path"] = "/bridge"
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/bridge", "v2ray-http-upgrade": name == "HTTPUpgrade"}
        elif name == "gRPC":
            listener["grpc-service-name"] = "Bridge"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Bridge"}
        elif name in ("Mutual", "MutualPEM"):
            proxy.update({"skip-cert-verify": False, "name-cert-verify": "localhost", "fingerprint": pin})
            proxy["certificate"] = "client.pem" if name == "Mutual" else client_cert.read_text()
            proxy["private-key"] = "client.key" if name == "Mutual" else client_key.read_text()
        listeners.append(listener)
        proxies.append(proxy)
    listeners.extend((
        listeners[0] | {
            "name": "Pipeline", "port": pipeline,
            "shadow-tls": {"enable": True, "version": 1, "handshake": {"dest": f"{LOOPBACK}:{scripted}", "proxy": "Handshake"}},
        },
        listeners[0] | {"name": "Missing", "port": missing, "shadow-tls": {"enable": True, "version": 1}},
        listeners[0] | {"name": "Conflict", "port": conflict, "certificate": "server.pem", "private-key": "server.key"},
    ))
    rules = [f"IN-NAME,{name},DIRECT" for name in (*carriers, "Pipeline")]
    # Use ordinary rules for the gRPC handshake and an explicitly selected proxy for other carriers.
    rules.extend((f"DST-PORT,{cover.server_address[1]},Handshake", "MATCH,REJECT"))
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies: [{{name: Handshake, type: direct}}]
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
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    client_fixtures = {"client.pem": client_cert.read_bytes(), "client.key": client_key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, config, ctl, mixed, fixtures, env=env))
        stack.enter_context(daemon(client, client_config, client_ctl, client_mixed, client_fixtures, env=env))
        for name in carriers:
            assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            with grpc["tunnel"](client_mixed, tcp, b"shadow handshake") as stream:
                _, _, body = request(ctl, "GET", "/connections")
                rows = [row for row in body["connections"] if row["metadata"]["inboundName"] == name]
                assert len(rows) == 1 and rows[0]["metadata"]["inboundUser"] == "local", body
                stream.sendall(b"after handshake")
                assert read(stream, 15) == b"after handshake"
            h2["shared"]["udp_roundtrip"](client_ctl, client_mixed, udp)
            count = 1 if name == "gRPC" else 2
            authenticated = name in ("Mutual", "MutualPEM")
            handshake = mutual if authenticated else cover
            for _ in range(count):
                completed = handshake.handshakes.get(timeout=5)
                assert completed == ("TLSv1.2", True, authenticated), (client, server, name, completed)
        verify_pipeline(pipeline, tcp)
        trojan["tunnel"]["closed"](missing)
        trojan["tunnel"]["closed"](conflict)
        assert not fallback.exists() or not fallback.read_bytes(), (client, server)
    print(f"{client} -> {server}: ShadowTLS v1 TCP, WebSocket, HTTPUpgrade, gRPC, UDP, mTLS and pipelined records passed",
          flush=True)


def handshake_server(stack, identity, ca=None, *, handler=HandshakeServer):
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), handler)
    server.identity = identity
    server.handshakes = queue.Queue()
    server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.context.minimum_version = ssl.TLSVersion.TLSv1_2
    server.context.maximum_version = ssl.TLSVersion.TLSv1_3
    server.context.load_cert_chain(*identity)
    server.context.set_alpn_protocols(["h2", "http/1.1"])
    if ca is not None:
        server.context.load_verify_locations(cafile=str(ca))
        server.context.verify_mode = ssl.CERT_REQUIRED
    stack.enter_context(serving(server))
    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        identity = stack.enter_context(trojan["mtls"]["provider"]["loopback_certificate"]("localhost"))
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-ca-")))
        ca, client_identity, _ = trojan["mtls"]["credentials"](home)
        cover = handshake_server(stack, identity)
        mutual = handshake_server(stack, identity, ca)
        scripted = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), ScriptedServer)))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), h2["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), h2["vmess"]["Echo"])))
        for binary in (original,) if args.reference_only else (original, args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                exercise(original, binary, cover, mutual, client_identity, scripted, tcp, udp)
                if binary != original:
                    exercise(binary, original, cover, mutual, client_identity, scripted, tcp, udp)


if __name__ == "__main__":
    main()
