#!/usr/bin/env python3
"""Exercise a named Trojan sing-mux inbound from the reference mihomo client."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


CASES = Path(__file__).resolve().parent
grpc = runpy.run_path(str(CASES / "proxy-grpc-parity.py"))
h2 = grpc["h2"]
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
LOOPBACK, daemon, free_ports, read, request, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "request", "serving", "target")
)


class EofEcho(socketserver.BaseRequestHandler):
    def handle(self):
        payload = bytearray()
        while data := self.request.recv(8192):
            payload.extend(data)
        self.request.sendall(payload)


def verify_half_close(mixed, destination):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + target(LOOPBACK, destination))
        assert read(stream, 10).startswith(b"\x05\x00")
        payload = b"echo after end of request"
        stream.sendall(payload)
        stream.shutdown(socket.SHUT_WR)
        assert read(stream, len(payload)) == payload
        assert stream.recv(1) == b""


def exercise(original, server, protocol, tcp, udp, eof, identity):
    ctl, mixed, client_ctl, client_mixed, plain, padded = free_ports(6)
    listeners, proxies = [], []
    for name, port in (("Plain", plain), ("Padded", padded)):
        padding = port == padded
        listeners.append({
            "type": "trojan", "name": name, "listen": LOOPBACK, "port": port,
            "certificate": "server.pem", "private-key": "server.key",
            "users": [{"username": "mux", "password": "local"}], "mux-option": {"padding": padding},
        })
        proxy = {
            "type": "trojan", "name": name, "server": LOOPBACK, "port": port,
            "password": "local", "skip-cert-verify": True,
            "smux": {"enabled": True, "protocol": protocol, "max-connections": 1, "padding": padding},
        }
        if padding:
            listeners[-1]["ws-path"] = "/sing-mux"
            proxy.update({"network": "ws", "ws-opts": {"path": "/sing-mux"}})
        proxies.append(proxy)
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
rules: ["IN-USER,mux,DIRECT", "MATCH,REJECT"]
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
find-process-mode: off
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Route, type: select, proxies: [Plain, Padded]}}]
rules: ["MATCH,Route"]
"""
    cert, key = identity
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-mux-client-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, config, ctl, mixed, fixtures, env=env))
        stack.enter_context(daemon(original, client_config, client_ctl, client_mixed))
        for name in ("Plain", "Padded"):
            assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            with grpc["tunnel"](client_mixed, tcp, b"first stream") as first, \
                    grpc["tunnel"](client_mixed, tcp, b"second stream"):
                status, _, data = request(ctl, "GET", "/connections")
                assert status == 200, data
                flows = [row for row in data["connections"] if row["metadata"]["inboundName"] == name]
                assert len(flows) == 2 and len({row["metadata"]["sourcePort"] for row in flows}) == 1, flows
                assert all(row["metadata"]["inboundUser"] == "mux" and row["chains"] == ["DIRECT"] for row in flows)
                assert all((row["metadata"]["inboundIP"], row["metadata"]["inboundPort"]) == ("", "0")
                           for row in flows), flows
                h2["tcp_roundtrip"](client_mixed, tcp)
                h2["shared"]["udp_roundtrip"](client_ctl, client_mixed, udp)
                _, _, data = request(ctl, "GET", "/connections")
                flows = [row for row in data["connections"] if row["metadata"]["inboundName"] == name
                         and row["metadata"]["network"] == "udp"]
                assert len(flows) == 1, flows
                assert (flows[0]["metadata"]["inboundIP"], flows[0]["metadata"]["inboundPort"]) == ("", "0"), flows
                verify_half_close(client_mixed, eof)
                first.sendall(b"first remains usable")
                assert read(first, 20) == b"first remains usable"
        assert not fallback.exists() or not fallback.read_bytes(), server
    print(f"{server}: {protocol} TCP, UDP, one shared session and half-close passed over TLS and padded WebSocket",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert = trojan["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), h2["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), h2["vmess"]["Echo"])))
        eof = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), EofEcho)))
        for binary in (original, args.build, args.front_door):
            if binary:
                exercise(original, str(Path(binary).resolve()), "h2mux", tcp, udp, eof, identity)


if __name__ == "__main__":
    main()
