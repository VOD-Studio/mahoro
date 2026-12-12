#!/usr/bin/env python3
"""Verify client certificates on a shared named VLESS TLS port."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile

CASES = Path(__file__).resolve().parent
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
mtls = runpy.run_path(str(CASES / "controller-mtls-parity.py"))
LOOPBACK, HOST, GRPC, XHTTP_PATH, daemon, free_ports, request, proxy_client, serving = (
    shared[name] for name in (
        "LOOPBACK", "HOST", "GRPC", "XHTTP_PATH", "daemon", "free_ports", "request", "proxy_client", "serving",
    )
)


def options(port, server_certificate, identity, version):
    ctx = ssl.create_default_context(cafile=str(server_certificate))
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.minimum_version = ctx.maximum_version = version
    if identity:
        ctx.load_cert_chain(*identity)
    try:
        with socket.create_connection((LOOPBACK, port), timeout=5) as io, ctx.wrap_socket(io, server_hostname="localhost") as tls:
            assert tls.selected_alpn_protocol() == "http/1.1"
            return shared["http1_response"](tls, "OPTIONS", XHTTP_PATH + "/", HOST) == (200, b"")
    except (ssl.SSLError, ConnectionError):
        return False


def verify(binary, client, identity, ca, trusted, foreign, destination, udp_target):
    control, mixed, port, optional, client_ctl, client_mixed = free_ports(6)
    server_cert, server_key = identity
    implicit = shared["settings"](port, True, True, GRPC) | {
        "name": "Required", "client-auth-cert": "ca.pem",
    }
    optional_config = implicit | {
        "name": "Optional", "port": optional, "client-auth-cert": ca.read_text(), "client-auth-type": "verify-if-given",
    }
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
              "listeners": [implicit, optional_config], "rules": ["IN-USER,verified,DIRECT", "MATCH,REJECT"]}
    files = {"server.pem": server_cert.read_bytes(), "server.key": server_key.read_bytes(), "ca.pem": ca.read_bytes()}
    cert, key = (path.read_text() for path in trusted)
    nodes = [node | {"certificate": cert, "private-key": key} for node in shared["clients"](port, True, True, GRPC)]
    outbound = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
                "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]}],
                "rules": ["MATCH,Route"]}
    wire = shared["wire"]
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-mtls-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), control, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        stack.enter_context(daemon(client, json.dumps(outbound), client_ctl, client_mixed))
        assert request(client_ctl, "PUT", "/configs", {"payload": json.dumps(outbound)})[0] == 204
        for ingress, expected in ((port, (False, True, False)), (optional, (True, True, False))):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                actual = tuple(options(ingress, server_cert, cert, version) for cert in (None, trusted, foreign))
                assert actual == expected, (binary, ingress, version, actual, expected)
        read = shared["vless"]["read"]
        udp = wire["udp"]
        for node in nodes:
            assert request(client_ctl, "PUT", "/proxies/Route", {"name": node["name"]})[0] == 204
            with proxy_client(client_mixed, destination, "socks5") as stream:
                stream.sendall(wire["MESSAGE"])
                assert read(stream, len(wire["MESSAGE"])) == wire["MESSAGE"], node["name"]
            with ExitStack() as sockets:
                datagrams = udp["start_client"](sockets, seconds=5)
                udp["exchange"](datagrams, client_mixed, udp["target"](LOOPBACK, udp_target), b"CA-only VLESS UDP")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: 12 mTLS checks and 10 authenticated shared VLESS TCP/UDP flows passed", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [original, *[str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]]
    with ExitStack() as stack:
        path = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vless-mtls-fixtures-"))
        ca, trusted, foreign = mtls["credentials"](Path(path))
        identity = stack.enter_context(mtls["provider"]["loopback_certificate"]("localhost"))
        wire = shared["wire"]
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        for binary in binaries:
            verify(binary, original, identity, ca, trusted, foreign, tcp, udp)


if __name__ == "__main__":
    main()
