#!/usr/bin/env python3
"""Compare one named VLESS port serving XHTTP, WebSocket and Gun."""

import argparse
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
xhttp = runpy.run_path(str(CASES / "vless-restls-xhttp-parity.py"))
wire = xhttp["wire"]
ws = runpy.run_path(str(CASES / "trojan-websocket-inbound-parity.py"))
vless = runpy.run_path(str(CASES / "vless-inbound-parity.py"))
LOOPBACK, UUID, daemon, free_ports, proxy_client, request, serving = (
    wire[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "proxy_client", "request", "serving")
)
XHTTP_PATH = "/tunnel"
HOST = "shared.fixture"
GRPC = "/gun/Tun"


def dial(port, identity, *alpn):
    io = socket.create_connection((LOOPBACK, port), timeout=5)
    if not identity:
        return io
    tls = ssl.create_default_context(cafile=str(identity[0]))
    tls.set_alpn_protocols(list(alpn))
    return tls.wrap_socket(io, server_hostname="localhost")


def settings(port, tls, websocket, grpc_service):
    config = {
        "type": "vless", "name": "Shared", "listen": LOOPBACK, "port": port,
        "users": [{"username": "verified", "uuid": UUID}],
        "xhttp-config": {"path": XHTTP_PATH, "host": HOST, "mode": "auto"},
    }
    if tls:
        config.update({"certificate": "server.pem", "private-key": "server.key"})
    else:
        config["allow-insecure"] = True
    if websocket:
        config["ws-path"] = "GET /"
    if grpc_service:
        config["grpc-service-name"] = grpc_service
    return config


def clients(port, tls, websocket, grpc_service):
    base = {"type": "vless", "server": LOOPBACK, "port": port, "uuid": UUID, "udp": True}
    if tls:
        base.update({"tls": True, "servername": "localhost", "skip-cert-verify": True})
    nodes = [base | {"name": name, "network": "xhttp", "alpn": [version],
                     "xhttp-opts": {"host": HOST, "path": XHTTP_PATH, "mode": mode}}
             for name, version, mode in (("xhttp-h1", "http/1.1", "packet-up"), ("xhttp-h2", "h2", "stream-one"))]
    if websocket:
        nodes.extend(base | {"name": name, "network": "ws", "ws-opts": {"path": "/socket",
                      "v2ray-http-upgrade": upgrade}} for name, upgrade in (("ws", False), ("upgrade", True)))
    if grpc_service:
        nodes.append(base | {"name": "grpc", "network": "grpc", "grpc-opts": {"grpc-service-name": grpc_service}})
    return nodes


def exercise_clients(client, listener, port, tls, websocket, grpc_service, target, echo):
    ctl, mixed = free_ports(2)
    nodes = clients(port, tls, websocket, grpc_service)
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
              "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]}],
              "rules": ["MATCH,Route"]}
    with tempfile.TemporaryDirectory(prefix="mahoro-shared-vless-client-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(client, json.dumps(config), ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for node in nodes:
                assert request(ctl, "PUT", "/proxies/Route", {"name": node["name"]})[0] == 204
                with proxy_client(mixed, target, "socks5") as stream:
                    stream.sendall(wire["MESSAGE"])
                    assert wire["tls"]["mux"]["read"](stream, len(wire["MESSAGE"])) == wire["MESSAGE"]
                with ExitStack() as stack:
                    udp = wire["udp"]
                    sock = udp["start_client"](stack, seconds=5)
                    udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"verified shared VLESS UDP")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{client} -> {listener}: {'TLS' if tls else 'cleartext'} {websocket=} {grpc_service=} "
          f"passed authenticated TCP and UDP on {len(nodes)} carriers", flush=True)


def http1_response(stream, method, path, host, content="text/plain"):
    stream.sendall(f"{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content}\r\n\r\n".encode())
    response = http.client.HTTPResponse(stream, method=method)
    response.begin()
    return response.status, response.read()


def h2_response(executable, port, path, secure, method, content="text/plain"):
    args = ws["grpc"]["arguments"](executable, port, path, secure, "")
    return json.loads(subprocess.check_output(args + ["-method", method, "-content", content], timeout=5))


def check_routes(executable, port, identity, websocket, grpc_service, target):
    if identity:
        with dial(port, identity, "h2", "http/1.1") as stream:
            expected = "http/1.1" if grpc_service and not websocket else "h2"
            assert stream.selected_alpn_protocol() == expected, (websocket, grpc_service, expected)
    with dial(port, identity, "http/1.1") as stream:
        assert http1_response(stream, "GET", f"{XHTTP_PATH}/", "wrong.fixture") == (404, b"404 page not found\n")
        assert http1_response(stream, "OPTIONS", f"{XHTTP_PATH}%2F", HOST) == (200, b"")
        if grpc_service:
            assert http1_response(stream, "POST", grpc_service, HOST, "application/grpc+proto") == (200, b"")
            status, _ = http1_response(stream, "POST", grpc_service, HOST)
            assert status == (405 if websocket else 404), status
        if websocket:
            # A normal HTTP request and a framed upgrade can share the same HTTP/1.1 connection.
            header = vless["request_header"](UUID, vless["TCP"], vless["address"](LOOPBACK, target))
            first, last = header[:8], header[8:]
            ws["upgrade"](stream, "/socket", framed=True, protocol=None, early=first,
                          prior=ws["frame"](last + b"shared WebSocket"))
            payload = vless["Reply"](ws["WebSocket"](stream))
            assert ws["read"](payload, len(b"shared WebSocket")) == b"shared WebSocket"
    for path, status, body in (
        (f"{XHTTP_PATH}/", 404, "404 page not found\n"),  # The probe sends a different Host.
        (XHTTP_PATH, 200 if websocket else 404,
         "invalid connection, maybe HTTP/2\n" if websocket else "404 page not found\n"),
    ):
        response = h2_response(executable, port, path, bool(identity), "GET")
        assert (response["status"], response["body"]) == (status, body), (path, response)
    if grpc_service:
        response = h2_response(executable, port, grpc_service, bool(identity), "POST", "application/grpc+proto")
        assert (response["status"], response["content"], response["body"]) == (200, "application/grpc", ""), response


def verify(executable, client, listener, identity, target, echo):
    pairs = [(tls, websocket, grpc_service) for tls in (False, True)
             for websocket, grpc_service in ((True, ""), (False, GRPC), (True, GRPC))]
    ctl, mixed, overlap, *ports = free_ports(len(pairs) + 3)
    listeners = [settings(port, *pair) | {"name": f"Shared-{port}"}
                 for port, pair in zip(ports, pairs, strict=True)]
    overlapping_path = f"{XHTTP_PATH}/overlap"
    listeners.append(settings(overlap, False, True, overlapping_path) | {"name": "Overlap"})
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
              "rules": ["IN-USER,verified,DIRECT", "MATCH,REJECT"]}
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-shared-vless-listener-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(listener, json.dumps(config), ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            for port, (tls, websocket, grpc_service) in zip(ports, pairs, strict=True):
                exercise_clients(client, listener, port, tls, websocket, grpc_service, target, echo)
                check_routes(executable, port, identity if tls else None, websocket, grpc_service, target)
            with dial(overlap, None) as stream:
                assert http1_response(stream, "POST", overlapping_path, HOST, "application/grpc")[0] == 400
            response = h2_response(executable, overlap, overlapping_path, False, "POST", "application/grpc")
            assert response["status"] == 404, response  # Host rejection stays in XHTTP.
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{listener}: protocol routing, ALPN, path precedence and connection upgrade passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    with ExitStack() as stack:
        executable = xhttp["go_fixture"](stack, "trojan-grpc-probe")
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        for listener in (original, *candidates):
            verify(executable, original, listener, identity, target, echo)


if __name__ == "__main__":
    main()
