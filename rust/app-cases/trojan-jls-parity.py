#!/usr/bin/env python3
"""Compare Trojan outbounds and named listeners over JLS with pinned mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
snell = runpy.run_path(str(CASES / "snell-jls-parity.py"))
restls = runpy.run_path(str(CASES / "trojan-restls-parity.py"))
trojan = restls["trojan"]
LOOPBACK, GREETING, PAYLOAD, daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    snell[name] for name in (
        "LOOPBACK", "GREETING", "PAYLOAD", "daemon", "free_ports", "proxy_client", "read",
        "request", "serving", "snapshot",
    )
)
udp = snell["udp"]
RATE = snell["FALLBACK_RATE"]
INNER = "loopback-trojan-password"
OUTER = {"username": "outside", "password": "loopback-jls-password"}
CARRIERS = (("TCP", "tcp"), ("WebSocket", "ws"), ("HTTPUpgrade", "httpupgrade"), ("gRPC", "grpc"))


def verify(client, server, cover, tcp_port, udp_port, *, reference_client):
    ctl, mixed, client_ctl, client_mixed, conflict, no_users, *ports = free_ports(6 + len(CARRIERS))
    base = {"type": "trojan", "listen": LOOPBACK,
            "users": [{"username": "inside", "password": INNER}]}
    layer = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}", "sni": "localhost",
             "users": [OUTER], "proxy": "Cover", "rate-limit": RATE}
    listeners, proxies = [], []
    for (name, network), port in zip(CARRIERS, ports, strict=True):
        listener = base | {"name": name, "port": port, "jls-config": layer}
        proxy = {"name": name, "type": "trojan", "server": LOOPBACK, "port": port,
                 "udp": True, "password": INNER, "sni": "localhost", "jls-opts": OUTER}
        if network == "tcp":
            proxy["alpn"] = ["http/1.1"]
            listener["jls-config"] = layer | {"alpn": ["http/1.1"]}
        if network in ("ws", "httpupgrade"):
            listener["ws-path"] = "/trojan"
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/trojan", "v2ray-http-upgrade": network == "httpupgrade"}
        if network == "grpc":
            listener["grpc-service-name"] = "Bridge"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Bridge"}
            if reference_client:
                # The pinned Gun transport reads ALPN from uTLS, whose state type it supports.
                proxy["client-fingerprint"] = "chrome120"
        listeners.append(listener)
        proxies.append(proxy)
    listeners.extend([
        base | {"name": "Conflict", "port": conflict, "jls-config": layer,
                "certificate": "cover.pem", "private-key": "cover.key"},
        base | {"name": "NoUsers", "port": no_users, "jls-config": layer | {"users": []}},
    ])
    proxies.extend([
        proxies[0] | {"name": "WrongOuterPassword", "jls-opts": OUTER | {"password": "wrong"}},
        proxies[0] | {"name": "WrongInnerPassword", "password": "wrong"},
    ])
    server_config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies:
  - {{name: Cover, type: direct}}
  - {{name: Relay, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: Datagram, type: direct}}
rules: ['AND,((IN-USER,inside),(DST-PORT,{tcp_port})),Relay',
        'AND,((IN-USER,inside),(DST-PORT,{udp_port})),Datagram', 'MATCH,REJECT']
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([proxy['name'] for proxy in proxies])}}}]
rules: ['MATCH,Choose']
"""
    cert, key = cover.identity
    fixtures = {"cover.pem": cert.read_bytes(), "cover.key": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-jls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, server_config, ctl, mixed, fixtures, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for name, _ in CARRIERS:
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with ExitStack() as flows:
                    stream = flows.enter_context(proxy_client(client_mixed, tcp_port, "socks5"))
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    sock = udp["start_client"](flows, seconds=5)
                    udp["exchange"](sock, client_mixed, udp["target"](LOOPBACK, udp_port), b"jls trojan udp")
                    ingress = {row["metadata"]["network"]: row for row in snapshot(ctl)["connections"]
                               if row["metadata"]["inboundName"] == name}
                    assert set(ingress) == {"tcp", "udp"}, ingress
                    for protocol, row in ingress.items():
                        assert row["metadata"]["type"] == "Trojan" and row["metadata"]["inboundUser"] == "inside", row
                        assert row["chains"] == ["Relay" if protocol == "tcp" else "Datagram"], row
                print(f"{client} -> {server}: Trojan JLS {name} TCP and UDP passed", flush=True)

            for name in ("WrongInnerPassword", "WrongOuterPassword"):
                cover.client_hello.clear()
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with proxy_client(client_mixed, tcp_port, "socks5") as denied:
                    denied.sendall(b"rejected credentials")
                    trojan["expect_closed"](denied)
                if name == "WrongOuterPassword":
                    assert cover.client_hello.wait(2), "outer authentication error did not route fallback"
            for port in (conflict, no_users):
                trojan["tunnel"]["closed"](port)
            print(f"{server}: Trojan and JLS credentials and listener security validation passed", flush=True)

            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, ports[0]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="localhost") as stream):
                payload = b"ordinary TLS through the JLS listener" * 1536
                start = time.monotonic()
                stream.sendall(payload)
                assert read(stream, len(payload)) == payload
                assert time.monotonic() - start >= 0.65
            print(f"{server}: Trojan JLS TLS fallback and rate limit passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tls = snell["tls"]
        certificate = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        cover = tls["handshake_server"](stack, stack.enter_context(certificate("localhost")), handler=snell["Cover"])
        cover.client_hello = threading.Event()
        cover.context.set_servername_callback(lambda *_: cover.client_hello.set())
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["restls"]["ConnectEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        verify(original, original, cover, tcp, datagram, reference_client=True)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(original, binary, cover, tcp, datagram, reference_client=True)
                verify(binary, original, cover, tcp, datagram, reference_client=False)
        if args.build:
            build = str(Path(args.build).resolve())
            verify(build, build, cover, tcp, datagram, reference_client=False)


if __name__ == "__main__":
    main()
