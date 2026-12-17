#!/usr/bin/env python3
"""Compare named Shadowsocks listeners with the pinned mihomo client and server."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


cases = Path(__file__).resolve().parent
tunnel = runpy.run_path(str(cases / "tunnel-inbound-parity.py"))
socks = tunnel["socks"]
LOOPBACK = tunnel["LOOPBACK"]
daemon, free_ports, request, serving, target, exchange, start_client = (
    socks[name] for name in ("daemon", "free_ports", "request", "serving", "target", "exchange", "start_client")
)
proxy_client = socks["controller"]["proxy_client"]
CIPHERS = (
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-ccm", "aes-192-ccm",
    "aes-256-ccm", "chacha8-ietf-poly1305", "chacha20-ietf-poly1305",
    "xchacha8-ietf-poly1305", "xchacha20-ietf-poly1305", "none",
)


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(16384):
            self.request.sendall(data)


def tcp_echo(client, payload):
    client.sendall(payload)
    assert socks["read"](client, len(payload)) == payload


def select(ctl, name):
    assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204


def session(ctl, name, network, user, chain, rule, *, inbound_port=None, counters=None, **extra):
    for _ in range(100):
        status, _, snapshot = request(ctl, "GET", "/connections")
        assert status == 200, snapshot
        for conn in snapshot["connections"] or []:
            meta = conn["metadata"]
            matches_port = inbound_port is None or meta["inboundPort"] == str(inbound_port)
            if matches_port and (meta["inboundName"], meta["network"], meta["inboundUser"]) == (name, network, user):
                assert meta["type"] == "ShadowSocks", meta
                assert all(meta[key] == value for key, value in extra.items()), meta
                assert (conn["chains"], conn["rule"]) == ([chain], rule), conn
                if counters is not None and (conn["upload"], conn["download"]) != counters:
                    continue
                return conn
        time.sleep(0.01)
    raise AssertionError((name, network, user, snapshot))


def denied_tcp(mixed, endpoint):
    with proxy_client(mixed, endpoint, "socks5") as client:
        try:
            client.sendall(b"unrecognized credentials")
            assert not client.recv(1), "unauthenticated TCP request reached the echo server"
        except ConnectionResetError:
            pass


def pinned_udp(server_ctl, client_ctl, mixed, ports, wire, destination):
    with ExitStack() as stack:
        alice = start_client(stack)
        bob = start_client(stack)
        header = b"\0\0\0" + destination
        alice_upstream = None
        for node, client, port, payload in (
            ("wire-alice", alice, ports[0], b"first"),
            ("wire-bob", bob, ports[1], b"still alice"),
        ):
            select(client_ctl, node)
            client.sendto(header + payload, (LOOPBACK, mixed))
            packet, upstream = wire.recvfrom(65535)
            if alice_upstream is None:
                alice_upstream = upstream
            wire.sendto(packet, (LOOPBACK, port))
            reply, peer = wire.recvfrom(65535)
            assert peer == (LOOPBACK, ports[0]), peer
            wire.sendto(reply, alice_upstream)
            data, peer = alice.recvfrom(65535)
            assert peer == (LOOPBACK, mixed) and data.startswith(header), (peer, data)
            assert data[len(header) + 2:] == payload, data
        session(server_ctl, "Multi", "udp", "alice", "Allowed", "InUser",
                inbound_port=ports[0], sourcePort=str(wire.getsockname()[1]))


def exercise(binary, original, tcp, udp):
    server_ctl, server_mixed, client_ctl, client_mixed, multi, other, tcp_only, conflict, multi_none, *ports = (
        free_ports(9 + len(CIPHERS))
    )
    base = {"type": "shadowsocks", "listen": LOOPBACK}
    listeners = []
    nodes = []

    def proxy(name, port, cipher, password, **extra):
        nodes.append({"name": name, "type": "ss", "server": LOOPBACK, "port": port,
                      "cipher": cipher, "password": password, "udp": True} | extra)

    for index, (cipher, port) in enumerate(zip(CIPHERS, ports, strict=True)):
        name = f"ss-{index}"
        listeners.append(base | {"name": name, "port": port, "cipher": cipher,
                                 "password": "fixture", "proxy": "Forced"})
        proxy(name, port, cipher, "fixture")

    multi_listener = base | {"name": "Multi", "port": f"{multi}/{other}", "cipher": "aes-128-gcm", "udp": True,
                             "users": {"alice": "alpha", "Bob_2": "beta"}, "rule": "known"}
    listeners += [
        multi_listener,
        base | {"name": "TcpOnly", "port": tcp_only, "cipher": "aes-128-gcm", "password": "only", "udp": False},
        multi_listener | {"name": "Conflict", "port": conflict, "password": "both"},
        multi_listener | {"name": "MultiNone", "port": multi_none, "cipher": "none"},
    ]
    for name, password in (("alice", "alpha"), ("bob", "beta"), ("wrong", "unknown"), ("fresh", "changed")):
        proxy(name, multi, "aes-128-gcm", password)
    proxy("uot", multi, "aes-128-gcm", "alpha", **{"udp-over-tcp": True, "udp-over-tcp-version": 2})
    proxy("tcp-only", tcp_only, "aes-128-gcm", "only")

    def body(entries):
        return f"""mixed-port: {server_mixed}
mode: rule
log-level: warning
find-process-mode: off
authentication: ["global:secret"]
lan-disallowed-ips: ["127.0.0.1/32"]
proxies: [{{name: Forced, type: direct}}, {{name: Allowed, type: direct}}]
sub-rules:
  known: ["IN-USER,alice,Allowed", "IN-USER,Bob_2,Allowed", "MATCH,REJECT"]
rules: ["IN-NAME,TcpOnly,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(entries)}
"""

    def client_config():
        return f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(nodes)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([node["name"] for node in nodes])}}}]
rules: ["MATCH,Choose"]
"""
    with (tempfile.TemporaryDirectory(prefix="mahoro-shadowsocks-inbound-") as directory,
          ExitStack() as sockets):
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        wire = start_client(sockets)
        proxy("wire-alice", wire.getsockname()[1], "aes-128-gcm", "alpha")
        proxy("wire-bob", wire.getsockname()[1], "aes-128-gcm", "beta")
        with (daemon(binary, body(listeners), server_ctl, server_mixed, env=env) as home,
              daemon(original, client_config(), client_ctl, client_mixed)):
            check_config = tunnel["check_config"]
            check_config(binary, home, body(listeners), env=env)
            bad = base | {"name": "Invalid", "port": multi, "cipher": "none"}
            check_config(binary, home, body([bad]), "listener 0: shadowsocks: missing password", env=env)
            check_config(binary, home, body([bad | {"users": []}]),
                         "listener 0: 'users' expected a map, got 'slice'", env=env)
            tunnel["closed"](conflict)
            tunnel["closed"](multi_none)

            first, second = (target(LOOPBACK, port) for port in udp)
            for index, (cipher, port) in enumerate(zip(CIPHERS, ports, strict=True)):
                name = f"ss-{index}"
                select(client_ctl, name)
                with proxy_client(client_mixed, tcp, "socks5") as client, ExitStack() as stack:
                    tcp_echo(client, b"TCP" * 8192)
                    session(server_ctl, name, "tcp", "", "Forced", "", inbound_port=port, specialProxy="Forced")
                    client_udp = start_client(stack)
                    source = exchange(client_udp, client_mixed, first, b"UDP")
                    assert exchange(client_udp, client_mixed, second, b"") == source
                    entry = session(server_ctl, name, "udp", "", "Forced", "", inbound_port=port)
                    assert (entry["upload"], entry["download"]) == (3, 7), entry
                print(f"{binary}: {cipher} TCP and UDP passed", flush=True)

            pinned_udp(server_ctl, client_ctl, client_mixed, (multi, other), wire, first)
            with ExitStack() as stack:
                for node, user in (("alice", "alice"), ("bob", "Bob_2")):
                    select(client_ctl, node)
                    client = stack.enter_context(proxy_client(client_mixed, tcp, "socks5"))
                    tcp_echo(client, user.encode())
                    session(server_ctl, "Multi", "tcp", user, "Allowed", "InUser",
                            inbound_port=multi, specialRules="known")
                    client_udp = start_client(stack)
                    exchange(client_udp, client_mixed, first, user.encode())
                    session(server_ctl, "Multi", "udp", user, "Allowed", "InUser", inbound_port=multi)
                    if node == "alice":
                        retained = client

                select(client_ctl, "uot")
                exchange(start_client(stack), client_mixed, second, b"UDP over TCP")
                select(client_ctl, "wrong")
                denied_tcp(client_mixed, tcp)
                socks["no_reply"](start_client(stack, seconds=0.25), client_mixed, b"\0\0\0" + first + b"bad")

                select(client_ctl, "tcp-only")
                with proxy_client(client_mixed, tcp, "socks5") as client:
                    tcp_echo(client, b"UDP explicitly disabled")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unused:
                    unused.bind((LOOPBACK, tcp_only))

                changed = [entry if entry is not multi_listener else entry | {"users": {"alice": "changed"}}
                           for entry in listeners]
                assert request(server_ctl, "PUT", "/configs", {"payload": body(changed)})[0] == 204
                tcp_echo(retained, b"existing stream")
                for node in ("alice", "bob"):
                    select(client_ctl, node)
                    denied_tcp(client_mixed, tcp)
                select(client_ctl, "fresh")
                with proxy_client(client_mixed, tcp, "socks5") as client:
                    tcp_echo(client, b"new password")
                exchange(start_client(stack), client_mixed, first, b"new UDP password")
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: named users, routing, UDP-over-TCP, authentication and reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)
        stack.enter_context(serving(tcp))
        udp = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
               for _ in range(2)]
        for binary in (original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), original, tcp.server_address[1],
                         udp)


if __name__ == "__main__":
    main()
