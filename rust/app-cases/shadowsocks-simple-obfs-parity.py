#!/usr/bin/env python3
"""Verify simple-obfs HTTP and TLS with live mihomo Shadowsocks peers."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


cases = Path(__file__).resolve().parent
tcp = runpy.run_path(str(cases / "shadowsocks-tcp-parity.py"))
udp = tcp["udp"]
socks = tcp["socks"]
named = runpy.run_path(str(cases / "shadowsocks-inbound-parity.py"))
daemon, free_ports, request, serving, proxy_client, read = (
    tcp[name] for name in ("daemon", "free_ports", "request", "serving", "proxy_client", "read")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
METHODS = (
    ("aes-128-gcm", "classic"),
    ("aes-128-cfb", "stream"),
    ("2022-blake3-aes-128-gcm", udp["PSK16"]),
    udp["PLAIN"],
)


def verify(server_binary, client_binary, tcp_target, udp_targets):
    configs = [(mode, method, password)
               for mode in ("http", "tls") for method, password in METHODS]
    ctl, mixed, client_ctl, client_mixed, *ports = free_ports(4 + len(configs))
    nodes = []
    listeners = []
    for index, ((mode, method, password), port) in enumerate(zip(configs, ports, strict=True)):
        name = f"{mode}-{index}"
        listeners.append({"name": name, "type": "shadowsocks", "listen": LOOPBACK, "port": port,
                          "cipher": method, "password": password or "unused", "proxy": "Relay",
                          "simple-obfs": {"enable": True, "mode": mode}})
        node = {"name": name, "type": "ss", "server": LOOPBACK, "port": port,
                "cipher": method, "password": password, "udp": True,
                "plugin": "obfs", "plugin-opts": {"mode": mode}}
        if index % 2:
            node["plugin-opts"]["host"] = "obfs-fixture.test"
        nodes.append(node)
        nodes.extend(node | {"name": f"{name}-uot-{version}", "udp-over-tcp": True,
                             "udp-over-tcp-version": version} for version in (1, 2))
    server = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
proxies: [{{name: Relay, type: direct}}]
rules: ["MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""

    names = [node["name"] for node in nodes]
    client = f"""mixed-port: {client_mixed}
mode: rule
find-process-mode: off
log-level: warning
proxies: {json.dumps(nodes)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]
rules: ["MATCH,Choose"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-simple-obfs-") as directory:
        fallback = Path(directory, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server_binary, server, ctl, mixed, env=env),
              daemon(client_binary, client, client_ctl, client_mixed, env=env)):
            for index, ((mode, method, _), port) in enumerate(zip(configs, ports, strict=True)):
                name = f"{mode}-{index}"
                named["select"](client_ctl, name)
                with proxy_client(client_mixed, tcp_target, "socks5") as stream:
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                for route in (name, f"{name}-uot-1", f"{name}-uot-2"):
                    named["select"](client_ctl, route)
                    with ExitStack() as sessions:
                        datagram = socks["start_client"](sessions)
                        first, other = udp_targets
                        source = socks["exchange"](datagram, client_mixed, first, b"packet")
                        assert socks["exchange"](datagram, client_mixed, other, b"") == source
                    named["session"](ctl, name, "udp", "", "Relay", "", inbound_port=port)
                print(f"{server_binary} via {client_binary}: {mode} {method} TCP, UDP and UoT passed", flush=True)

            for header in (
                b"POST / HTTP/1.1\r\nHost: obfs-fixture.test\r\nConnection: Upgrade\r\n\r\n",
                b"GET / HTTP/1.1\r\nHost: obfs-fixture.test\r\nConnection: upgrade\r\n\r\n",
            ):
                with socket.create_connection((LOOPBACK, ports[0]), timeout=2) as stream:
                    stream.sendall(header)
                    try:
                        assert not stream.recv(1)
                    except ConnectionResetError:
                        pass
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        endpoint = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
        udp_targets = [
            socks["target"](LOOPBACK, stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"]))))
            for _ in range(2)
        ]
        verify(original, original, endpoint, udp_targets)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(binary, original, endpoint, udp_targets)
                verify(original, binary, endpoint, udp_targets)


if __name__ == "__main__":
    main()
