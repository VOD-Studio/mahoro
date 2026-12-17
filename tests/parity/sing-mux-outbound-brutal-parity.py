#!/usr/bin/env python3
"""Compare outbound TCP Brutal against live mihomo, with a socket-option substitute for acceptance."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from queue import Queue
import runpy
from select import select
import socket
import socketserver
import subprocess
import tempfile
from time import monotonic, sleep


CASES = Path(__file__).resolve().parent
mux = runpy.run_path(str(CASES / "sing-mux-outbound-parity.py"))
LOOPBACK, config, daemon, flows, free_ports, read, request, serving = (
    mux[name] for name in ("LOOPBACK", "config", "daemon", "flows", "free_ports", "read", "request", "serving")
)
PROTOCOLS = ("h2mux", "smux", "yamux")
RATES = {"enabled": True, "up": "3 MBps", "down": "10 Mbps"}


def configuration(mixed, ports, *, client, padding, accepted):
    entries = []
    for protocol, port in zip(PROTOCOLS, ports, strict=True):
        entry = {"name": protocol, "port": port, "password": "local", "udp": True}
        if protocol == "yamux":
            entry["type"] = "trojan"
            if client:
                entry["skip-cert-verify"] = True
            else:
                entry.update({"certificate": "server.pem", "private-key": "server.key",
                              "users": [{"username": "local", "password": "local"}]})
        else:
            entry.update({"type": "ss" if client else "shadowsocks",
                          "cipher": "none" if protocol == "h2mux" else "aes-128-gcm"})
        if client:
            entry.update({"server": LOOPBACK, "smux": {
                "enabled": True, "protocol": protocol, "statistic": True,
                "padding": padding, "max-connections": 2, "min-streams": 1,
                "brutal-opts": {"enabled": True, "down": "2 MBps",
                                "up": "500 KBps" if protocol == "smux" else "2 MBps"},
            }})
        else:
            entry.update({"listen": LOOPBACK, "mux-option": {
                "padding": padding, "brutal": {**RATES, "enabled": accepted},
            }})
        entries.append(entry)
    if client:
        groups = [{"name": "Route", "type": "select", "proxies": PROTOCOLS}]
        return config(mixed, proxies=entries, rules=["MATCH,Route"], **{"proxy-groups": groups})
    return config(mixed, listeners=entries, rules=["MATCH,DIRECT"])


def failed_tunnel(mixed, target):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + mux["helpers"]["target"](LOOPBACK, target))
        try:
            reply = client.recv(10)
            if reply.startswith(b"\x05\x00"):
                client.sendall(b"must not be forwarded")
                assert client.recv(1024) == b""
            else:
                assert not reply or reply[0] == 5, reply
        except ConnectionResetError:
            pass


def wait_for_error(log, previous, expected):
    deadline = monotonic() + 3
    while monotonic() < deadline:
        if log.read_text().count(expected) > previous:
            return
        sleep(0.01)
    raise AssertionError(log.read_text())


class Forwarder(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, upstream):
        self.upstream = upstream
        self.attempts = Queue()
        super().__init__((LOOPBACK, 0), Forward)


class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection((LOOPBACK, self.server.upstream), timeout=5) as peer:
            self.server.attempts.put(None)
            connections = {self.request: peer, peer: self.request}
            try:
                while ready := select(connections, [], [], 5)[0]:
                    for stream in ready:
                        data = stream.recv(65536)
                        if not data:
                            return
                        connections[stream].sendall(data)
            except ConnectionError:
                pass


def exercise(client_binary, server_binary, ports, files, directory, shim, scenario, expected,
             *, rust_client, rust_server):
    client_ctl, mixed, server_ctl, server_mixed, *listeners = free_ports(4 + len(PROTOCOLS))
    tcp, udp, eof = ports
    padding = scenario == "success"
    accepted = scenario != "disabled"
    fallback = directory / "fallback.log"
    client_rates = directory / "client-sockopt.log"
    server_rates = directory / "server-sockopt.log"
    client_rates.unlink(missing_ok=True)
    server_rates.unlink(missing_ok=True)
    server = configuration(server_mixed, listeners, client=False, padding=padding, accepted=accepted)
    client_env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    server_env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    if scenario == "success" and rust_client:
        client_env.update({"LD_PRELOAD": str(shim), "MAHORO_BRUTAL_SOCKOPT_LOG": str(client_rates),
                           "MAHORO_BRUTAL_REJECT_RATE": "500000"})
    if scenario == "success" and rust_server:
        server_env.update({"LD_PRELOAD": str(shim), "MAHORO_BRUTAL_SOCKOPT_LOG": str(server_rates)})
    with ExitStack() as stack:
        stack.enter_context(daemon(server_binary, server, server_ctl, server_mixed, files, env=server_env))
        client_ports = listeners
        if not padding:
            relays = {protocol: Forwarder(port) for protocol, port in zip(PROTOCOLS, listeners, strict=True)}
            client_ports = [stack.enter_context(serving(relay)) for relay in relays.values()]
        client = configuration(mixed, client_ports, client=True, padding=padding, accepted=accepted)
        client_home = stack.enter_context(daemon(client_binary, client, client_ctl, mixed, env=client_env))
        for protocol in PROTOCOLS:
            if scenario == "success":
                mux["verify_case"](client_ctl, mixed, server_ctl, protocol, tcp, udp, eof, [2],
                                   {"max-connections": 2, "statistic": True}, protocol)
            else:
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": protocol})[0] == 204
                log = client_home / "process.log"
                previous = log.read_text().count(expected)
                failed_tunnel(mixed, tcp)
                for _ in range(2):
                    relays[protocol].attempts.get(timeout=3)
                if not rust_client:
                    wait_for_error(log, previous, expected)
                assert not flows(server_ctl), flows(server_ctl)
            print(f"{client_binary} -> {server_binary}: TCP Brutal {protocol} {scenario} passed", flush=True)
    assert not fallback.exists() or not fallback.read_bytes(), (client_binary, server_binary)
    if scenario == "success" and rust_client:
        assert Counter(client_rates.read_text().splitlines()) == {"1250000 20": 4, "500000 20": 2}
    if scenario == "success" and rust_server:
        assert server_rates.read_text().splitlines() == ["2000000 20"] * 6


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original, build = (str(Path(value).resolve()) for value in (args.original, args.build))
    binaries = [original, build]
    if args.front_door:
        binaries.append(str(Path(args.front_door).resolve()))
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-outbound-brutal-")))
        shim = directory / "sockopt.so"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", shim,
                        CASES.parent / "fixtures/tcp-brutal-sockopt.c", "-ldl"], check=True)
        shared = mux["h2"]["shared"]
        servers = (socketserver.ThreadingTCPServer((LOOPBACK, 0), shared["TcpEcho"]),
                   socketserver.UDPServer((LOOPBACK, 0), mux["h2"]["vmess"]["Echo"]),
                   socketserver.ThreadingTCPServer((LOOPBACK, 0), mux["helpers"]["EofEcho"]))
        ports = [stack.enter_context(serving(server)) for server in servers]
        certificate = mux["trojan"]["mtls"]["provider"]["loopback_certificate"]
        cert, key = stack.enter_context(certificate("localhost"))
        files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
        with socket.socket() as probe:
            try:
                probe.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"brutal")
                kernel_has_brutal = True
            except OSError:
                kernel_has_brutal = False
        for client in binaries:
            parameters = (ports, files, directory, shim)
            rust_client = client != original
            exercise(client, original, *parameters, "disabled", "brutal is not enabled by the server",
                     rust_client=rust_client, rust_server=False)
            if not kernel_has_brutal:
                exercise(client, original, *parameters, "kernel-rejected",
                         "enable TCP Brutal: setsockopt IPPROTO_TCP TCP_CONGESTION brutal",
                         rust_client=rust_client, rust_server=False)
            exercise(client, build, *parameters, "success", "",
                     rust_client=rust_client, rust_server=True)


if __name__ == "__main__":
    main()
