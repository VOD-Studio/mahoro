#!/usr/bin/env python3
"""Exercise both sides of Mieru UDP carriers against the pinned Mihomo daemon."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile

shared = runpy.run_path(str(Path(__file__).with_name("mieru-outbound-parity.py")))
traffic = runpy.run_path(str(Path(__file__).with_name("mieru-traffic-parity.py")))
daemon, free_ports, serving, reload, socks_tcp, roundtrip, proxy = (
    shared[name] for name in ("daemon", "free_ports", "serving", "reload", "socks_tcp", "roundtrip", "proxy")
)
LOCAL, CARRIER, USER, PASSWORD, OUTBOUND, INBOUND, SERVER, TARGET = (
    shared[name] for name in ("LOCAL", "CARRIER", "USER", "PASSWORD", "OUTBOUND", "INBOUND", "SERVER", "TARGET")
)
COMMON = {"mode": "rule", "log-level": "warning", "ipv6": True, "find-process-mode": "off"}


def ports():
    for _ in range(16):
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as first, socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as second:
            first.bind((CARRIER, 0))
            port = first.getsockname()[1]
            try:
                second.bind((CARRIER, port + 1))
            except OSError:
                continue
            return port, port + 1
    raise AssertionError("could not allocate a contiguous IPv6 UDP pair")


def backend(mixed, pair):
    return COMMON | {
        "mixed-port": mixed, "hosts": {TARGET: LOCAL},
        "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
        "listeners": [traffic["listener"](f"{pair[0]}-{pair[1]}") | {"transport": "UDP"}],
    }


def run_profiles(server_name, server, clients, echo, datagrams, hop):
    pair = ports()
    ctl, mixed = free_ports(2)
    config = backend(mixed, pair)
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-carrier-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(server, json.dumps(config), ctl, mixed, env=env):
            reload(ctl, config)
            for name, binary in clients:
                for mode in ("off", "default", "high"):
                    shared["exercise"](binary, f"{name} -> {server_name}", ctl, pair, echo, datagrams,
                                       mode, hop if mode == "high" else None, transport="UDP")
        assert not fallback.exists() or not fallback.read_bytes(), fallback


class Relay(socketserver.UDPServer):
    address_family = socket.AF_INET6

    def __init__(self, peer):
        super().__init__((CARRIER, 0), Forward)
        self.peer = (CARRIER, peer)
        self.client = None
        self.counts = [0, 0]
        self.full = [0, 0]
        self.held = [None, None]
        self.bad = []


class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        relay = self.server
        direction = int(self.client_address[:2] == relay.peer)
        if not direction:
            relay.client = self.client_address
        target = relay.client if direction else relay.peer
        relay.counts[direction] += 1
        prefix = traffic["SERVER_PREFIX" if direction else "CLIENT_PREFIX"]
        if not data.startswith(prefix) or len(data) > 1400:
            relay.bad.append((direction, data[:len(prefix)].hex(), len(data)))
        if not direction and relay.counts[0] == 1:
            # Lose the first OPEN. A fresh datagram must establish the session.
            return
        if len(data) > 1100:
            relay.full[direction] += 1
            count = relay.full[direction]
            if count == 1:
                relay.held[direction] = data
                return
            if count == 2:
                sock.sendto(data, target)
                sock.sendto(data, target)
                sock.sendto(relay.held[direction], target)
                return
            if count in (3, 9):
                return
        sock.sendto(data, target)


def run_faults(name, client, server, echo):
    pair = ports()
    server_ctl, server_mixed, client_ctl, client_mixed = free_ports(4)
    config = backend(server_mixed, pair)
    listener = config["listeners"][0]
    listener["traffic-pattern"] = traffic["profile"](4, 240, traffic["SERVER_PREFIX"], 5)
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-loss-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        relay = Relay(pair[0])
        observed = stack.enter_context(serving(relay))
        entry = proxy(observed) | {
            "transport": "UDP", "handshake-mode": "HANDSHAKE_NO_WAIT",
            "traffic-pattern": traffic["profile"](1, 7, traffic["CLIENT_PREFIX"]),
        }
        frontend = COMMON | {"mixed-port": client_mixed, "proxies": [entry], "rules": [f"MATCH,{OUTBOUND}"]}
        for binary, body, ctl in [(server, config, server_ctl), (client, frontend, client_ctl)]:
            stack.enter_context(daemon(binary, json.dumps(body), ctl, body["mixed-port"], env=env))
            reload(ctl, body)
        with socks_tcp(client_mixed, LOCAL, echo) as stream:
            roundtrip(stream, bytes(range(256)) * 640)
            assert relay.full[0] >= 200 and relay.full[1] >= 100, relay.full
            reload(server_ctl, config)
            roundtrip(stream, b"same account remains connected")
            # Replace an active packet listener on the same port pair.
            entry["password"] += "-rotated"
            listener["users"] = {USER: entry["password"]}
            reload(server_ctl, config)
            stream.settimeout(4)
            try:
                assert stream.recv(1) == b"", "old session remained active"
            except ConnectionResetError:
                pass
        reload(client_ctl, frontend)
        with socks_tcp(client_mixed, LOCAL, echo) as stream:
            roundtrip(stream, b"new account after listener replacement")
        assert not relay.bad, relay.bad[:4]
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{name}: 160 KiB no-wait, lost OPEN, reordering, duplication, data loss, "
          "both profiled packet directions and account reload", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    paths = {"go": args.original, "native": args.build, "front": args.front_door}
    binaries = {name: str(Path(path).resolve()) for name, path in paths.items() if path}
    with ExitStack() as stack:
        vision, udp = shared["vision"], shared["udp"]
        echo = stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])))
        datagrams = [stack.enter_context(serving(udp["UdpServer"]((LOCAL, 0), udp["DatagramPeer"]))) for _ in range(2)]
        ctl, mixed = free_ports(2)
        config = COMMON | {"mixed-port": mixed, "rules": ["MATCH,DIRECT"], "hosts": {SERVER: CARRIER}}
        stack.enter_context(daemon(binaries["go"], json.dumps(config), ctl, mixed))
        reload(ctl, config)
        for name, server in binaries.items():
            clients = [(c, path) for c, path in binaries.items() if "go" in (name, c)]
            run_profiles(name, server, clients, echo, datagrams, (ctl, mixed))
            for client_name, client in clients:
                run_faults(f"{client_name} -> {name}", client, server, echo)


if __name__ == "__main__":
    main()
