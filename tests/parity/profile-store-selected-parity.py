#!/usr/bin/env python3
"""Replay selector persistence across store-selected reloads and restart."""

import argparse
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


ctl = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
PAYLOAD = b"ping"


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        payload = self.rfile.read(len(PAYLOAD))
        if payload:
            self.wfile.write(payload)


class TaggedRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        request = self.rfile.readline()
        if not request:
            return
        target = self.server.target
        assert request == f"CONNECT {LOOPBACK}:{target} HTTP/1.1\r\n".encode(), request
        http.client.parse_headers(self.rfile)
        with socket.create_connection((LOOPBACK, target), timeout=5) as stream:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            payload = self.rfile.read(len(PAYLOAD))
            stream.sendall(payload)
            echo = stream.recv(len(PAYLOAD), socket.MSG_WAITALL)
            self.wfile.write(self.server.label + echo)


def configuration(mixed, relays, enabled):
    return json.dumps({
        "mixed-port": mixed,
        "log-level": "warning",
        "find-process-mode": "off",
        "profile": {"store-selected": enabled},
        "proxies": [
            {"name": name, "type": "http", "server": LOOPBACK, "port": port}
            for name, port in relays.items()
        ],
        "proxy-groups": [{"name": "Pick", "type": "select", "proxies": list(relays)}],
        "rules": ["MATCH,Pick"],
    })


def verify(binary, relays, target, *, front_door=False):
    control, mixed = ctl["free_ports"](2)
    enabled = configuration(mixed, relays, True)
    disabled = configuration(mixed, relays, False)
    observed = []

    def put(path, body):
        status, _, response = ctl["request"](control, "PUT", path, body)
        assert status == 204, (binary, path, status, response)

    def observe(label, expected, *, startup=False):
        deadline = time.monotonic() + 5
        while True:
            status, _, group = ctl["request"](control, "GET", "/proxies/Pick")
            assert status == 200, (binary, status, group)
            try:
                with ctl["proxy_client"](mixed, target, "socks5") as stream:
                    stream.sendall(PAYLOAD)
                    reply = stream.recv(len(PAYLOAD) + 1, socket.MSG_WAITALL)
                if not reply and startup:
                    raise ConnectionError("listener ready before forwarding resumed")
            except (OSError, AssertionError):
                if not startup or time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
                continue
            break
        assert reply[1:] == PAYLOAD, (binary, label, reply)
        observed.append((label, group["now"], reply[:1].decode(), expected))

    with tempfile.TemporaryDirectory(prefix="mahoro-store-selected-") as directory:
        home = Path(directory)
        fallback = home / "fallback.jsonl"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else None
        with ctl["daemon"](binary, enabled, control, mixed, home=home, env=env):
            observe("fresh enabled profile", "A", startup=True)
            put("/proxies/Pick", {"name": "B"})
            observe("selection stored", "B")
            put("/configs", {"payload": disabled})
            observe("reload disables selection restore", "A")
            put("/proxies/Pick", {"name": "B"})
            observe("disabled profile can select B", "B")
            put("/proxies/Pick", {"name": "A"})
            observe("disabled profile can select A", "A")
            put("/configs", {"payload": enabled})
            observe("reload restores last saved selection", "B")
        with ctl["daemon"](binary, enabled, control, mixed, home=home, env=env):
            observe("restart restores last saved selection", "B", startup=True)
        if front_door:
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()

    for label, selected, echo, expected in observed:
        print(f"{binary}: {label}: controller={selected}, echo={echo}, expected={expected}")
    differences = [row for row in observed if row[1] != row[3] or row[2] != row[3]]
    assert not differences, (binary, differences)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    with ExitStack() as stack:
        serving = ctl["serving"]
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)))
        relays = {}
        for label in "AB":
            relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), TaggedRelay)
            relay.target = target
            relay.label = label.encode()
            relays[label] = stack.enter_context(serving(relay))
        verify(args.original, relays, target)
        if not args.reference_only:
            verify(args.build, relays, target)
            if args.front_door:
                verify(args.front_door, relays, target, front_door=True)


if __name__ == "__main__":
    main()
