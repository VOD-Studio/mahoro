#!/usr/bin/env python3
"""Measure TCP and UDP tunnel retry behavior with a loopback SOCKS5 peer."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import tempfile
import threading
import time


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, proxy_client, request, serving = (
    controller[key] for key in ("daemon", "free_ports", "proxy_client", "request", "serving")
)
LOOPBACK = controller["LOOPBACK"]
DESTINATION = 12345
PAYLOAD = b"one payload across dial attempts"


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        packet, udp = self.request
        header = b"\0\0\0" + socks["target"](LOOPBACK, DESTINATION)
        assert packet == header + PAYLOAD, packet
        self.server.payloads.put(packet[len(header):])
        udp.sendto(packet, self.client_address)


class Gateway(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(6)
        read = socks["read"]
        version, count = read(client, 2)
        assert version == 5 and 0 in read(client, count)
        client.sendall(b"\x05\x00")
        version, command, reserved, address_type = read(client, 4)
        assert (version, reserved, address_type) == (5, 0, 1)
        address = read(client, 6)
        assert command == self.server.command, (command, address)
        if command == 1:
            assert address == socks["target"](LOOPBACK, DESTINATION)[1:]
        with self.server.lock:
            self.server.attempts.append(time.monotonic())
            failed = len(self.server.attempts) <= self.server.failures
        if failed:
            return
        if command == 3:
            client.sendall(b"\x05\x00\x00" + socks["target"](LOOPBACK, self.server.udp_port))
            self.server.stop.wait(6)
            return
        client.sendall(b"\x05\x00\x00" + socks["target"](LOOPBACK, DESTINATION))
        payload = read(client, len(PAYLOAD))
        self.server.payloads.put(payload)
        client.sendall(payload)


def wait_attempts(attempts, count, timeout=5):
    deadline = time.monotonic() + timeout
    while len(attempts) < count and time.monotonic() < deadline:
        time.sleep(0.005)
    assert len(attempts) == count, attempts


def verify(binary, protocol, failures):
    ctl, mixed = free_ports(2)
    with ExitStack() as stack:
        payloads = queue.Queue()
        relay = socketserver.UDPServer((LOOPBACK, 0), Relay)
        relay.payloads = payloads
        relay_port = stack.enter_context(serving(relay))
        gateway = socketserver.ThreadingTCPServer((LOOPBACK, 0), Gateway)
        gateway.daemon_threads = True
        gateway.command = 1 if protocol == "TCP" else 3
        gateway.attempts = []
        gateway.failures = failures
        gateway.lock = threading.Lock()
        gateway.payloads = payloads
        gateway.stop = threading.Event()
        gateway.udp_port = relay_port
        port = stack.enter_context(serving(gateway))
        stack.callback(gateway.stop.set)
        config = {
            "mixed-port": mixed, "log-level": "error",
            "proxies": [{"name": "outbound", "type": "socks5", "server": LOOPBACK, "port": port, "udp": True}],
            "rules": ["MATCH,outbound"],
        }
        fallback = stack.enter_context(tempfile.TemporaryDirectory())
        fallback = Path(fallback, "fallback.log")
        stack.enter_context(daemon(
            binary, json.dumps(config), ctl, mixed,
            env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
        ))
        destination = socks["target"](LOOPBACK, DESTINATION)
        if protocol == "TCP":
            client = stack.enter_context(proxy_client(mixed, DESTINATION, "socks5"))
            client.sendall(PAYLOAD)
            if failures < 10:
                assert socks["read"](client, len(PAYLOAD)) == PAYLOAD
            else:
                try:
                    assert client.recv(1) == b""
                except ConnectionResetError:
                    pass
        else:
            client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            client.settimeout(4.5)
            wire = b"\0\0\0" + destination + PAYLOAD
            client.sendto(wire, (LOOPBACK, mixed))
            if failures < 10:
                assert client.recvfrom(65535) == (wire, (LOOPBACK, mixed))
        attempts = min(failures + 1, 10)
        wait_attempts(gateway.attempts, attempts)
        for index, (a, b) in enumerate(zip(gateway.attempts, gateway.attempts[1:])):
            assert 0.008 <= b - a <= min(0.01 * 2**index, 1) + 0.15, (protocol, index, b - a)
        if failures < 10:
            assert payloads.get(timeout=1) == PAYLOAD and payloads.empty()
        else:
            assert payloads.empty()
            assert not request(ctl, "GET", "/connections")[2]["connections"]
        assert not fallback.exists() or not fallback.read_text()
        print(f"{binary}: {protocol}, {failures} failed negotiations, {attempts} attempts", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", action="append", default=[])
    args = parser.parse_args()
    for binary in (args.original, *args.build):
        for protocol in ("TCP", "UDP"):
            for failures in (0, 2, 10):
                verify(binary, protocol, failures)


if __name__ == "__main__":
    main()
