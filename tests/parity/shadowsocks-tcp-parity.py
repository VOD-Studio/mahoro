#!/usr/bin/env python3
"""Compare Shadowsocks 2022 TCP egress using a live mihomo relay."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import time


udp = runpy.run_path(str(Path(__file__).with_name("shadowsocks-udp-parity.py")))
socks = udp["socks"]
controller = socks["controller"]
LOOPBACK = udp["LOOPBACK"]
METHODS = udp["SS2022"] + (udp["PLAIN"],)
listener = udp["listener"]
proxy = udp["proxy"]
proxy_client = controller["proxy_client"]
read = socks["read"]
snapshot = udp["snapshot"]
daemon = udp["daemon"]
free_ports = udp["free_ports"]
request = udp["request"]
serving = udp["serving"]

GREETING = b"server speaks first\n" * 1440
PAYLOAD = bytes(range(256)) * 361


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(GREETING)
        while data := self.request.recv(32768):
            self.request.sendall(data)


def get_connection(ctl, client, uploaded, downloaded):
    source_port = str(client.getsockname()[1])
    for _ in range(100):
        for entry in snapshot(ctl)["connections"] or []:
            metadata = entry["metadata"]
            if metadata["network"] == "tcp" and metadata["sourcePort"] == source_port:
                if (entry["upload"], entry["download"]) == (uploaded, downloaded):
                    return entry
        time.sleep(0.02)
    raise AssertionError(f"missing TCP tracker with expected counters for {source_port}")


def verify(binary, original, endpoint):
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_port, *relay_ports = free_ports(6 + len(METHODS))
    cases = [
        (f"ss-{index}", cipher, password, port)
        for index, ((cipher, password), port) in enumerate(zip(METHODS, relay_ports, strict=True))
    ]
    relay_config = f"mixed-port: {relay_mixed}\nmode: direct\nlog-level: warning\nlisteners:"
    relay_config += "".join(listener(*case) for case in cases)
    nodes = "".join(proxy(*case) for case in cases)
    nodes += proxy("ss-chained", *cases[3][1:], dialer="hop")
    names = ", ".join(name for name, *_ in cases) + ", ss-chained"
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop_port}}}
{nodes}proxy-groups:
  - {{name: Choose, type: select, proxies: [{names}]}}
rules: ["MATCH,Choose"]
"""
    hop_config = f"mixed-port: {hop_port}\nmode: direct\nlog-level: warning\n"
    with ExitStack() as stack:
        stack.enter_context(daemon(original, relay_config, relay_ctl, relay_mixed))
        stack.enter_context(daemon(original, hop_config, hop_ctl, hop_port))
        stack.enter_context(daemon(binary, config, ctl, mixed))
        tests = cases + [("ss-chained", *cases[3][1:])]
        for name, cipher, password, _ in tests:
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            with proxy_client(mixed, endpoint, "socks5") as client:
                assert read(client, len(GREETING)) == GREETING
                client.sendall(PAYLOAD)
                assert read(client, len(PAYLOAD)) == PAYLOAD
                entry = get_connection(ctl, client, len(PAYLOAD), len(GREETING) + len(PAYLOAD))
                assert entry["chains"] == [name, "Choose"], entry
                assert entry["rule"] == "Match", entry
                relay_entries = snapshot(relay_ctl)["connections"]
                assert any(
                    row["metadata"]["destinationPort"] == str(endpoint)
                    and row["metadata"]["inboundUser"] == ("fixture" if ":" in password else "")
                    and row["metadata"]["inboundName"] == ("ss-3" if name == "ss-chained" else name)
                    for row in relay_entries
                ), relay_entries
                if name == "ss-chained":
                    entries = snapshot(ctl)["connections"]
                    assert any(
                        row["chains"] == ["hop"] and row["metadata"]["type"] == "Inner"
                        and row["metadata"]["network"] == "tcp"
                        for row in entries
                    ), entries
                client.shutdown(socket.SHUT_WR)
                assert client.recv(1) == b""
            print(f"{binary}: {cipher} ({name}) TCP parity assertions passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as endpoint:
        verify(original, original, endpoint)
        if not args.reference_only:
            verify(str(Path(args.build).resolve()), original, endpoint)


if __name__ == "__main__":
    main()
