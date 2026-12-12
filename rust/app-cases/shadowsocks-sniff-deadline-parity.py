#!/usr/bin/env python3
"""Verify late HTTP headers survive the sniff deadline on embedded Shadowsocks."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


embedded = runpy.run_path(str(Path(__file__).with_name("shadowsocks-vmess-mux-inbound-parity.py")))
LOOPBACK, CIPHER, PASSWORD, daemon, free_ports, request, serving, socks_tcp, probe_routed_stream = (
    embedded[key] for key in ("LOOPBACK", "CIPHER", "PASSWORD", "daemon", "free_ports", "request",
                             "serving", "socks_tcp", "probe_routed_stream")
)
read = embedded["mux"]["read"]
NAME = "EmbeddedSniff"
HOST = "observed.sniff.test"
PREFIX = b"GET /slow HTTP/1.1\r\nHost: observed.sniff"
SUFFIX = b".test\r\nConnection: keep-alive\r\n\r\n"


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


def expect_connection(ctl, inbound_port, destination_port, *, sniffed):
    deadline = time.monotonic() + 2
    while True:
        status, _, snapshot = request(ctl, "GET", "/connections")
        assert status == 200, snapshot
        flows = [row for row in snapshot["connections"] or []
                 if row["metadata"]["inboundName"] == NAME]
        if len(flows) == 1:
            break
        assert time.monotonic() < deadline, flows
        time.sleep(0.01)
    row, = flows
    metadata = row["metadata"]
    assert (metadata["type"], metadata["network"], metadata["inboundUser"],
            metadata["inboundPort"], metadata["destinationIP"], metadata["destinationPort"]) == (
        "ShadowSocks", "tcp", "", str(inbound_port), LOOPBACK, str(destination_port),
    ), row
    expected = (["Sniffed"], "Domain", HOST, HOST) if sniffed else (["Original"], "Match", "", "")
    assert (row["chains"], row["rule"], row["rulePayload"], metadata["sniffHost"]) == expected, row
    return row["id"]


def verify(binary, original, destination):
    server_ctl, server_mixed, client_ctl, client_mixed, inbound_port = free_ports(5)
    server = {
        "mixed-port": server_mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "listeners": [{"name": NAME, "type": "shadowsocks", "listen": LOOPBACK, "port": inbound_port,
                       "cipher": CIPHER, "password": PASSWORD}],
        "proxies": [{"name": name, "type": "direct"} for name in ("Sniffed", "Original")],
        "sniffer": {
            "enable": True, "parse-pure-ip": True, "override-destination": False,
            "sniff": {"HTTP": {"ports": [destination], "override-destination": False}},
        },
        "rules": [f"DOMAIN,{HOST},Sniffed", "MATCH,Original"],
    }
    client = {
        "mixed-port": client_mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "proxies": [{"name": "Relay", "type": "ss", "server": LOOPBACK, "port": inbound_port,
                     "cipher": CIPHER, "password": PASSWORD}],
        "rules": ["MATCH,Relay"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-embedded-ss-sniff-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(server), server_ctl, server_mixed, env=env))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed, env=env))

        def complete(stream):
            stream.settimeout(4)
            started = time.monotonic()
            stream.sendall(PREFIX + SUFFIX)
            assert read(stream, len(PREFIX + SUFFIX)) == PREFIX + SUFFIX
            return stream, time.monotonic() - started

        with ExitStack() as flow:
            stream, full_elapsed = probe_routed_stream(flow, client_mixed, LOOPBACK, destination, complete)
            expect_connection(server_ctl, inbound_port, destination, sniffed=True)
            stream.shutdown(socket.SHUT_WR)
            assert stream.recv(1) == b"", "complete request produced extra bytes"

        with socks_tcp(client_mixed, LOOPBACK, destination) as stream:
            stream.settimeout(4)
            started = time.monotonic()
            stream.sendall(PREFIX)
            # Hold the rest of the Host header until the timeout has released the prefix.
            assert read(stream, len(PREFIX)) == PREFIX
            split_elapsed = time.monotonic() - started
            assert 0.75 <= split_elapsed <= 4, f"unexpected HTTP sniff wait of {split_elapsed:.3f}s"
            tracked = expect_connection(server_ctl, inbound_port, destination, sniffed=False)
            stream.sendall(SUFFIX)
            assert read(stream, len(SUFFIX)) == SUFFIX
            assert expect_connection(server_ctl, inbound_port, destination, sniffed=False) == tracked
            stream.shutdown(socket.SHUT_WR)
            assert stream.recv(1) == b"", "split request produced extra bytes"

        assert not fallback.exists() or not fallback.read_bytes(), "unexpected Front Door fallback"
    print(f"{binary}: complete HTTP via Sniffed in {full_elapsed:.3f}s, "
          f"split HTTP via Original after {split_elapsed:.3f}s, bytes and EOF matched", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)) as destination:
        for binary in (original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), original, destination)


if __name__ == "__main__":
    main()
