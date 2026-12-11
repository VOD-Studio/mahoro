#!/usr/bin/env python3
"""Replay HTTP CONNECT response framing and status errors against pinned Mihomo."""

import argparse
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import tempfile
import time


HERE = Path(__file__).resolve().parent
controller = runpy.run_path(str(HERE / "controller-parity.py"))
LOOPBACK = controller["LOOPBACK"]
daemon = controller["daemon"]
free_ports = controller["free_ports"]
proxy_client = controller["proxy_client"]
request = controller["request"]
serving = controller["serving"]
read = runpy.run_path(str(HERE / "socks-udp-parity.py"))["read"]
GREETING = b"ready"
SUCCESSES = (
    ("ordinary", [b"HTTP/1.1 200 Connection Established\r\n\r\n" + GREETING]),
    ("large header", [b"HTTP/1.1 200 Connection Established\r\nX-Relay-Metadata: "
                      + b"a" * 10240 + b"\r\n\r\n" + GREETING]),
    ("split delimiter", [b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: fixture\r\n\r",
                         b"\n" + GREETING]),
    ("HTTP/1.0", [b"HTTP/1.0 200 Connection Established\r\n\r\n" + GREETING]),
)
FAILURES = (
    ("407", b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="relay"\r\n',
     "HTTP need auth"),
    ("405", b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\n",
     "CONNECT method not allowed by proxy"),
    ("403", b"HTTP/1.1 403 Forbidden\r\n", "can not connect remote err code: 403"),
    ("502", b"HTTP/1.1 502 Bad Gateway\r\n", "502 Bad Gateway"),
)


class ConnectRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        method, target, version = self.rfile.readline().decode().split()
        assert method == "CONNECT" and version == "HTTP/1.1", (method, version)
        while (line := self.rfile.readline()) != b"\r\n":
            assert line
        pieces, echo = self.server.responses[target]
        for index, data in enumerate(pieces):
            if index:
                time.sleep(0.02)
            self.connection.sendall(data)
        if echo:
            while data := self.rfile.read1(4096):
                self.connection.sendall(data)


def address(port):
    return f"{LOOPBACK}:{port}"


def config(mixed, upstream):
    return json.dumps({
        "mixed-port": mixed, "log-level": "debug", "mode": "rule",
        "proxies": [{"name": "edge", "type": "http", "server": LOOPBACK, "port": upstream}],
        "rules": ["MATCH,edge"],
    })


def verify_success(ctl, mixed, destination, case, native):
    deadline = time.monotonic() + 2
    while True:
        with proxy_client(mixed, destination, "socks5") as client:
            greeting = client.recv(len(GREETING), socket.MSG_WAITALL)
            # Mihomo exposes its controller before the tunnel enters the running state.
            if greeting or case != "ordinary" or time.monotonic() >= deadline:
                assert greeting == GREETING, (case, greeting)
                payload = b"loopback payload"
                client.sendall(payload)
                assert read(client, len(payload)) == payload, case
                if native:
                    status, _, current = request(ctl, "GET", "/connections")
                    assert status == 200
                    metadata = next(item["metadata"] for item in current["connections"]
                                    if int(item["metadata"]["destinationPort"]) == destination)
                    assert metadata["remoteDestination"] == LOOPBACK, metadata
                return
        time.sleep(0.025)


def verify_rejection(mixed, destination, error, home):
    log_path = home / "process.log"
    with proxy_client(mixed, destination, "socks5") as client:
        deadline = time.monotonic() + 2
        while True:
            messages = [json.loads(line.split(" msg=", 1)[1])
                        for line in log_path.read_text().splitlines()
                        if f"{address(destination)} error: " in line]
            if messages:
                assert all(message.endswith(f" error: {error}") for message in messages), messages
                break
            assert time.monotonic() < deadline, (error, log_path.read_text())
            time.sleep(0.025)
        if select.select([client], [], [], 0.05)[0]:
            assert client.recv(1) == b"", error


def verify(binary, native):
    relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), ConnectRelay)
    relay.daemon_threads = True
    ctl, mixed, *ports = free_ports(2 + len(SUCCESSES) + len(FAILURES))
    successes = list(zip(ports, SUCCESSES))
    failures = list(zip(ports[len(successes):], FAILURES))
    relay.responses = {
        **{address(port): (pieces, True) for port, (_, pieces) in successes},
        **{address(port): ([head + b"Content-Length: 0\r\n\r\n"], False)
           for port, (_, head, _) in failures},
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-connect-replies-") as directory, serving(relay) as upstream:
        home = Path(directory)
        fallback = home / "fallback.log"
        with daemon(binary, config(mixed, upstream), ctl, mixed, home=home,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for port, (case, _) in successes:
                verify_success(ctl, mixed, port, case, native)
            for port, (_, _, error) in failures:
                verify_rejection(mixed, port, error, home)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    for label, binary in (("pinned", args.original), ("native", args.build),
                          ("Front Door", args.front_door)):
        if binary:
            verify(binary.resolve(), label != "pinned")
            print(f"{label}: {len(SUCCESSES)} round trips and {len(FAILURES)} status diagnostics passed",
                  flush=True)


if __name__ == "__main__":
    main()
