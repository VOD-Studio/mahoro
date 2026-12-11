#!/usr/bin/env python3
"""Replay standard HTTP CONNECT headers and configuration against pinned Mihomo."""

import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent
controller = runpy.run_path(str(HERE / "controller-parity.py"))
LOOPBACK = controller["LOOPBACK"]
daemon = controller["daemon"]
free_ports = controller["free_ports"]
proxy_client = controller["proxy_client"]
serving = controller["serving"]
read = runpy.run_path(str(HERE / "socks-udp-parity.py"))["read"]
CONFIGURED_AUTH = "Basic ZmFsbGJhY2s6Zml4dHVyZQ=="
GENERATED_AUTH = "Basic Zml4dHVyZTpzZWNyZXQ="
AUTH = "Proxy-Authorization"
CREDS = {"username": "fixture", "password": "secret"}
CUSTOM = {
    "Host": "virtual.fixture.test:443",
    "Proxy-Connection": "close",
    "User-Agent": "Recorder/1.0",
    "X-Retries": 3,
    "X-Rate": 1.25,
    "x-MiXeD-Case": "tracker",
}
WIRE_CASES = (
    ("defaults", {}, {}),
    ("overrides", {"headers": CUSTOM}, {**CUSTOM, "X-Retries": "3", "X-Rate": "1.25E+00"}),
    ("generated auth", CREDS, {AUTH: GENERATED_AUTH}),
    ("configured auth", {"headers": {AUTH: CONFIGURED_AUTH}}, {AUTH: CONFIGURED_AUTH}),
    ("half credentials", {"username": "fixture", "headers": {AUTH: CONFIGURED_AUTH}},
     {AUTH: CONFIGURED_AUTH}),
    ("generated auth precedence", {**CREDS, "headers": {AUTH: CONFIGURED_AUTH, "X-Project": "runtime"}},
     {AUTH: GENERATED_AUTH, "X-Project": "runtime"}),
)
ENTRY_TYPE_ERROR = "proxy 0: 'headers[X-Tag]' expected type 'string', got unconvertible type"
CONFIG_CASES = (
    ("empty", {}, None),
    ("null", None, None),
    ("weak scalar map", {"X-Tag": 3, "X-Rate": 1.25}, None),
    ("scalar", "wrong", "proxy 0: 'headers' expected a map, got 'string'"),
    ("list", ["wrong"], "proxy 0: 'headers' expected a map, got 'slice'"),
    ("null entry", {"X-Tag": None}, "proxy 0: filed headers[X-Tag] invalid"),
    ("boolean entry", {"X-Tag": False}, f"{ENTRY_TYPE_ERROR} 'bool'"),
    ("list entry", {"X-Tag": ["ok"]}, f"{ENTRY_TYPE_ERROR} '[]interface {{}}'"),
    ("map entry", {"X-Tag": {"x": 1}}, f"{ENTRY_TYPE_ERROR} 'map[string]interface {{}}'"),
)


class ConnectRelay(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        line = self.rfile.readline().decode().rstrip("\r\n")
        fields = []
        while (field := self.rfile.readline()) != b"\r\n":
            assert field
            name, value = field.rstrip(b"\r\n").split(b": ", 1)
            fields.append((name.decode(), value.decode()))
        self.server.requests.put((line, sorted(fields)))
        self.connection.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nready")
        while data := self.rfile.read1(4096):
            self.connection.sendall(data)


def config(mixed, upstream, options, *, level="warning"):
    proxy = {"name": "edge", "type": "http", "server": LOOPBACK, "port": upstream, **options}
    return json.dumps({
        "mixed-port": mixed, "log-level": level, "mode": "rule", "proxies": [proxy],
        "rules": ["MATCH,edge"],
    })


def fallback_env(fallback):
    return {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}


def assert_native(fallback):
    assert not fallback.exists() or not fallback.read_bytes(), fallback


def verify_wire(binary, case, home):
    label, options, overrides = case
    with ExitStack() as stack:
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), ConnectRelay)
        relay.daemon_threads = True
        relay.requests = queue.Queue()
        upstream = stack.enter_context(serving(relay))
        ctl, mixed, destination = free_ports(3)
        address = f"{LOOPBACK}:{destination}"
        fallback = home / "fallback.log"
        stack.enter_context(daemon(binary, config(mixed, upstream, options, level="debug"), ctl, mixed, home=home,
                                   env=fallback_env(fallback)))
        deadline = time.monotonic() + 2
        while True:
            with proxy_client(mixed, destination, "socks5") as stream:
                greeting = stream.recv(5, socket.MSG_WAITALL)
                # Mihomo may expose its controller while the tunnel is still starting.
                if greeting or not relay.requests.empty() or time.monotonic() >= deadline:
                    assert greeting == b"ready", (label, greeting)
                    payload = b"loopback payload"
                    stream.sendall(payload)
                    assert read(stream, len(payload)) == payload, label
                    break
            time.sleep(0.025)
        line, fields = relay.requests.get(timeout=2)
        assert line == f"CONNECT {address} HTTP/1.1", (label, line)
        expected = {
            "Host": address, "Proxy-Connection": "Keep-Alive", "User-Agent": "Go-http-client/1.1",
            **overrides,
        }
        assert fields == sorted(expected.items()), (label, fields, expected)
        assert_native(fallback)


def verify_config(binary, case, home):
    label, options, error = case
    path = home / "config.yaml"
    data = config(0, 9, {"headers": options}).encode()
    path.write_bytes(data)
    fallback = home / "fallback.log"
    env = {**os.environ, **fallback_env(fallback)}
    for source, args, stdin in (
        ("file", ["-f", path], None),
        ("stdin", ["-f", "-"], data),
        ("base64", ["-config", base64.b64encode(data)], None),
    ):
        result = subprocess.run([binary, "-d", home, "-t", *args], input=stdin,
                                capture_output=True, timeout=10, env=env)
        log = (result.stdout + result.stderr).decode()
        if error is None:
            assert result.returncode == 0 and "test is successful" in log, (label, source, log)
        else:
            messages = [json.loads(line.split(" msg=", 1)[1]) for line in log.splitlines()
                        if " level=error " in line]
            assert result.returncode == 1 and messages == [error], (label, source, log)
        assert_native(fallback)


def verify_rejection(binary, headers, diagnostic, home):
    ctl, mixed, destination = free_ports(3)
    fallback = home / "fallback.log"
    with socket.create_server((LOOPBACK, 0)) as upstream:
        upstream_port = upstream.getsockname()[1]
        with daemon(binary, config(mixed, upstream_port, {"headers": headers}, level="debug"),
                    ctl, mixed, home=home, env=fallback_env(fallback)):
            with proxy_client(mixed, destination, "socks5"):
                deadline = time.monotonic() + 2
                while True:
                    log = (home / "process.log").read_text()
                    if diagnostic in log:
                        break
                    assert time.monotonic() < deadline, (diagnostic, log)
                    time.sleep(0.025)
            upstream.settimeout(0.25)
            try:
                stream, _ = upstream.accept()
            except TimeoutError:
                pass
            else:
                stream.close()
                raise AssertionError("invalid HTTP headers reached the upstream listener")
            assert_native(fallback)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    for label, binary in (("pinned", args.original), ("native", args.build),
                          ("Front Door", args.front_door)):
        if binary is None:
            continue
        with tempfile.TemporaryDirectory(prefix="mahoro-http-connect-headers-") as directory:
            home = Path(directory)
            for case in WIRE_CASES:
                verify_wire(binary.resolve(), case, home)
            for case in CONFIG_CASES:
                verify_config(binary.resolve(), case, home)
            print(f"{label}: {len(WIRE_CASES)} CONNECT round trips and "
                  f"{len(CONFIG_CASES) * 3} configuration cases passed", flush=True)
            if label != "pinned":
                verify_rejection(binary.resolve(), {"Invalid Header": "marker"},
                                 "invalid HTTP outbound header name", home)
                verify_rejection(binary.resolve(), {"X-Fixture": "bell\u0007"},
                                 "invalid HTTP outbound header value", home)
                print(f"{label}: both invalid HTTP fields rejected before dialing", flush=True)


if __name__ == "__main__":
    main()
