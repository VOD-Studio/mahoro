#!/usr/bin/env python3
"""Replay forwarding while a full config reload awaits a local HTTP proxy provider."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.server
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import threading


CASES = Path(__file__).resolve().parent
ctl = runpy.run_path(str(CASES / "controller-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOOPBACK = ctl["LOOPBACK"]
ECHO = b"ping"


class TcpEcho(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(15)
        while payload := self.rfile.read(len(ECHO)):
            self.wfile.write(payload)


class HeldProvider(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/nodes":
            self.send_error(404)
            return
        self.server.requested.set()
        if not self.server.release.wait(12):
            self.send_error(503, "provider gate timed out")
            return
        body = b"proxies:\n  - {name: After, type: direct, udp: true}\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def tcp_echo(stream):
    stream.settimeout(2)
    stream.sendall(ECHO)
    reply = ctl["read_exact"](stream, len(ECHO), allow_eof=True)
    if not reply:
        return "EOF"
    assert reply == ECHO, reply
    return "echo"


def new_tcp_probe(mixed, target):
    with ctl["proxy_client"](mixed, target, "socks5") as stream:
        try:
            result = tcp_echo(stream)
        except (BrokenPipeError, ConnectionResetError):
            # Closing after CONNECT can race with the client's first payload.
            return "closed"
        return "closed" if result == "EOF" else result


def tcp_route(control, stream, proxy):
    result = ctl["request"](control, "GET", "/connections", timeout=2)
    assert result[0] == 200, result
    source = str(stream.getsockname()[1])
    chains = [conn["chains"] for conn in result[2]["connections"]
              if conn["metadata"]["network"] == "tcp" and conn["metadata"]["sourcePort"] == source]
    assert len(chains) == 1 and proxy in chains[0], (proxy, chains)


def udp_client(stack, listener):
    socket_client = socks["start_client"](stack, seconds=0.75)
    control = stack.enter_context(socket.create_connection((LOOPBACK, listener), timeout=2))
    control.sendall(b"\x05\x01\x00")
    assert socks["read"](control, 2) == b"\x05\x00"
    control.sendall(b"\x05\x03\x00" + socks["target"](*socket_client.getsockname()))
    reply = socks["read"](control, 10)
    assert reply == b"\x05\x00\x00" + socks["target"](LOOPBACK, listener), reply
    return socket_client


def udp_probe(client, listener, target, payload):
    try:
        socks["exchange"](client, listener, target, payload)
    except TimeoutError:
        return "no reply"
    return "echo"


def verify(binary, *, front_door=False):
    control, mixed = ctl["free_ports"](2)
    initial = {
        "mixed-port": mixed,
        "log-level": "warning",
        "find-process-mode": "off",
        "proxies": [{"name": "Before", "type": "direct", "udp": True}],
        "rules": ["MATCH,Before"],
    }
    provider = http.server.ThreadingHTTPServer((LOOPBACK, 0), HeldProvider)
    provider.requested = threading.Event()
    provider.release = threading.Event()
    with ExitStack() as stack:
        serving = ctl["serving"]
        feed_port = stack.enter_context(serving(provider))
        target_tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        udp_port = stack.enter_context(serving(socketserver.ThreadingUDPServer((LOOPBACK, 0), socks["Echo"])))
        target_udp = socks["target"](LOOPBACK, udp_port)
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-config-reload-forwarding-"))
        fallback = Path(directory, "fallback.jsonl")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else None
        original = json.dumps(initial)
        next_config = json.dumps(initial | {
            "proxies": [],
            "proxy-providers": {
                "Feed": {"type": "http", "url": f"http://{LOOPBACK}:{feed_port}/nodes", "proxy": "DIRECT"},
            },
            "proxy-groups": [{"name": "Loaded", "type": "select", "use": ["Feed"]}],
            "rules": ["MATCH,Loaded"],
        })
        stack.enter_context(ctl["daemon"](binary, original, control, mixed, env=env))
        # The controller can start responding before Go first enables forwarding.
        status, _, value = ctl["request"](control, "PUT", "/configs", {"payload": original})
        assert status == 204, (binary, status, value)
        previous_tcp = stack.enter_context(ctl["proxy_client"](mixed, target_tcp, "socks5"))
        previous_udp = udp_client(stack, mixed)
        assert tcp_echo(previous_tcp) == "echo"
        tcp_route(control, previous_tcp, "Before")
        assert udp_probe(previous_udp, mixed, target_udp, b"before") == "echo"

        with ThreadPoolExecutor(max_workers=1) as pending:
            reload = pending.submit(ctl["request"], control, "PUT", "/configs",
                                    {"payload": next_config}, timeout=15)
            try:
                assert provider.requested.wait(5), (binary, "reload never reached the provider")
                assert not reload.done(), (binary, "reload finished before the held response")
                existing_tcp = tcp_echo(previous_tcp)
                fresh_tcp = new_tcp_probe(mixed, target_tcp)
                existing_udp = udp_probe(previous_udp, mixed, target_udp, b"pending existing")
                with ExitStack() as new_association:
                    new_udp = udp_client(new_association, mixed)
                    fresh_udp = udp_probe(new_udp, mixed, target_udp, b"pending fresh")
                assert not reload.done(), (binary, "reload finished during the forwarding checks")
            finally:
                provider.release.set()
            status, _, value = reload.result(timeout=10)
            assert status == 204, (binary, status, value)

        assert tcp_echo(previous_tcp) == "echo"
        with ctl["proxy_client"](mixed, target_tcp, "socks5") as recovered_tcp:
            assert tcp_echo(recovered_tcp) == "echo"
            tcp_route(control, recovered_tcp, "After")
        with ExitStack() as recovered_association:
            recovered_udp = udp_client(recovered_association, mixed)
            assert udp_probe(recovered_udp, mixed, target_udp, b"after") == "echo"
        def check_forwarding(expected, marker):
            assert tcp_echo(previous_tcp) == "echo"
            with ctl["proxy_client"](mixed, target_tcp, "socks5") as restored_tcp:
                assert tcp_echo(restored_tcp) == "echo"
                tcp_route(control, restored_tcp, expected)
            with ExitStack() as restored_association:
                restored_udp = udp_client(restored_association, mixed)
                assert udp_probe(restored_udp, mixed, target_udp, marker) == "echo"

        with socket.socket() as occupied:
            occupied.bind((LOOPBACK, 0))
            occupied.listen()
            conflict = initial | {"mixed-port": occupied.getsockname()[1]}
            invalid = json.dumps(conflict | {"listeners": [{"name": "missing-type"}]})
            status, _, failure = ctl["request"](
                control, "PUT", "/configs?force=true", {"payload": invalid}, timeout=5,
            )
            assert status == 400 and "missing type" in failure["message"], (binary, status, failure)
            check_forwarding("After", b"after rejected configuration")

            # A valid config still takes effect when Mixed cannot bind. Its
            # established streams survive but it accepts no new connections.
            status, _, result = ctl["request"](
                control, "PUT", "/configs?force=true", {"payload": json.dumps(conflict)}, timeout=5,
            )
            assert status == 204, (binary, status, result)
            assert ctl["request"](control, "GET", "/configs")[2]["mixed-port"] == 0
            assert tcp_echo(previous_tcp) == "echo"
            with socket.socket() as probe:
                probe.settimeout(1)
                assert probe.connect_ex((LOOPBACK, mixed)) != 0
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind((LOOPBACK, mixed))

        status, _, result = ctl["request"](control, "PATCH", "/configs", {"mixed-port": mixed})
        assert status == 204, (binary, status, result)
        check_forwarding("Before", b"after failed bind and recovery")
        print(f"{binary}: rejected configuration kept old routes, bind failure applied new routes", flush=True)
        if front_door:
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()

    labels = ("existing TCP", "new TCP", "existing UDP", "new UDP")
    actual = (existing_tcp, fresh_tcp, existing_udp, fresh_udp)
    expected = ("echo", "closed", "no reply", "no reply")
    for label, value, want in zip(labels, actual, expected, strict=True):
        print(f"{binary}: {label} during reload: {value} (expected {want})", flush=True)
    print(f"{binary}: released provider, existing TCP survived and new TCP/UDP echoed", flush=True)
    assert actual == expected, (binary, dict(zip(labels, actual, strict=True)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    verify(args.original)
    if not args.reference_only:
        verify(args.build)
        if args.front_door:
            verify(args.front_door, front_door=True)


if __name__ == "__main__":
    main()
