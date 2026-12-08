#!/usr/bin/env python3
"""Compare HTTP proxy authentication and CONNECT handshakes against mihomo."""

import argparse
import base64
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]
daemon, free_ports, read, request, serving, tcp_echo = (
    tunnel[name] for name in ("daemon", "free_ports", "read", "request", "serving", "tcp_echo")
)


def send_connect(stream, target, version="HTTP/1.1", credential=None, *, keep_alive=False):
    head = f"CONNECT {target} {version}\r\nHost: {target}\r\n"
    if credential is not None:
        head += f"Proxy-Authorization: {credential}\r\n"
    if keep_alive:
        head += "Proxy-Connection: keep-alive\r\n"
    stream.sendall((head + "\r\n").encode())


def credentials(user, password, scheme="Basic"):
    return scheme + " " + base64.b64encode(f"{user}:{password}".encode()).decode()


def exercise(binary, tcp, env=None):
    ctl, mixed, http = free_ports(3)
    config = f"""
port: {http}
mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
authentication: ["alice:correct"]
rules:
  - IN-USER,alice,DIRECT
  - MATCH,REJECT
"""
    target = f"{LOOPBACK}:{tcp.server_address[1]}"
    with daemon(binary, config, ctl, mixed, env=env):
        for port in (http, mixed):
            for version, credential, status in (
                ("HTTP/1.1", None, "407 Proxy Authentication Required"),
                ("HTTP/1.0", None, "407 Proxy Authentication Required"),
                ("HTTP/1.1", "Bearer unrelated", "407 Proxy Authentication Required"),
                ("HTTP/1.1", "Basic !!!", "403 Forbidden"),
                ("HTTP/1.1", credentials("alice", "wrong"), "403 Forbidden"),
            ):
                with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                    send_connect(stream, target, version, credential)
                    expected = f"{version} {status}\r\nConnection: close\r\n"
                    if status.startswith("407"):
                        expected += "Proxy-Authenticate: Basic\r\n"
                    expected += "Content-Length: 0\r\n\r\n"
                    assert read(stream, len(expected)) == expected.encode()
                    assert stream.recv(1) == b""

            with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                send_connect(stream, target, keep_alive=True)
                challenge = (
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b"Connection: keep-alive\r\nKeep-Alive: timeout=4\r\n"
                    b"Proxy-Authenticate: Basic\r\nProxy-Connection: keep-alive\r\n"
                    b"Content-Length: 0\r\n\r\n"
                )
                assert read(stream, len(challenge)) == challenge
                send_connect(stream, target, "HTTP/1.0", credentials("alice", "correct", "bAsIc"))
                established = b"HTTP/1.0 200 Connection established\r\n\r\n"
                assert read(stream, len(established)) == established
                tcp_echo(stream, b"A", b"authenticated tunnel")
                _, _, body = request(ctl, "GET", "/connections")
                active = next(
                    entry for entry in body["connections"]
                    if entry["metadata"]["sourcePort"] == str(stream.getsockname()[1])
                )
                assert active["metadata"]["inboundUser"] == "alice", active
                assert active["rule"] == "InUser" and active["chains"] == ["DIRECT"], active
    print(f"{binary}: HTTP/Mixed proxy authentication, keep-alive challenge and HTTP/1.0 CONNECT passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
        tcp.tag = b"A"
        stack.enter_context(serving(tcp))
        exercise(args.original, tcp)
        exercise(args.build, tcp)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-http-"))
            fallback = Path(directory, "fallback.jsonl")
            exercise(args.front_door, tcp, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
