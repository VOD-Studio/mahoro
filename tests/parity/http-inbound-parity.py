#!/usr/bin/env python3
"""Compare HTTP proxy authentication and CONNECT handshakes against mihomo."""

import argparse
import base64
from contextlib import ExitStack
import http.client
import http.server
import json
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


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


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


def exercise_named(binary, tcp, origin, env=None):
    ctl, mixed, first, second, inherited, open_port = free_ports(6)
    target = f"{LOOPBACK}:{tcp.server_address[1]}"
    base = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
authentication: ["global:secret"]
lan-disallowed-ips: ["127.0.0.2/32"]
skip-auth-prefixes: ["127.0.0.3/32"]
proxies:
  - {{name: ByRule, type: direct}}
  - {{name: Forced, type: direct}}
rules:
  - IN-NAME,Inherited,DIRECT
  - MATCH,REJECT
sub-rules:
  selected:
    - IN-USER,local,ByRule
    - MATCH,REJECT
  deny: ["MATCH,REJECT"]
"""
    listeners = [
        {"type": "http", "name": "Local", "listen": LOOPBACK, "port": f"{second}/{first}",
         "users": [{"username": "local", "password": "before"}], "rule": "selected"},
        {"type": "http", "name": "Inherited", "listen": LOOPBACK, "port": inherited, "users": None},
        {"type": "http", "name": "Open", "listen": LOOPBACK, "port": open_port, "users": [],
         "proxy": "Forced", "rule": "deny"},
    ]

    def config(entries):
        return base + "\nlisteners: " + json.dumps(entries) + "\n"

    def connect(port, source=LOOPBACK):
        return socket.create_connection((LOOPBACK, port), timeout=3, source_address=(source, 0))

    def connect_status(stream, credential):
        send_connect(stream, target, credential=credential)
        with stream.makefile("rb") as reply:
            status = int(reply.readline().split()[1])
            http.client.parse_headers(reply)
        return status

    def active(stream, name, user, chain, rule, special_rule, special_proxy=""):
        _, _, snapshot = request(ctl, "GET", "/connections")
        entry = next(
            item for item in snapshot["connections"]
            if item["metadata"]["sourcePort"] == str(stream.getsockname()[1])
        )
        meta = entry["metadata"]
        assert meta["inboundName"] == name and meta["inboundUser"] == user, entry
        assert meta["inboundPort"] == str(stream.getpeername()[1]), entry
        assert meta["specialRules"] == special_rule and meta["specialProxy"] == special_proxy, entry
        assert entry["chains"] == [chain] and entry["rule"] == rule, entry

    with daemon(binary, config(listeners), ctl, mixed, env=env) as home, connect(first, "127.0.0.2") as existing:
        assert connect_status(existing, credentials("local", "before")) == 200
        tcp_echo(existing, b"A", b"named CONNECT")
        active(existing, "Local", "local", "ByRule", "InUser", "selected")
        with connect(second, "127.0.0.3") as stream:
            assert connect_status(stream, None) == 407
        with connect(second) as stream:
            assert connect_status(stream, credentials("global", "secret")) == 403
        with connect(inherited, "127.0.0.2") as stream:
            try:
                send_connect(stream, target)
                assert stream.recv(16) == b""
            except ConnectionResetError:
                pass
        for source, credential in (
            (LOOPBACK, credentials("global", "secret")),
            ("127.0.0.3", None),
        ):
            with connect(inherited, source) as stream:
                assert connect_status(stream, credential) == 200
                tcp_echo(stream, b"A", b"inherited auth")
                active(stream, "Inherited", "global" if credential else "", "DIRECT", "InName", "")
        with connect(open_port, "127.0.0.2") as stream:
            assert connect_status(stream, None) == 200
            tcp_echo(stream, b"A", b"explicit empty users")
            active(stream, "Open", "", "Forced", "", "deny", "Forced")

        authority = f"{LOOPBACK}:{origin.server_address[1]}"
        with connect(second) as stream:
            auth = credentials("local", "before")
            stream.sendall(
                f"GET http://{authority}/forwarded?x=1 HTTP/1.1\r\n"
                f"Host: {authority}\r\nProxy-Authorization: {auth}\r\nConnection: close\r\n\r\n".encode()
            )
            with stream.makefile("rb") as reply:
                assert b" 200 " in reply.readline()
                headers = http.client.parse_headers(reply)
                assert reply.read(int(headers["Content-Length"])) == b"/forwarded?x=1"

        check = tunnel["check_config"]
        check(binary, home, config(listeners), env=env)
        malformed = config([listeners[0] | {"users": [{"username": "local"}]}])
        error = "listener 0: 'users[0]' has unset fields: password"
        check(binary, home, malformed, error, env=env)
        bad = request(ctl, "PUT", "/configs", {"payload": malformed})
        assert bad[0] == 400 and bad[2] == {"message": error}, bad
        duplicate = config(listeners + [
            {"type": "tunnel", "name": "Local", "network": [], "target": target},
        ])
        check(binary, home, duplicate, "listener Local is the duplicate name", env=env)
        updated = config([
            listeners[0] | {"users": [{"username": "local", "password": "after"}]},
            listeners[1],
        ])
        result = request(ctl, "PUT", "/configs", {"payload": updated})
        assert result[0] == 204, result
        tcp_echo(existing, b"A", b"existing stream after reload")
        tunnel["closed"](open_port)
        with connect(first) as stream:
            assert connect_status(stream, credentials("local", "before")) == 403
        with connect(first) as stream:
            assert connect_status(stream, credentials("local", "after")) == 200
            tcp_echo(stream, b"A", b"reloaded users")
    print(f"{binary}: named HTTP proxy ports, local and inherited users, routing overrides and reload passed")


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
        origin = http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin)
        stack.enter_context(serving(origin))
        exercise(args.original, tcp)
        exercise_named(args.original, tcp, origin)
        exercise(args.build, tcp)
        exercise_named(args.build, tcp, origin)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-http-"))
            fallback = Path(directory, "fallback.jsonl")
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            exercise(args.front_door, tcp, env)
            exercise_named(args.front_door, tcp, origin, env)
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
