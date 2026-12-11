#!/usr/bin/env python3
"""Verify split HTTPMask redirects between distinct local endpoints."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
from urllib.parse import quote


CASES = Path(__file__).resolve().parent
proxy = runpy.run_path(str(CASES / "sudoku-env-proxy-parity.py"))
sudoku = proxy["sudoku"]
LOOPBACK = "127.0.0.1"
ROOT = "/forward"


class RedirectRelay(proxy["RelayHandler"]):
    def accept(self, stream, _sni):
        method, target, version, headers, remainder = proxy["http_head"](stream)
        assert version == b"HTTP/1.1"
        fields = {name.lower(): value for name, value in headers}
        if self.server.role == "forward":
            prefix = f"http://{self.server.authority}".encode()
            assert target.startswith(prefix + b"/"), target
            assert fields.pop(b"proxy-authorization") == proxy["BASIC_AUTH"]
            headers = [(key, value) for key, value in headers if key.lower() != b"proxy-authorization"]
            target = target[len(prefix):]
        path, _, query = target.decode().partition("?")
        assert fields[b"x-sudoku-tunnel"] == self.server.mode.encode()
        assert b"proxy-authorization" not in fields
        self.server.events.append((method, path, fields))
        if self.server.role in ("target", "forward"):
            assert fields[b"host"] == self.server.authority.encode(), fields
            if path == "/":
                assert fields[b"referer"].startswith(f"http://{self.server.cover}/".encode())
                assert query == "u=雪" or query.endswith("&u=雪"), query
                self.redirect("302 Found", ROOT + "/session?" + query, stream)
                return
            if path == ROOT + "/session":
                assert fields[b"referer"] == f"http://{self.server.authority}?{query}".encode()
            else:
                assert fields[b"referer"].startswith(f"http://{self.server.cover}/".encode())
            lines = [b" ".join((method, target, version))]
            lines.extend(name + b": " + value for name, value in headers)
            self.forward(stream, b"\r\n".join(lines) + b"\r\n\r\n" + remainder)
            return
        assert fields[b"host"] == self.server.cover.encode(), fields
        authority = self.server.authority
        if path == ROOT + "/session":
            status = "302 Found"
            # Resolving above root must leave exactly one leading slash.
            next_path = f"/staging/..//{ROOT.lstrip('/')}/%2e/bootstrap"
        elif path == ROOT + "/%2e/bootstrap":
            status = "302 Found"
            assert fields[b"referer"].startswith(f"http://{self.server.cover}{ROOT}/session".encode())
            next_path = f"http://{authority}"
            query = f"{query}&u=雪" if query else "u=雪"
        elif path == ROOT + "/api/v1/upload":
            status = "307 Temporary Redirect"
            next_path = f"http://{authority}{path}"
        else:
            assert path == ROOT + "/stream", target
            status = "308 Permanent Redirect"
            next_path = f"http://{authority}{path}"
        if query:
            next_path += "?" + query
        self.redirect(status, next_path, stream)

    @staticmethod
    def redirect(status, next_path, stream):
        stream.sendall((
            f"HTTP/1.1 {status}\r\nLocation: {next_path}\r\n"
            "Content-Length: 0\r\nConnection: close\r\n\r\n"
        ).encode())


class Relay(proxy["Relay"]):
    def __init__(self, role, mode, backend=None):
        super().__init__(backend, role)
        self.RequestHandlerClass = RedirectRelay
        self.mode = mode


def check(binary, backend, tcp_port, udp_ports, mode, through_proxy=False):
    serving = sudoku["serving"]
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-redirect-") as state, ExitStack() as stack:
        fallback = Path(state) / "fallback.log"
        target = Relay("forward" if through_proxy else "target", mode, (LOOPBACK, backend))
        target_port = stack.enter_context(serving(target))
        redirect = Relay("redirect", mode)
        redirect_port = stack.enter_context(serving(redirect))
        redirect.cover = target.cover = f"{proxy['HOST']}:{redirect_port}"
        target_authority = "redirect.fixture.test:65536" if through_proxy else f"{LOOPBACK}:{target_port}"
        redirect.authority = target.authority = target_authority
        ctl, mixed = sudoku["free_ports"](2)
        client = {
            "mixed-port": mixed, "mode": "rule", "find-process-mode": "off", "log-level": "warning",
            "hosts": {"udp-target.test": LOOPBACK},
            "proxies": [{
                "name": mode, "type": "sudoku", "server": LOOPBACK, "port": redirect_port,
                "key": sudoku["MASTER_KEY"],
                "httpmask": {"mode": mode, "host": redirect.cover, "path-root": ROOT},
            }],
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": [mode]}],
            "rules": ["MATCH,Choose"],
        }
        env = proxy["PROXY_ENV"] | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        # The cover host uses the environment proxy. The redirected loopback
        # authority must bypass it and must never receive proxy credentials.
        forward_proxy = None
        if through_proxy:
            username = quote(proxy["USER"])
            password = quote(proxy["PASSWORD"])
            env["HTTP_PROXY"] = f"http://{username}:{password}@{LOOPBACK}:{target_port}"
            env["NO_PROXY"] = proxy["HOST"]
        elif mode == "poll":
            forward_proxy = proxy["Relay"]((LOOPBACK, redirect_port), "http")
            proxy_port = stack.enter_context(serving(forward_proxy))
            username = quote(proxy["USER"])
            password = quote(proxy["PASSWORD"])
            env["HTTP_PROXY"] = f"http://{username}:{password}@{LOOPBACK}:{proxy_port}"
        stack.enter_context(sudoku["daemon"](binary, json.dumps(client), ctl, mixed, env=env))
        try:
            proxy["connect_when_running"](mixed, tcp_port, redirect, target)
            sudoku["check_udp_path"](mixed, ctl, udp_ports, mode)
        finally:
            redirect.check_errors()
            target.check_errors()
            if forward_proxy is not None:
                forward_proxy.check_errors()
        if forward_proxy is not None:
            assert forward_proxy.events, "expected the original requests to use the proxy"
        assert not fallback.exists() or not fallback.read_bytes()
        visited = {(method, path) for method, path, _ in target.events}
        assert (b"GET", "/") in visited, visited
        assert (b"GET", ROOT + "/session") in visited, visited
        assert (b"GET", ROOT + "/stream") in visited, visited
        assert (b"POST", ROOT + "/api/v1/upload") in visited, visited
        assert any(
            path == ROOT + "/api/v1/upload" and int(fields.get(b"content-length", b"0")) > 0
            for _, path, fields in target.events
        ), "the 307 redirect discarded the upload"
        route = " via HTTP proxy with port 65536" if through_proxy else ""
        print(f"{binary}: {mode} relative 302, cross-origin 302/307/308, TCP and UDP{route} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    serving = sudoku["serving"]
    with ExitStack() as stack:
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), sudoku["tcp"]["Echo"])))
        udp_ports = [stack.enter_context(serving(sudoku["UdpEndpoint"](
            (LOOPBACK, 0), sudoku["udp"]["Echo"]))) for _ in range(2)]
        ctl, mixed, backend = sudoku["free_ports"](3)
        server = {
            "mixed-port": mixed, "mode": "rule", "find-process-mode": "off", "log-level": "warning",
            "listeners": [{
                "name": "redirect-test", "type": "sudoku", "listen": LOOPBACK, "port": backend,
                "key": sudoku["PUBLIC_KEY"], "httpmask": {"mode": "auto", "path-root": ROOT},
            }],
            "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(sudoku["daemon"](original, json.dumps(server), ctl, mixed, env=proxy["PROXY_ENV"]))
        sudoku["wait_for_listener"](backend)
        builds = [original] if args.reference_only else [original, args.build, args.front_door]
        for binary in filter(None, builds):
            binary = str(Path(binary).resolve())
            for mode in ("stream", "poll"):
                check(binary, backend, tcp_port, udp_ports, mode)
            check(binary, backend, tcp_port, udp_ports, "stream", through_proxy=True)


if __name__ == "__main__":
    main()
