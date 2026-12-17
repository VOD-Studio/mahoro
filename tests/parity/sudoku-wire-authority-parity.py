#!/usr/bin/env python3
"""Check the Go URL authorities that require distinct HTTPMask wire handling."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile
from urllib.parse import quote


CASES = Path(__file__).resolve().parent
authority = runpy.run_path(str(CASES / "sudoku-authority-parity.py"))
carrier, sudoku, tls = (authority[name] for name in ("carrier", "sudoku", "split_tls"))
LOOPBACK, COVER = carrier["LOOPBACK"], carrier["HOST"]
PERCENT_HOST = "edge%.fixture.test"
INVALID_HOST = "edge<.fixture.test"
INVALID_HOSTS = (INVALID_HOST, "edge>.fixture.test", 'edge".fixture.test')
Relay, RelayHandler = carrier["Relay"], carrier["RelayHandler"]
serving, daemon, free_ports = (sudoku[name] for name in ("serving", "daemon", "free_ports"))


class RedirectHandler(RelayHandler):
    def accept(self, stream, _sni):
        method, target, _, headers, remainder = carrier["http_head"](stream)
        fields = {name.lower(): value for name, value in headers}
        assert b"proxy-authorization" not in fields
        remaining = int(fields.get(b"content-length", b"0")) - len(remainder)
        if remaining > 0:
            sudoku["read"](stream, remaining)
        self.server.events.append((method, target))
        status = b"307 Temporary Redirect" if method == b"POST" else b"302 Found"
        stream.sendall(b"HTTP/1.1 " + status + b"\r\nLocation: " + self.server.location + target
                       + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")


class ConnectHandler(RelayHandler):
    def accept(self, stream, _sni):
        method, target, version, headers, remainder = carrier["http_head"](stream)
        fields = {name.lower(): value for name, value in headers}
        assert (method, version) == (b"CONNECT", b"HTTP/1.1")
        assert fields[b"proxy-authorization"] == carrier["BASIC_AUTH"]
        self.server.events.append((target, fields[b"host"]))
        self.forward(stream, remainder, b"HTTP/1.1 200 Connection Established\r\n\r\n")


def proxy_url(port):
    username = quote(carrier["USER"])
    password = quote(carrier["PASSWORD"])
    return f"http://{username}:{password}@{LOOPBACK}:{port}"


def redirect(stack, backend, cover, port, context=None):
    front = Relay((LOOPBACK, backend), "origin", context)
    front.RequestHandlerClass = RedirectHandler
    scheme = "https" if context else "http"
    front.location = f"{scheme}://{cover.replace('%', '%25')}:{port}".encode()
    return front, stack.enter_context(serving(front))


def dial(binary, endpoint, mode, carrier_relay, cover, physical, port, env, *, tls_enabled=False,
         redirected_host=None, expected_success=True):
    ctl, mixed = free_ports(2)
    config = authority["client_config"](mixed, mode, cover, physical, port, tls_enabled)
    if redirected_host:
        config["hosts"][redirected_host] = LOOPBACK
    with daemon(binary, json.dumps(config), ctl, mixed, env=env):
        if expected_success:
            authority["connect"](mixed, endpoint, carrier_relay, mode)
        else:
            try:
                authority["connect"](mixed, endpoint, carrier_relay, mode)
            except (AssertionError, OSError):
                pass
            else:
                raise AssertionError("the carrier forwarded a request with invalid Host")


def check_http1(binary, backend, endpoint, env, mode, host, *, redirected, via_proxy):
    with ExitStack() as stack:
        socket_port = free_ports(1)[0]
        wire_authority = f"{host}:{socket_port}" if via_proxy else None
        relay = Relay((LOOPBACK, backend), "http" if via_proxy else "origin", authority=wire_authority)
        carrier_port = stack.enter_context(serving(relay))
        target_port = socket_port if via_proxy else carrier_port
        if redirected:
            front, first_port = redirect(stack, backend, host, target_port)
            cover, physical = COVER, LOOPBACK
        else:
            front, first_port = relay, target_port
            cover, physical = host, "127.0.0.2" if via_proxy else LOOPBACK
        if via_proxy:
            env = env | {"HTTP_PROXY": proxy_url(carrier_port), "NO_PROXY": COVER if redirected else ""}
        success = not via_proxy or host == PERCENT_HOST
        try:
            dial(binary, endpoint, mode, front, cover, physical, first_port, env,
                 redirected_host=host if redirected else None, expected_success=success)
        finally:
            relay.check_errors()
            front.check_errors()
        if not success:
            assert relay.accepted and not relay.events, (relay.accepted, relay.events)
        elif via_proxy:
            assert relay.events and all(event == ("absolute", None) for event in relay.events)
        else:
            expected = f"{host}:{target_port}".encode() if host == PERCENT_HOST else b""
            assert relay.events and all(event[3:] == (expected, None) for event in relay.events), relay.events
        if redirected:
            methods = {method for method, _ in front.events}
            assert methods == ({b"GET", b"POST"} if success else {b"GET"}), methods
    print(f"{binary}: {mode} {host!r}, redirect={redirected}, proxy={via_proxy}, matched wire", flush=True)


def check_connect(binary, backend, endpoint, env, cert, key, host):
    with ExitStack() as stack:
        context = carrier["tls_context"](cert, key)
        origin = Relay((LOOPBACK, backend), "origin", context)
        port = stack.enter_context(serving(origin))
        proxy = Relay((LOOPBACK, port), "connect")
        proxy.RequestHandlerClass = ConnectHandler
        proxy_port = stack.enter_context(serving(proxy))
        front, front_port = redirect(stack, backend, host, port, context)
        env = env | {"HTTPS_PROXY": proxy_url(proxy_port), "NO_PROXY": COVER}
        try:
            dial(binary, endpoint, "stream", front, COVER, LOOPBACK, front_port, env, tls_enabled=True)
        finally:
            front.check_errors()
            proxy.check_errors()
            origin.check_errors()
        raw = f"{host}:{port}".encode()
        wire = raw if host == PERCENT_HOST else b""
        assert proxy.events and all(event == (raw, wire) for event in proxy.events), proxy.events
        assert origin.events and all(event[3:] == (wire, COVER) for event in origin.events), origin.events
    print(f"{binary}: redirected CONNECT {host!r} matched target, Host, and inner TLS request", flush=True)


def check_http2(binary, directory, executable, backend, endpoint, env, cert, key, host):
    with ExitStack() as stack:
        port, events = stack.enter_context(tls["relay"](executable, directory, backend, cert, key))
        context = carrier["tls_context"](cert, key)
        front, front_port = redirect(stack, backend, host, port, context)
        success = host == PERCENT_HOST
        dial(binary, endpoint, "stream", front, COVER, LOOPBACK, front_port, env,
             tls_enabled=True, redirected_host=host, expected_success=success)
        front.check_errors()
        requests = authority["Http2Events"](events, "stream").requests()
        actual = {(item["authority"], item["sni"], item["http"]) for item in requests}
        expected = {(f"{host}:{port}", COVER, "HTTP/2.0")} if success else set()
        assert actual == expected, actual
    print(f"{binary}: redirected HTTP/2 {host!r} matched :authority handling", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    reference = str(Path(args.original).resolve())
    binaries = [reference] if args.reference_only else [reference, args.build, args.front_door]
    with tempfile.TemporaryDirectory(prefix="sudoku-wire-authority-") as temp, ExitStack() as stack:
        directory = Path(temp)
        ca, cert, key = tls["certificates"](directory)
        relay_executable = directory / "http2-relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", relay_executable,
                        CASES.parent / "fixtures/sudoku-split-tls-relay.go"],
                       cwd=tls["REFERENCE"], check=True, timeout=60)
        endpoint = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), sudoku["tcp"]["Echo"])))
        ctl, mixed, backend = free_ports(3)
        server = {
            "mixed-port": mixed, "mode": "rule", "find-process-mode": "off",
            "listeners": [{"name": "authority", "type": "sudoku", "listen": LOOPBACK, "port": backend,
                           "key": sudoku["PUBLIC_KEY"], "httpmask": {"mode": "auto", "path-root": "authority"}}],
            "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(daemon(reference, json.dumps(server), ctl, mixed, env=carrier["PROXY_ENV"]))
        sudoku["wait_for_listener"](backend)
        for index, binary in enumerate(filter(None, binaries)):
            binary = str(Path(binary).resolve())
            work = directory / str(index)
            work.mkdir()
            fallback = work / "fallback"
            env = carrier["PROXY_ENV"] | {
                "SSL_CERT_FILE": str(ca), "DISABLE_SYSTEM_CA": "false", "DISABLE_EMBED_CA": "true",
                "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
            }
            for mode in ("stream", "poll"):
                for host in (PERCENT_HOST, *INVALID_HOSTS):
                    check_http1(binary, backend, endpoint, env, mode, host, redirected=False, via_proxy=False)
            for host in (PERCENT_HOST, INVALID_HOST):
                for redirected, via_proxy in ((True, False), (False, True), (True, True)):
                    check_http1(binary, backend, endpoint, env, "stream", host,
                                redirected=redirected, via_proxy=via_proxy)
                check_connect(binary, backend, endpoint, env, cert, key, host)
                check_http2(binary, work, relay_executable, backend, endpoint, env, cert, key, host)
            assert not fallback.exists() or not fallback.read_bytes(), fallback


if __name__ == "__main__":
    main()
