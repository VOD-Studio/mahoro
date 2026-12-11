#!/usr/bin/env python3
"""Verify Sudoku split TCP and UDP through environment-selected proxy carriers."""

import argparse
from base64 import b64encode
from contextlib import ExitStack, suppress
import json
from pathlib import Path
from queue import SimpleQueue
import runpy
from select import select
import socket
import socketserver
import ssl
import tempfile
import time
import traceback
from urllib.parse import parse_qs, quote, urlsplit


CASES = Path(__file__).resolve().parent
tls_case = runpy.run_path(str(CASES / "sudoku-split-tls-parity.py"))
sudoku = tls_case["sudoku"]
LOOPBACK, HOST = tls_case["LOOPBACK"], tls_case["HOST"]
PATH_ROOT = "env-proxy-cover"
USER, PASSWORD = b"fixture-user", b"proxy:p@ss"
BASIC_AUTH = b"Basic " + b64encode(USER + b":" + PASSWORD)
PROXY_ENV = dict.fromkeys((
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy",
    "ALL_PROXY", "all_proxy", "REQUEST_METHOD",
), "")
PROFILES = {
    "absolute-http": ("http", "stream", False, False, None),
    "absolute-http-large-port": ("http", "stream", False, False, 65536),
    "https-connect": ("connect", "poll", True, False, None),
    "https-connect-large-port": ("connect", "poll", True, False, 65536),
    "socks5h": ("socks5h", "stream", False, False, None),
    "no-proxy": ("http", "poll", False, False, None),
    "nested-https-connect": ("connect", "stream", True, True, None),
}
daemon, free_ports, serving, read = (sudoku[name] for name in ("daemon", "free_ports", "serving", "read"))


def http_head(stream):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        part = stream.recv(4096)
        if not part:
            raise EOFError
        data.extend(part)
        assert len(data) <= 32 * 1024, "HTTP proxy header exceeds fixture limit"
    head, _, remainder = bytes(data).partition(b"\r\n\r\n")
    line, *fields = head.split(b"\r\n")
    method, target, version = line.split()
    headers = [(name, value.strip()) for name, value in (field.split(b":", 1) for field in fields)]
    return method, target, version, headers, remainder


def bridge(left, right):
    peers = {left: right, right: left}
    while peers:
        ready = [stream for stream in peers if isinstance(stream, ssl.SSLSocket) and stream.pending()]
        if not ready:
            ready, _, _ = select(list(peers), [], [], 20)
        if not ready:
            return
        for stream in ready:
            data = stream.recv(65536)
            if data:
                peers[stream].sendall(data)
            else:
                with suppress(OSError):
                    peers.pop(stream).shutdown(socket.SHUT_WR)


class Relay(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, backend, role, context=None, authority=None):
        self.backend = backend
        self.authority = authority
        self.role = role
        self.context = context
        self.events = []
        self.accepted = 0
        self.errors = SimpleQueue()
        self.transport_errors = SimpleQueue()
        super().__init__((LOOPBACK, 0), RelayHandler)

    @property
    def destination(self):
        authority = self.authority if self.authority is not None else f"{HOST}:{self.backend[1]}"
        return authority.encode()

    def get_request(self):
        connection = super().get_request()
        self.accepted += 1
        return connection

    def handle_error(self, _request, _client_address):
        self.errors.put(traceback.format_exc())

    def check_errors(self):
        if not self.errors.empty():
            raise AssertionError(self.errors.get_nowait())


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        try:
            if self.server.context:
                with self.server.context.wrap_socket(self.request, server_side=True) as stream:
                    self.accept(stream, stream.fixture_sni)
            else:
                self.accept(self.request, None)
        except (OSError, EOFError) as error:
            self.server.transport_errors.put(str(error))

    def forward(self, stream, prefix=b"", established=b""):
        with socket.create_connection(self.server.backend, timeout=15) as backend:
            if established:
                stream.sendall(established)
            if prefix:
                backend.sendall(prefix)
            bridge(stream, backend)

    def accept(self, stream, sni):
        if self.server.role == "socks5h":
            self.accept_socks(stream)
            return
        method, target, version, headers, remainder = http_head(stream)
        fields = {name.lower(): value for name, value in headers}
        authorization = [value for name, value in headers if name.lower() == b"proxy-authorization"]
        role = self.server.role
        if role == "origin":
            assert not authorization and BASIC_AUTH not in fields.values(), "proxy credentials reached the origin"
        else:
            assert authorization == [BASIC_AUTH], "missing or incorrect HTTP proxy credentials"
            assert fields.get(b"host") == self.server.destination, "proxy request used the wrong Host"
        path = urlsplit(target)
        if role == "connect":
            assert (method, target, version) == (b"CONNECT", self.server.destination, b"HTTP/1.1")
            self.server.events.append(("connect", sni))
            self.forward(stream, remainder, b"HTTP/1.1 200 Connection Established\r\n\r\n")
            return
        if role == "http":
            assert path.scheme == b"http" and path.netloc == self.server.destination, "expected HTTP absolute form"
            self.server.events.append(("absolute", sni))
            target = path.path + (b"?" + path.query if path.query else b"")
            headers = [(name, value) for name, value in headers if name.lower() != b"proxy-authorization"]
        else:
            assert not path.scheme and target.startswith(b"/"), "expected origin form after the proxy"
            self.server.events.append((method, path, fields.get(b"x-sudoku-tunnel"), fields.get(b"host"), sni))
        header = b" ".join((method, target, version)) + b"\r\n"
        header += b"".join(name + b": " + value + b"\r\n" for name, value in headers)
        self.forward(stream, header + b"\r\n" + remainder)

    def accept_socks(self, stream):
        version, size = read(stream, 2)
        assert version == 5 and 2 in read(stream, size), "missing SOCKS5 username/password negotiation"
        stream.sendall(b"\x05\x02")
        version, size = read(stream, 2)
        username = read(stream, size)
        password = read(stream, read(stream, 1)[0])
        assert (version, username, password) == (1, USER, PASSWORD), "incorrect SOCKS5 proxy credentials"
        stream.sendall(b"\x01\x00")
        assert read(stream, 4) == b"\x05\x01\x00\x03", "expected SOCKS5 CONNECT with remote DNS"
        hostname = read(stream, read(stream, 1)[0])
        port = int.from_bytes(read(stream, 2))
        assert (hostname, port) == (HOST.encode(), self.server.backend[1]), "incorrect SOCKS5 tunnel destination"
        self.server.events.append(("remote-domain", None))
        self.forward(stream, established=b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")


def tls_context(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["http/1.1"])

    def record_sni(stream, server_name, _context):
        stream.fixture_sni = server_name

    context.set_servername_callback(record_sni)
    return context


def check_udp(mixed, ctl, ports, name, endpoint):
    udp = sudoku["udp"]
    with ExitStack() as stack:
        client = udp["start_client"](stack)
        first, second = (udp["target"](LOOPBACK, port) for port in ports)
        udp["exchange"](client, mixed, first, bytes(range(256)) * 31)
        udp["exchange"](client, mixed, second, b"")
        udp["exchange"](client, mixed, udp["target"]("udp-target.test", ports[0]), b"host", origin=first)
        tracker = udp["connection"](ctl, client)
        assert tracker["chains"] == [name, "Choose"], tracker
        assert tracker["metadata"]["remoteDestination"] == endpoint, tracker


def connect_when_running(mixed, tcp_port, origin, proxy):
    # The Go controller and listener can start before the tunnel accepts routed connections.
    deadline = time.monotonic() + 3
    while True:
        try:
            sudoku["connect_tcp"](mixed, tcp_port)
            return
        except (AssertionError, OSError):
            if origin.accepted or proxy.accepted or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def check(binary, name, certs, directory, backend_port, tcp_port, udp_ports):
    role, mode, target_tls, proxy_tls, authority_port = PROFILES[name]
    ca, cert, key = certs
    ctl, mixed = free_ports(2)
    fallback = directory / "fallback"
    env = PROXY_ENV | {
        "SSL_CERT_FILE": str(ca), "DISABLE_SYSTEM_CA": "false", "DISABLE_EMBED_CA": "true",
        "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
    }
    with ExitStack() as stack:
        origin = Relay((LOOPBACK, backend_port), "origin", tls_context(cert, key) if target_tls else None)
        target_port = stack.enter_context(serving(origin))
        authority = f"{HOST}:{authority_port if authority_port is not None else target_port}"
        proxy_context = tls_context(cert, key) if proxy_tls else None
        proxy = Relay((LOOPBACK, target_port), role, proxy_context, authority=authority)
        proxy_port = stack.enter_context(serving(proxy))
        scheme = "socks5h" if role == "socks5h" else ("https" if proxy_tls else "http")
        setting = "HTTPS_PROXY" if target_tls else "HTTP_PROXY"
        env[setting] = f"{scheme}://{USER.decode()}:{quote(PASSWORD, safe='')}@{LOOPBACK}:{proxy_port}"
        direct = name == "no-proxy"
        if direct:
            env["NO_PROXY"] = authority
        endpoint = LOOPBACK if direct else "127.0.0.2"
        client = {
            "mixed-port": mixed, "mode": "rule", "log-level": "debug", "find-process-mode": "off",
            "proxies": [{"name": name, "type": "sudoku", "server": endpoint,
                         "port": target_port, "key": sudoku["MASTER_KEY"],
                         "httpmask": {"mode": mode, "multiplex": "off", "path-root": PATH_ROOT,
                                      "host": authority, "tls": target_tls}}],
            "hosts": {"udp-target.test": LOOPBACK},
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": [name]}],
            "rules": ["MATCH,Choose"],
        }
        stack.enter_context(daemon(binary, json.dumps(client), ctl, mixed, env=env))
        try:
            connect_when_running(mixed, tcp_port, origin, proxy)
            check_udp(mixed, ctl, udp_ports, name, endpoint)
        except Exception:
            for relay in (proxy, origin):
                print(f"{name} {relay.role} relay accepted {relay.accepted} socket(s)", flush=True)
                while not relay.transport_errors.empty():
                    print(f"{name} {relay.role} relay: {relay.transport_errors.get_nowait()}", flush=True)
            raise
        finally:
            origin.check_errors()
            proxy.check_errors()
        if direct:
            assert proxy.accepted == 0, "NO_PROXY opened an environment proxy connection"
        else:
            event = {"http": "absolute", "connect": "connect", "socks5h": "remote-domain"}[role]
            assert proxy.events and all(item == (event, HOST if proxy_tls else None) for item in proxy.events), proxy.events
        phases = []
        for method, path, actual_mode, host, sni in list(origin.events):
            assert (actual_mode, host, sni) == (mode.encode(), authority.encode(), HOST if target_tls else None)
            phases.append((method.decode(), path.path.decode(), mode, {
                key: values[0] for key, values in parse_qs(path.query.decode()).items()
            }, False))
        sessions, tokens = sudoku["split_phases"](phases, PATH_ROOT, mode)
        assert len(sessions) == len(tokens) == 2, "expected distinct TCP and UDP split sessions"
        assert all(session.get("ed") for session in sessions), "expected early KIP in both authorizations"
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: Sudoku {mode} {name} TCP and UDP passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--case", action="append", choices=PROFILES)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-sudoku-env-proxy-")))
        certs = tls_case["certificates"](directory)
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), sudoku["tcp"]["Echo"])))
        udp_ports = [stack.enter_context(serving(sudoku["UdpEndpoint"]((LOOPBACK, 0), sudoku["udp"]["Echo"])))
                     for _ in range(2)]
        ctl, mixed, backend_port = free_ports(3)
        server = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
            "proxies": [{"name": "Relay", "type": "direct"}],
            "rules": ["IN-TYPE,INNER,Relay", "MATCH,REJECT"],
            "listeners": [{"name": "split-proxy", "type": "sudoku", "listen": LOOPBACK,
                           "port": backend_port, "key": sudoku["PUBLIC_KEY"], "proxy": "Relay",
                           "httpmask": {"mode": "auto", "path-root": PATH_ROOT}}],
        }
        stack.enter_context(daemon(original, json.dumps(server), ctl, mixed, env=PROXY_ENV))
        sudoku["wait_for_listener"](backend_port)
        binaries = [original] if args.reference_only else [original, args.build, args.front_door]
        for index, binary in enumerate(filter(None, binaries)):
            for name in args.case or PROFILES:
                case = directory / f"{index}-{name}"
                case.mkdir(exist_ok=True)
                check(str(Path(binary).resolve()), name, certs, case, backend_port, tcp_port, udp_ports)


if __name__ == "__main__":
    main()
