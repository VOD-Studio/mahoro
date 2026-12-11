#!/usr/bin/env python3
"""Compare Sudoku proxy traffic with the pinned mihomo daemon."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, suppress
import json
import os
from queue import Queue
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
from threading import Condition
import time
from urllib.parse import parse_qs, urlsplit

tcp = runpy.run_path(str(Path(__file__).with_name("shadowsocks-tcp-parity.py")))
udp = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "snapshot")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
MASTER_KEY = "02" + "00" * 31
PUBLIC_KEY = "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"
CUSTOM = ["xpxvvpvv", "vxpvxvvp"]


class FallbackEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


class UdpEndpoint(socketserver.UDPServer):
    max_packet_size = 65535


class TlsRelay(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, backend, context):
        self.backend = backend
        self.context = context
        self.requests = Queue()
        self.strip_early = False
        super().__init__((LOOPBACK, 0), TlsRelayHandler)


class TlsRelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with suppress(OSError, asyncio.IncompleteReadError):
            asyncio.run(self.relay())

    async def relay(self):
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        transport, _ = await loop.connect_accepted_socket(
            lambda: protocol, self.request, ssl=self.server.context, ssl_shutdown_timeout=1,
        )
        client = asyncio.StreamWriter(transport, protocol, reader, loop)
        async with asyncio.timeout(8):
            server = None
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                tls = client.get_extra_info("ssl_object")
                self.server.requests.put((tls.fixture_sni, header))
                if self.server.strip_early:
                    line, rest = header.split(b"\r\n", 1)
                    method, target, version = line.split()
                    path, query = target.split(b"?", 1)
                    query = b"&".join(field for field in query.split(b"&") if not field.startswith(b"ed="))
                    header = b" ".join((method, path + b"?" + query, version)) + b"\r\n" + rest
                responses, server = await asyncio.open_connection(LOOPBACK, self.server.backend)
                server.write(header)
                await server.drain()
                tasks = [asyncio.create_task(self.copy(src, dst))
                         for src, dst in ((reader, server), (responses, client))]
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                await asyncio.gather(*done)
            finally:
                if server:
                    server.close()
                client.close()

    @staticmethod
    async def copy(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()


class SplitHttpRelay(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, backend, *, reject_stream=False):
        self.backend = backend
        self.reject_stream = reject_stream
        self.requests = []
        self.changed = Condition()
        super().__init__((LOOPBACK, 0), SplitHttpRelayHandler)

    def record(self, method, target, mode, rejected):
        url = urlsplit(target)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        if "ed" in query:
            query["ed"] = "<present>"
        with self.changed:
            self.requests.append((method, url.path, mode, query, rejected))
            self.changed.notify_all()

    def observed(self):
        with self.changed:
            return list(self.requests)

    def wait_for_pull(self, old_token):
        def new_pull_seen():
            return any(
                path.endswith("/stream") and not rejected and query.get("token", "") not in ("", old_token)
                for _, path, _, query, rejected in self.requests
            )

        with self.changed:
            assert self.changed.wait_for(new_pull_seen, timeout=8), self.requests


class SplitHttpRelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with suppress(OSError, TimeoutError, asyncio.IncompleteReadError):
            asyncio.run(self.relay())

    async def relay(self):
        loop = asyncio.get_running_loop()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        transport, _ = await loop.connect_accepted_socket(lambda: protocol, self.request)
        client = asyncio.StreamWriter(transport, protocol, reader, loop)
        server = None
        try:
            async with asyncio.timeout(8):
                header = await reader.readuntil(b"\r\n\r\n")
            line, *fields = header.decode("ascii").strip().split("\r\n")
            method, target, _ = line.split()
            headers = {
                name.lower(): value.strip()
                for name, value in (field.split(":", 1) for field in fields)
            }
            mode = headers.get("x-sudoku-tunnel", "")
            rejected = self.server.reject_stream and mode == "stream"
            self.server.record(method, target, mode, rejected)
            if rejected:
                client.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await client.drain()
                return
            responses, server = await asyncio.open_connection(LOOPBACK, self.server.backend)
            server.write(header)
            await server.drain()
            tasks = [
                asyncio.create_task(TlsRelayHandler.copy(src, dst))
                for src, dst in ((reader, server), (responses, client))
            ]
            _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if server:
                server.close()
            client.close()


def check_validation(binary):
    base = {"name": "sample", "type": "sudoku", "server": LOOPBACK, "port": 38401, "key": MASTER_KEY}
    cases = [
        ({}, None),
        ({"http-mask": False, "http-mask-mode": "stream"}, None),
        ({"padding-max": 3}, None),
        ({"padding-min": 95}, None),
        ({"httpmask": {"mode": "ws", "path-root": "/ws-cover/"}}, None),
        *[({"httpmask": {"mode": mode, "path-root": "/split/"}}, None)
          for mode in ("stream", "poll", "auto")],
        ({"multiplex": "bad", "http-mask-multiplex": "bad", "httpmask": {"multiplex": "auto"}}, None),
        ({"key": ""}, "key is required"),
        ({"port": 0}, "invalid port: 0"),
        ({"padding-min": 101}, "padding-min must be between 0 and 100"),
        ({"padding-min": 12, "padding-max": 6}, "must be >= padding-min"),
        ({"http-mask-mode": "bad"}, "invalid http-mask-mode"),
        ({"aead-method": "bad"}, "invalid aead-method"),
        ({"table-type": "bad"}, "table-type must be"),
        ({"path-root": "multi/path"}, "must be a single path segment"),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-validate-") as home:
        config = Path(home, "config.yaml")
        fallback = Path(home, "fallback")
        for options, error in cases:
            fallback.unlink(missing_ok=True)
            config.write_text(json.dumps({"proxies": [base | options]}))
            env = dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=str(fallback))
            result = subprocess.run(
                [binary, "-d", home, "-f", str(config), "-t"], timeout=10, check=False,
                capture_output=True, text=True, env=env,
            )
            output = result.stdout + result.stderr
            if error is None:
                assert result.returncode == 0, (options, output)
            else:
                assert result.returncode != 0 and error in output, (options, output)
            if error is None:
                assert not fallback.is_file() or not fallback.read_bytes(), output


def connect_tcp(mixed, port, data=PAYLOAD, *, half_close=True):
    with proxy_client(mixed, port, "socks5") as stream:
        assert read(stream, len(GREETING)) == GREETING
        stream.sendall(data)
        assert read(stream, len(data)) == data
        if half_close:
            stream.shutdown(socket.SHUT_WR)
            assert stream.recv(1) == b""


def check_udp_path(mixed, ctl, udp_ports, name):
    with ExitStack() as sockets:
        udp_client = udp["start_client"](sockets)
        first, second = (udp["target"](LOOPBACK, port) for port in udp_ports)
        udp["exchange"](udp_client, mixed, first, bytes(range(256)) * 31)
        udp["exchange"](udp_client, mixed, second, b"")
        domain = udp["target"]("udp-target.test", udp_ports[0])
        udp["exchange"](udp_client, mixed, domain, b"host", origin=first)
        tracker = udp["connection"](ctl, udp_client)
        assert tracker["chains"] == [name, "Choose"], tracker
        assert tracker["metadata"]["remoteDestination"] == LOOPBACK, tracker


def carrier_ids(ctl, relay_port):
    return {
        row["id"] for row in snapshot(ctl)["connections"] or []
        if row["chains"] == ["hop"] and row["metadata"]["network"] == "tcp"
        and row["metadata"]["destinationPort"] == str(relay_port)
    }


def wait_for_carrier(ctl, relay_port, previous=None):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        current = carrier_ids(ctl, relay_port)
        if len(current) == 1 and current != previous:
            return current
        time.sleep(0.02)
    raise AssertionError(f"expected one new carrier, got {carrier_ids(ctl, relay_port)}")


def wait_for_listener(port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise AssertionError(f"Sudoku listener did not bind port {port}")


def verify_fallback(port, raw, websocket):
    request = b"GET /health HTTP/1.1\r\nHost: fixture.test\r\n\r\n" + b"invalid-Sudoku-data"
    if raw:
        request = b"plain carrier data that must reach the fallback"
    if websocket:
        request = (
            b"GET /ws-cover/ws HTTP/1.1\r\nHost: fixture.test\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nAuthorization: Bearer invalid\r\n\r\n"
        )
    with socket.create_connection((LOOPBACK, port), timeout=5) as peer:
        peer.sendall(request)
        assert read(peer, len(request)) == request


def exercise(client_binary, listener_binary, original, tcp_port, udp_ports, fallback_port):
    variants = [
        ("raw-packed", {
            "aead-method": "chacha20-poly1305", "table-type": "up_entropy_down_ascii",
            "custom-tables": CUSTOM, "enable-pure-downlink": False, "padding-max": 7,
        }, {"http-mask": False, "ip-version": "ipv4"}, {"disable-http-mask": True}),
        ("legacy", {
            "aead-method": "aes-128-gcm", "table-type": "up_ascii_down_entropy",
            "custom-tables": CUSTOM, "enable-pure-downlink": True, "padding-min": 5,
        }, {"path-root": "/cover/"}, {"path-root": "/cover/"}),
        ("legacy-mux", {
            "aead-method": "none", "table-type": "prefer_ascii", "padding-max": 0,
        }, {"multiplex": "off", "http-mask-multiplex": "off", "httpmask": {"multiplex": "on"},
            "dialer-proxy": "hop"}, {}),
        ("ws", {
            "aead-method": "aes-128-gcm", "table-type": "up_ascii_down_entropy",
            "custom-tables": CUSTOM, "enable-pure-downlink": False, "padding-max": 7,
        }, {"httpmask": {"mode": "ws", "path-root": "/ws-cover/"}},
            {"httpmask": {"mode": "ws", "path-root": "/ws-cover/"}}),
        ("ws-mux", {"aead-method": "none", "padding-max": 0},
            {"httpmask": {"mode": "ws", "path-root": "/ws-cover/", "multiplex": "on"},
             "dialer-proxy": "hop"}, {"httpmask": {"mode": "ws", "path-root": "/ws-cover/"}}),
    ]
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_mixed, *ports = free_ports(6 + len(variants))
    proxies, listeners = [], []
    for (name, options, client, listener), port in zip(variants, ports, strict=True):
        shared = {"name": name, "type": "sudoku", "port": port} | options
        proxies.append(shared | {"server": LOOPBACK, "key": MASTER_KEY} | client)
        listeners.append(shared | {
            "listen": LOOPBACK, "key": PUBLIC_KEY, "fallback": f"{LOOPBACK}:{fallback_port}",
            "proxy": "Relay", "handshake-timeout": 1,
        } | listener)
    proxies.append({"name": "hop", "type": "socks5", "server": LOOPBACK, "port": hop_mixed})
    names = [name for name, *_ in variants]

    relay = json.dumps({
        "mixed-port": relay_mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "proxies": [{"name": "Relay", "type": "direct"}],
        "rules": ["IN-TYPE,INNER,Relay", "MATCH,REJECT"], "listeners": listeners,
    })
    client = json.dumps({
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "proxies": proxies, "hosts": {"udp-target.test": LOOPBACK},
        "proxy-groups": [{"name": "Choose", "type": "select", "proxies": names}], "rules": ["MATCH,Choose"],
    })
    hop = json.dumps({"mixed-port": hop_mixed, "mode": "direct", "log-level": "warning"})
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-parity-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(listener_binary, relay, relay_ctl, relay_mixed, env=env))
        for port in ports:
            wait_for_listener(port)
        stack.enter_context(daemon(original, hop, hop_ctl, hop_mixed))
        stack.enter_context(daemon(client_binary, client, ctl, mixed, env=env))

        for name, relay_port in zip(names, ports, strict=True):
            status, _, info = request(ctl, "GET", f"/proxies/{name}")
            assert status == 200 and info["type"] == "Sudoku" and info["udp"] and info["uot"], info
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            with proxy_client(mixed, tcp_port, "socks5") as stream:
                assert read(stream, len(GREETING)) == GREETING
                stream.sendall(PAYLOAD)
                assert read(stream, len(PAYLOAD)) == PAYLOAD
                tracked = tcp["get_connection"](ctl, stream, len(PAYLOAD), len(GREETING) + len(PAYLOAD))
                assert tracked["chains"] == [name, "Choose"], tracked
                rows = snapshot(relay_ctl)["connections"]
                matching = [
                    row for row in rows
                    if row["metadata"]["inboundName"] == name and row["metadata"]["type"] == "Sudoku"
                    and row["metadata"]["destinationPort"] == str(tcp_port)
                ]
                assert any(row["chains"] == ["Relay"] for row in matching), rows
                if name != "ws":
                    stream.shutdown(socket.SHUT_WR)
                    assert stream.recv(1) == b""

            if name.endswith("-mux"):
                with ThreadPoolExecutor(4) as parallel:
                    list(parallel.map(lambda i: connect_tcp(mixed, tcp_port, bytes([i]) * 70000), range(4)))
                old = wait_for_carrier(ctl, relay_port)
                assert request(ctl, "DELETE", "/connections/" + next(iter(old)))[0] == 204
                # The replacement carrier is dialed before the next logical stream.
                wait_for_carrier(ctl, relay_port, previous=old)
                connect_tcp(mixed, tcp_port)

            check_udp_path(mixed, ctl, udp_ports, name)
            verify_fallback(relay_port, raw=name == "raw-packed", websocket=name.startswith("ws"))
            print(f"{Path(client_binary).name} -> {Path(listener_binary).name}: {name} TCP, UDP and fallback passed", flush=True)

        assert request(ctl, "PUT", "/proxies/Choose", {"name": "raw-packed"})[0] == 204
        with proxy_client(mixed, tcp_port, "socks5") as held:
            assert read(held, len(GREETING)) == GREETING
            new_relay = json.loads(relay)
            new_relay["listeners"][0]["key"] = "sudoku-reloaded-key"
            assert request(relay_ctl, "PUT", "/configs", {"payload": json.dumps(new_relay)})[0] == 204
            held.sendall(b"preserved after reload")
            assert read(held, len(b"preserved after reload")) == b"preserved after reload"
            new_client = json.loads(client)
            new_client["proxies"][0]["key"] = "sudoku-reloaded-key"
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(new_client)})[0] == 204
            assert request(ctl, "PUT", "/proxies/Choose", {"name": "raw-packed"})[0] == 204
            connect_tcp(mixed, tcp_port)
        print(f"{Path(client_binary).name} -> {Path(listener_binary).name}: credential reload passed", flush=True)

        assert not fallback.exists() or not fallback.read_bytes(), fallback


def check_split_fallback(port, root, mode):
    ordinary = (
        f"GET /{root}/public?from=probe HTTP/1.1\r\nHost: fixture.test\r\n"
        "Authorization: Basic Zml4dHVyZTpjb3Zlcg==\r\n\r\n"
    ).encode() + b"ordinary cover bytes"
    rejected_token = (
        f"GET /{root}/stream?token=unknown HTTP/1.1\r\nHost: fixture.test\r\n"
        f"X-Sudoku-Tunnel: {mode}\r\nAuthorization: Bearer ordinary-cover\r\n\r\n"
    ).encode()
    rejected_early = (
        f"GET /{root}/session?ed=Zg HTTP/1.1\r\nHost: fixture.test\r\n"
        f"X-Sudoku-Tunnel: {mode}\r\n\r\n"
    ).encode()
    for probe in (ordinary, rejected_token, rejected_early):
        with socket.create_connection((LOOPBACK, port), timeout=5) as peer:
            peer.sendall(probe)
            assert read(peer, len(probe)) == probe


def check_empty_stream_upload(port):
    probe = (
        b"POST /cover-stream-empty/api/v1/upload HTTP/1.1\r\n"
        b"Host: fixture.test\r\nX-Sudoku-Tunnel: stream\r\nContent-Length: 0\r\n\r\n"
    )
    expected = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
        b"Transfer-Encoding: chunked\r\nCache-Control: no-store\r\nPragma: no-cache\r\n"
        b"Connection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n0\r\n\r\n"
    )
    with socket.create_connection((LOOPBACK, port), timeout=5) as peer:
        peer.sendall(probe)
        assert read(peer, len(expected)) == expected
        assert peer.recv(1) == b""


def split_phases(observations, root, expected_mode):
    paths = {
        ("GET", f"/{root}/session"),
        ("GET", f"/{root}/stream"),
        ("POST", f"/{root}/api/v1/upload"),
    }
    accepted = [(method, path, query) for method, path, mode, query, rejected in observations if not rejected]
    assert accepted and all((method, path) in paths for method, path, _ in accepted), observations
    assert all(mode == expected_mode for _, _, mode, _, rejected in observations if not rejected), observations
    sessions = [query for _, path, query in accepted if path.endswith("/session")]
    pulls = {query.get("token") for _, path, query in accepted if path.endswith("/stream")}
    uploads = [
        query for _, path, query in accepted
        if path.endswith("/upload") and "fin" not in query and "close" not in query
    ]
    assert sessions and pulls and None not in pulls and uploads, observations
    assert all(query.get("seq", "").isdigit() and int(query["seq"]) > 0 for query in uploads), observations
    return sessions, pulls


def check_split_httpmask(binary, listener_binary, tcp_port, udp_ports, fallback_port):
    variants = (
        ("stream-auto", "stream", "auto", False),
        ("stream-mux", "stream", "on", False),
        ("poll-auto", "poll", "auto", False),
        ("poll-mux", "poll", "on", False),
        ("auto-stream", "auto", "off", False),
        ("auto-poll", "auto", "auto", True),
    )
    ctl, mixed, relay_ctl, relay_mixed, stream_one_port, *ports = free_ports(5 + len(variants))
    proxies, listeners, cases = [], [], []
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-split-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        for (name, mode, mux, reject_stream), port in zip(variants, ports, strict=True):
            root = f"cover-{name}"
            mask = {"mode": mode, "path-root": f"/{root}/"}
            options = {
                "name": name, "type": "sudoku", "aead-method": "aes-128-gcm",
                "table-type": "up_ascii_down_entropy", "custom-tables": CUSTOM, "padding-max": 7,
            }
            relay = SplitHttpRelay(port, reject_stream=reject_stream)
            client_port = stack.enter_context(serving(relay))
            proxies.append(options | {
                "server": LOOPBACK, "port": client_port, "key": MASTER_KEY,
                "httpmask": mask | {"multiplex": mux},
            })
            listeners.append(options | {
                "listen": LOOPBACK, "port": port, "key": PUBLIC_KEY, "httpmask": mask,
                "fallback": f"{LOOPBACK}:{fallback_port}", "proxy": "Relay",
            })
            cases.append((name, relay, port, root, mode, mux, reject_stream))
        listeners.append({
            "name": "stream-empty", "type": "sudoku", "listen": LOOPBACK, "port": stream_one_port,
            "key": PUBLIC_KEY, "httpmask": {"mode": "stream", "path-root": "/cover-stream-empty/"},
        })

        names = [case[0] for case in cases]
        server_config = json.dumps({
            "mixed-port": relay_mixed, "mode": "rule", "log-level": "warning",
            "find-process-mode": "off", "proxies": [{"name": "Relay", "type": "direct"}],
            "rules": ["IN-TYPE,INNER,Relay", "MATCH,REJECT"], "listeners": listeners,
        })
        client_config = json.dumps({
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
            "proxies": proxies, "hosts": {"udp-target.test": LOOPBACK},
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": names}],
            "rules": ["MATCH,Choose"],
        })
        stack.enter_context(daemon(listener_binary, server_config, relay_ctl, relay_mixed, env=env))
        for port in (*ports, stream_one_port):
            wait_for_listener(port)
        check_empty_stream_upload(stream_one_port)
        print(f"{Path(listener_binary).name}: tokenless stream upload sent the empty chunk terminator", flush=True)
        stack.enter_context(daemon(binary, client_config, ctl, mixed, env=env))

        for name, relay, backend, root, mode, mux, reject_stream in cases:
            expected = ("poll" if reject_stream else "stream") if mode == "auto" else mode
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            with proxy_client(mixed, tcp_port, "socks5") as stream:
                assert read(stream, len(GREETING)) == GREETING
                stream.sendall(PAYLOAD)
                assert read(stream, len(PAYLOAD)) == PAYLOAD
                tracked = tcp["get_connection"](ctl, stream, len(PAYLOAD), len(GREETING) + len(PAYLOAD))
                assert tracked["chains"] == [name, "Choose"], tracked
                rows = snapshot(relay_ctl)["connections"]
                assert any(
                    row["metadata"]["inboundName"] == name
                    and row["metadata"]["type"] == "Sudoku"
                    and row["metadata"]["destinationPort"] == str(tcp_port)
                    and row["chains"] == ["Relay"]
                    for row in rows
                ), rows
                stream.shutdown(socket.SHUT_WR)
                assert stream.recv(1) == b""

            with ThreadPoolExecutor(3) as parallel:
                list(parallel.map(lambda i: connect_tcp(mixed, tcp_port, bytes([i]) * 70000), range(3)))
            observations = relay.observed()
            sessions, tokens = split_phases(observations, root, expected)
            expected_sessions = 1 if mux == "on" else 4
            assert len(sessions) == len(tokens) == expected_sessions, observations
            # The shared HTTP client in multiplex:auto performs KIP after authorization.
            assert all(bool(query.get("ed")) == (mux != "auto") for query in sessions), observations
            if reject_stream:
                authorize_modes = [(wire_mode, rejected) for _, path, wire_mode, _, rejected in observations
                                   if path.endswith("/session")]
                assert authorize_modes[0] == ("stream", True), observations
                assert authorize_modes.count(("stream", True)) == expected_sessions, observations
                assert authorize_modes.count(("poll", False)) == expected_sessions, observations
                assert len(authorize_modes) == expected_sessions * 2, observations
            else:
                assert all(not rejected for *_, rejected in observations), observations

            if mux == "on":
                token = next(iter(tokens))
                close_path = f"/{root}/api/v1/upload?token={token}&close=1"
                response = request(backend, "POST", close_path, auth=None,
                                   headers={"X-Sudoku-Tunnel": expected})
                assert response[0] == 200, response
                relay.wait_for_pull(token)
                connect_tcp(mixed, tcp_port)

            check_udp_path(mixed, ctl, udp_ports, name)
            check_split_fallback(backend, root, expected)
            observed_mode = "stream rejected, poll accepted" if reject_stream else expected
            recovery = ", warm recovery" if mux == "on" else ""
            print(
                f"{Path(binary).name} -> {Path(listener_binary).name}: {name} ({observed_mode}) "
                f"TCP, UDP, prefixed paths, {expected_sessions} TCP session(s){recovery} and fallback passed",
                flush=True,
            )
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def check_websocket_tls(binary, listener_binary, tcp_port):
    ctl, mixed, relay_ctl, relay_mixed, relay_port = free_ports(5)
    host = "mask.fixture.test"
    path = "wss-cover"
    options = {"name": "tls-ws", "type": "sudoku", "port": relay_port, "httpmask": {"mode": "ws", "path-root": path}}
    listener = {"mixed-port": relay_mixed, "mode": "direct", "log-level": "warning", "listeners": [options | {"key": PUBLIC_KEY, "listen": LOOPBACK}]}
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-wss-") as home, ExitStack() as stack:
        ca, ca_key, cert, key, csr, extensions, fallback = (
            Path(home, name)
            for name in ("ca.pem", "ca.key", "cert.pem", "key.pem", "leaf.csr", "leaf.ext", "fallback")
        )
        extensions.write_text(f"basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{host}\n")
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=Sudoku WSS fixture", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", str(ca_key), "-out", str(ca),
        ], check=True, capture_output=True, timeout=8)
        subprocess.run([
            "openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={host}",
            "-keyout", str(key), "-out", str(csr),
        ], check=True, capture_output=True, timeout=8)
        subprocess.run([
            "openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
            "-set_serial", "1", "-days", "1", "-extfile", str(extensions), "-out", str(cert),
        ], check=True, capture_output=True, timeout=8)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)

        def record_sni(tls, server_name, _context):
            tls.fixture_sni = server_name

        ctx.set_servername_callback(record_sni)
        relay = TlsRelay(relay_port, ctx)
        tls_port = stack.enter_context(serving(relay))
        env = {"SSL_CERT_FILE": str(ca), "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(listener_binary, json.dumps(listener), relay_ctl, relay_mixed, env=env))
        wait_for_listener(relay_port)
        client = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "rules": ["MATCH,tls-ws"],
            "proxies": [options | {"key": MASTER_KEY, "server": LOOPBACK, "httpmask": {
                "mode": "ws", "tls": True, "host": f"{host}:{tls_port}", "path-root": path,
            }}],
        }
        stack.enter_context(daemon(binary, json.dumps(client), ctl, mixed, env=env))
        response = request(ctl, "PUT", "/configs", {"payload": json.dumps(client)})
        assert response[0] == 204, (binary, response)
        connect_tcp(mixed, tcp_port, half_close=False)
        sni, wire = relay.requests.get(timeout=3)
        line, *headers = wire.decode().split("\r\n")
        method, target, version = line.split()
        headers = {name.lower(): value.strip() for name, value in (line.split(":", 1) for line in headers if line)}
        query = parse_qs(urlsplit(target).query)
        assert (method, urlsplit(target).path, version) == ("GET", f"/{path}/ws", "HTTP/1.1"), line
        assert (sni, headers["host"]) == (host, f"{host}:{tls_port}"), (sni, headers)
        assert headers["authorization"] == "Bearer " + query["auth"][0] and query["ed"][0], query
        relay.strip_early = True
        connect_tcp(mixed, tcp_port, half_close=False)
        relay.requests.get(timeout=3)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(
        f"{Path(binary).name} -> {Path(listener_binary).name}: "
        "Sudoku WSS trust, host/port override and handshake with and without early data passed",
        flush=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--direction", choices=("outbound", "inbound", "both"), default="both")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    check_validation(original)
    with ExitStack() as resources:
        tcp_peer = resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
        fallback = resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), FallbackEcho)))
        udp_ports = [resources.enter_context(serving(UdpEndpoint((LOOPBACK, 0), udp["Echo"]))) for _ in range(2)]
        endpoint_args = (original, tcp_peer, udp_ports, fallback)
        exercise(original, original, *endpoint_args)
        check_websocket_tls(original, original, tcp_peer)
        check_split_httpmask(original, original, tcp_peer, udp_ports, fallback)
        if args.reference_only:
            return
        for path in (args.build, args.front_door):
            if not path:
                continue
            binary = str(Path(path).resolve())
            check_validation(binary)
            if args.direction in ("outbound", "both"):
                exercise(binary, original, *endpoint_args)
                check_websocket_tls(binary, original, tcp_peer)
                check_split_httpmask(binary, original, tcp_peer, udp_ports, fallback)
            if args.direction in ("inbound", "both"):
                exercise(original, binary, *endpoint_args)
                check_websocket_tls(original, binary, tcp_peer)
                check_split_httpmask(original, binary, tcp_peer, udp_ports, fallback)
            if args.direction == "both":
                exercise(binary, binary, *endpoint_args)
                check_split_httpmask(binary, binary, tcp_peer, udp_ports, fallback)


if __name__ == "__main__":
    main()
