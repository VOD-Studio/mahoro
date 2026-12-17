#!/usr/bin/env python3
"""Compare the named Hysteria 2 Realm listener with fixed-version Mihomo."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from urllib.parse import quote, urlencode


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
mtls = runpy.run_path(str(CASES / "controller-mtls-parity.py"))
ech = runpy.run_path(str(CASES / "controller-ech-parity.py"))
hysteria = runpy.run_path(str(CASES / "hysteria2-outbound-parity.py"))
daemon, free_ports, control = (controller[name] for name in ("daemon", "free_ports", "request"))
TOKEN = "fixture-realm-token"
LOOPBACK = "127.0.0.1"
ADDRESS_A = ["127.0.0.1:41744", "[2001:db8::21]:443", "[fe80::1%eth0]:0"]
ADDRESS_B = ["127.0.0.1:41745"]
NONCE = "00" * 16
OBFS = "ab" * 32


@contextmanager
def exchange(port, method, path, data=None, token=None, headers=None, *, host=LOOPBACK, tls=None, timeout=13):
    if tls:
        conn = http.client.HTTPSConnection(host, port, context=tls, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    extra = dict(headers or {})
    if token is not None:
        extra["Authorization"] = f"Bearer {token}"
    try:
        conn.request(method, path, json.dumps(data) if isinstance(data, dict) else data, extra)
        yield conn.getresponse()
    finally:
        conn.close()


def request(port, method, path, data=None, token=None, headers=None, **options):
    with exchange(port, method, path, data, token, headers, **options) as response:
        body = response.read()
        if body:
            assert response.getheader("Content-Type") == "application/json", response.headers
        return response.status, json.loads(body) if body else None


def error(status, code, message):
    return status, {"error": code, "message": message}


def event(response):
    prefix = response.readline()
    assert prefix.startswith(b"event: "), prefix
    payload = response.readline()
    assert payload.startswith(b"data: "), payload
    assert response.readline() == b"\n"
    return prefix[7:].strip().decode(), json.loads(payload[6:])


def register(port, realm, addresses=ADDRESS_A, **options):
    status, result = request(port, "POST", f"/v1/{realm}", {"addresses": addresses}, TOKEN, **options)
    assert status == 200 and result["ttl"] == 60, (status, result)
    token = result["session_id"]
    assert re.fullmatch("[0-9a-f]{32}", token), token
    return token


def config(port, mixed, **options):
    return {
        "mixed-port": mixed, "ipv6": True, "listeners": [
            {"type": "hysteria2-realm", "name": "REALM", "listen": LOOPBACK, "port": port,
             "token": TOKEN, **options},
        ],
    }


def exercise_api(binary, env):
    ctl, mixed, primary, secondary = free_ports(4)
    raw = config(f"{primary},{secondary}", mixed, **{
        "max-realms": 2, "max-realms-per-ip": 1, "trusted-proxy-header": "X-Client",
    })
    path = "/v1/Alpha_1"
    token_data = {"addresses": ADDRESS_A}
    wrong_bearer = error(401, "invalid_token", "invalid realm token")
    wrong_session = error(401, "invalid_token", "invalid session token")
    bad_json = error(400, "bad_request", "invalid json")
    unknown = error(404, "not_found", "unknown path")
    request_body = {"addresses": ADDRESS_B, "nonce": NONCE, "obfs": OBFS}
    with daemon(binary, json.dumps(raw), ctl, mixed, env=env), ThreadPoolExecutor() as workers:
        assert request(primary, "GET", "/") == unknown
        assert request(primary, "POST", path + "/", token_data, TOKEN) == unknown
        assert request(primary, "GET", path) == error(405, "bad_request", "method not allowed")
        assert request(primary, "FIXTURE", "/unknown") == error(405, "bad_request", "method not allowed")
        assert request(primary, "POST", "/v1/invalid%41", {}, "wrong") == error(
            400, "bad_request", "invalid realm name")
        assert request(primary, "POST", path, b"{", "wrong") == wrong_bearer
        assert request(primary, "GET", f"{path}/events", token=TOKEN) == wrong_session
        assert request(primary, "POST", path, b"x" * 4097, TOKEN) == bad_json
        assert request(primary, "POST", path, b" " * 4096 + b"{}", TOKEN) == bad_json
        assert request(primary, "POST", path, b'{"addresses":4,"ADDRESSES":["127.0.0.1:80"]}', TOKEN) == bad_json
        assert request(primary, "POST", path, {"addresses": []}, TOKEN) == error(
            400, "bad_request", "at least one address required")
        assert request(primary, "POST", path, {"addresses": ["127.0.0.1:65536"]}, TOKEN) == error(
            400, "bad_request", "invalid address: 127.0.0.1:65536")
        assert request(primary, "POST", path, {"addresses": ADDRESS_B * 9}, TOKEN) == error(
            400, "bad_request", "too many addresses (max 8)")
        status, result = request(primary, "POST", path,
                                 b'{"addresses":null,"ADDRESSES":' + json.dumps(ADDRESS_A).encode() + b"}" * 4097,
                                 TOKEN, {"X-Client": "[::ffff:192.0.2.1]:17, 192.0.2.200"})
        assert status == 200 and result["ttl"] == 60, (status, result)
        session = result["session_id"]
        assert re.fullmatch("[0-9a-f]{32}", session), session
        assert request(secondary, "POST", path, token_data, TOKEN) == error(
            409, "realm_taken", "realm already registered")
        assert request(secondary, "POST", "/v1/beta", token_data, TOKEN,
                       {"X-Client": "192.0.2.1"}) == error(429, "ip_limit_reached", "per-ip realm limit reached")
        beta = register(secondary, "beta", headers={"X-Client": "192.0.2.2"})
        assert request(primary, "POST", "/v1/gamma", token_data, TOKEN,
                       {"X-Client": "192.0.2.3"}) == error(429, "realm_limit_reached", "global realm limit reached")
        assert request(primary, "DELETE", path, token=beta) == wrong_session
        assert request(secondary, "POST", f"{path}/heartbeat", b'{"addresses":[]}', session) == error(
            400, "bad_request", "at least one address required")
        assert request(secondary, "POST", f"{path}/heartbeat", token=session) == (200, {"ttl": 60})
        assert control(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(raw)})[0] == 204

        with exchange(primary, "GET", f"{path}/events", token=session) as events:
            assert events.status == 200
            assert events.getheader("Content-Type") == "text/event-stream"
            assert events.getheader("Cache-Control") == "no-cache"
            assert events.getheader("Connection") == "keep-alive"
            assert event(events) == ("heartbeat_ack", {"ttl": 60})
            assert request(secondary, "POST", f"{path}/heartbeat", {"addresses": ADDRESS_B}, session) == (200, {"ttl": 60})
            assert event(events) == ("heartbeat_ack", {"ttl": 60})
            assert request(secondary, "POST", f"{path}/connect", {**request_body, "nonce": "invalid"}, TOKEN) == error(
                400, "bad_request", "nonce must be 32 hex characters")
            assert request(secondary, "POST", f"{path}/connect", {**request_body, "obfs": "G" * 64}, TOKEN) == error(
                400, "bad_request", "obfs must be valid hex")
            future = workers.submit(request, secondary, "POST", f"{path}/connect", request_body, TOKEN)
            assert event(events) == ("punch", request_body)
            assert request(secondary, "POST", f"{path}/connect", request_body, TOKEN) == error(
                503, "rate_limited", "too many in-flight connect attempts")
            reply = f"{path}/connects/{NONCE}"
            assert request(primary, "POST", reply, token_data, TOKEN) == wrong_session
            assert request(primary, "POST", reply, token_data, session) == (204, None)
            assert future.result(timeout=3) == (200, {**request_body, "addresses": ADDRESS_A})
            assert request(primary, "POST", reply, token_data, session) == error(
                404, "attempt_not_found", "no pending attempt for nonce")

            canceled = http.client.HTTPConnection(LOOPBACK, secondary, timeout=3)
            try:
                canceled.request("POST", f"{path}/connect", json.dumps(request_body),
                                 {"Authorization": f"Bearer {TOKEN}"})
                assert event(events) == ("punch", request_body)
            finally:
                canceled.close()

            def reuse_nonce():
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    result = request(secondary, "POST", f"{path}/connect", request_body, TOKEN)
                    if result[0] != 503:
                        return result
                    time.sleep(0.02)
                raise AssertionError("disconnect did not free the pending nonce")

            recycled = workers.submit(reuse_nonce)
            assert event(events) == ("punch", request_body)
            assert request(primary, "POST", reply, token_data, session) == (204, None)
            assert recycled.result(timeout=3) == (200, {**request_body, "addresses": ADDRESS_A})

            before = time.monotonic()
            fallback = workers.submit(request, primary, "POST", f"{path}/connect", request_body, TOKEN)
            assert event(events) == ("punch", request_body)
            assert fallback.result(timeout=12) == (200, {**request_body, "addresses": ADDRESS_B})
            assert 9.5 <= time.monotonic() - before < 12

            future = workers.submit(request, secondary, "POST", f"{path}/connect", request_body, TOKEN)
            assert event(events) == ("punch", request_body)
            assert request(primary, "DELETE", path, token=session) == (204, None)
            assert future.result(timeout=3) == error(404, "realm_not_found", "realm not registered")
            assert events.readline() == b""

        assert request(secondary, "POST", f"{path}/heartbeat", token=session) == wrong_session
        assert request(secondary, "POST", f"{path}/connect", request_body, TOKEN) == error(
            404, "realm_not_found", "realm not registered")
        replacement = register(primary, "Alpha_1", headers={"X-Client": "192.0.2.1"})
        assert replacement != session
        for _ in range(16):
            assert request(primary, "POST", f"{path}/heartbeat", token=replacement) == (200, {"ttl": 60})
        assert request(secondary, "POST", f"{path}/connect", request_body, TOKEN) == error(
            503, "rate_limited", "server event buffer full")
        with exchange(secondary, "GET", f"{path}/events", token=replacement) as events:
            assert event(events) == ("heartbeat_ack", {"ttl": 60})
        assert request(primary, "DELETE", "/v1/beta", token=beta) == (204, None)
        assert request(primary, "DELETE", path, token=replacement) == (204, None)

        kept_session = register(primary, "kept")
        keepalive = http.client.HTTPConnection(LOOPBACK, secondary, timeout=3)
        try:
            def heartbeat_kept():
                keepalive.request("POST", "/v1/kept/heartbeat", headers={"Authorization": f"Bearer {kept_session}"})
                reply = keepalive.getresponse()
                assert reply.status == 200 and json.loads(reply.read()) == {"ttl": 60}

            heartbeat_kept()
            with exchange(primary, "GET", "/v1/kept/events", token=kept_session) as events:
                assert event(events) == ("heartbeat_ack", {"ttl": 60})
                raw["listeners"][0]["token"] = "replacement-token"
                assert control(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(raw)})[0] == 204
                assert request(secondary, "POST", "/v1/kept/heartbeat", token=kept_session) == wrong_session
                heartbeat_kept()
                assert event(events) == ("heartbeat_ack", {"ttl": 60})
        finally:
            keepalive.close()
    print(f"{binary}: Realm API, shared ports, stream events, limits, retries and reload passed", flush=True)


def exercise_tls(binary, env, server, client_ca, client, foreign, keys, probe):
    ctl, mixed, port = free_ports(3)
    cert, key = server
    ech_config, ech_keys = keys
    raw = config(port, mixed, listen="::1", certificate="server.pem", **{
        "private-key": "server.key", "client-auth-cert": client_ca.read_text(),
        "alpn": ["h2", "http/1.1"],
        "realm-name-pattern": r"^(green-\d+|\p{L}+ \p{L}+|\Qliteral+.[x]\E)$",
    })
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    context = ssl.create_default_context(cafile=cert)
    context.check_hostname = False  # The fixture cert names the ECH public and private hostnames.
    context.set_alpn_protocols(["h2", "http/1.1"])
    context.load_cert_chain(*client)
    with daemon(binary, json.dumps(raw), ctl, mixed, fixtures=fixtures, env=env):
        with context.wrap_socket(socket.create_connection(("::1", port)), server_hostname=ech["INNER"]) as stream:
            assert stream.selected_alpn_protocol() is None
        session = register(port, "green-8", host="::1", tls=context)
        assert request(port, "POST", "/v1/Alpha", {"addresses": ADDRESS_A}, TOKEN, host="::1", tls=context) == error(
            400, "bad_request", "invalid realm name")
        assert request(port, "POST", "/v1/green-%D9%A1", {"addresses": ADDRESS_A}, TOKEN, host="::1", tls=context) == error(
            400, "bad_request", "invalid realm name")
        for escaped in ("Caf%C3%A9%20Latte", "literal+.%5Bx%5D"):
            escaped_session = register(port, escaped, host="::1", tls=context)
            assert request(port, "DELETE", f"/v1/{escaped}", token=escaped_session, host="::1", tls=context) == (204, None)
        for identity in (None, foreign):
            bad = ssl.create_default_context(cafile=cert)
            bad.check_hostname = False
            if identity:
                bad.load_cert_chain(*identity)
            try:
                request(port, "GET", "/v1/green-8/events", token=session, host="::1", tls=bad, timeout=2)
            except (ssl.SSLError, ConnectionError):
                pass
            else:
                raise AssertionError("unauthorized TLS client was accepted")
        assert request(port, "DELETE", "/v1/green-8", token=session, host="::1", tls=context) == (204, None)
    if probe:
        raw["listeners"][0].update(listen=LOOPBACK, **{"ech-key": ech_keys})
        with daemon(binary, json.dumps(raw), ctl, mixed, fixtures=fixtures, env=env):
            common = [probe, "-port", str(port), "-name", ech["INNER"], "-ca", cert,
                      "-path", "/v1/green-8/events", "-ech", ech_config, "-h2"]
            valid = json.loads(subprocess.check_output([*common, "-client", client[0], "-key", client[1]], timeout=5))
            assert valid == {"status": 401, "ech": True, "protocol": "HTTP/1.1", "cert": ech["fingerprint"](cert)}, valid
            invalid = json.loads(subprocess.check_output(common, timeout=5))
            assert "tls_error" in invalid, invalid
    print(f"{binary}: Realm IPv6, TLS, custom names, client certificates"
          f"{', and ECH' if probe else ''} passed", flush=True)


def exercise_expiry(binary, env):
    ctl, mixed, port = free_ports(3)
    raw = config(port, mixed, **{"max-realms": 2, "max-realms-per-ip": 2})
    with daemon(binary, json.dumps(raw), ctl, mixed, env=env):
        expired = register(port, "first")
        fresh = register(port, "second")
        start = time.monotonic()
        with exchange(port, "GET", "/v1/first/events", token=expired, timeout=67) as events:
            time.sleep(max(0, start + 45 - time.monotonic()))
            assert request(port, "POST", "/v1/second/heartbeat", token=fresh) == (200, {"ttl": 60})
            assert events.readline() == b""
        assert 57 <= time.monotonic() - start <= 67
        assert request(port, "POST", "/v1/first/heartbeat", token=expired) == error(
            401, "invalid_token", "invalid session token")
        assert request(port, "POST", "/v1/second/heartbeat", token=fresh) == (200, {"ttl": 60})
        assert register(port, "first") != expired
    print(f"{binary}: Realm 60-second expiry, stream closure and heartbeat extension passed", flush=True)


class StunEcho(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if len(packet) < 20 or packet[:2] != b"\x00\x01" or packet[4:8] != b"\x21\x12\xa4\x42":
            return
        address, port = self.client_address[:2]
        self.server.observed_ports.add(port)
        ip = ipaddress.ip_address(address)
        identifier = 1 if ip.version == 4 else 2
        mask = packet[4:4 + len(ip.packed)]
        mapped = bytes(a ^ b for a, b in zip(ip.packed, mask, strict=True))
        attr = struct.pack("!HHBBH", 0x0020, 4 + len(mapped), 0, identifier, port ^ 0x2112) + mapped
        response = struct.pack("!HH", 0x0101, len(attr)) + packet[4:20] + attr
        sock.sendto(response, self.client_address)


class StunEcho6(socketserver.ThreadingUDPServer):
    address_family = socket.AF_INET6


class Redirect(http.server.BaseHTTPRequestHandler):
    def register_redirect(self):
        self.send_response(307)
        self.send_header("Location", self.server.origin + self.path)
        self.end_headers()

    do_GET = do_POST = do_DELETE = register_redirect

    def log_message(self, format, *args):
        pass


class LifecycleControl(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def reply(self, status, value=None):
        body = json.dumps(value).encode() if value is not None else b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if body:
            self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        auth = self.headers.get("Authorization")
        with self.server.changed:
            if self.path == "/v1/lifecycle" and auth == f"Bearer {TOKEN}":
                index = len(self.server.registrations) + 1
                self.server.registrations.append(payload)
                status, reply = 200, {"session_id": f"session-{index}", "ttl": 2}
            elif self.path == "/v1/lifecycle/heartbeat":
                self.server.heartbeats.append((auth, payload))
                if auth == "Bearer session-1" and len(self.server.heartbeats) > 1:
                    self.server.first_expired.set()
                    status, reply = 404, {"error": "not_found", "message": "session expired"}
                else:
                    status, reply = 200, {"ttl": 2}
            else:
                status, reply = 404, {}
            self.server.changed.notify_all()
        self.reply(status, reply)

    def do_GET(self):
        auth = self.headers.get("Authorization")
        if self.path != "/v1/lifecycle/events" or self.headers.get("Accept") != "text/event-stream":
            self.reply(404, {})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        self.wfile.write(b": subscribed\n\n")
        self.wfile.flush()
        with self.server.changed:
            self.server.subscribers.append(auth)
            self.server.changed.notify_all()
        expired = self.server.first_expired if auth == "Bearer session-1" else self.server.closed
        expired.wait(10)

    def do_DELETE(self):
        if self.path != "/v1/lifecycle":
            self.reply(404, {})
            return
        with self.server.changed:
            self.server.removed.append(self.headers.get("Authorization"))
            self.server.closed.set()
            self.server.changed.notify_all()
        self.reply(200)


def exercise_inbound_lifecycle(binary, env, *, expect_deregister):
    ctl, mixed, port = free_ports(3)
    with tempfile.TemporaryDirectory(prefix="mahoro-realm-lifecycle-") as directory, ExitStack() as stack:
        cert, key = hysteria["certificate"](directory)
        stun = socketserver.ThreadingUDPServer((LOOPBACK, 0), StunEcho)
        stun.observed_ports = set()
        stun_port = stack.enter_context(controller["serving"](stun))
        fake = http.server.ThreadingHTTPServer((LOOPBACK, 0), LifecycleControl)
        fake.changed = threading.Condition()
        fake.first_expired = threading.Event()
        fake.closed = threading.Event()
        fake.registrations, fake.heartbeats, fake.subscribers, fake.removed = [], [], [], []
        control_port = stack.enter_context(controller["serving"](fake))
        listener = {
            "type": "hysteria2", "name": "HY2", "listen": LOOPBACK, "port": port,
            "users": {"fixture": TOKEN}, "certificate": cert.read_text(), "private-key": key.read_text(),
            "realm-opts": {"enable": True, "server-url": f"http://{LOOPBACK}:{control_port}",
                           "realm-id": "lifecycle", "token": TOKEN,
                           "stun-servers": [f"{LOOPBACK}:{stun_port}"]},
        }
        raw = {"mixed-port": mixed, "listeners": [listener]}
        stack.enter_context(daemon(binary, json.dumps(raw), ctl, mixed, env=env))
        with fake.changed:
            assert fake.changed.wait_for(lambda: "Bearer session-2" in fake.subscribers, 10), (
                fake.registrations, fake.heartbeats, fake.subscribers)
            assert fake.registrations == [{"addresses": [f"{LOOPBACK}:{port}"]}] * 2, fake.registrations
            assert fake.heartbeats[:2] == [("Bearer session-1", {})] * 2, fake.heartbeats
            assert set(fake.subscribers) == {"Bearer session-1", "Bearer session-2"}, fake.subscribers
        raw["listeners"] = []
        assert control(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(raw)})[0] == 204
        with fake.changed:
            if expect_deregister:
                assert fake.changed.wait_for(lambda: bool(fake.removed), 5), fake.removed
            assert not fake.removed or fake.removed == ["Bearer session-2"], fake.removed
            heartbeat_count = len(fake.heartbeats)
            assert not fake.changed.wait_for(lambda: len(fake.heartbeats) > heartbeat_count, 1.2)
        assert stun.observed_ports == {port}, stun.observed_ports
    print(f"{binary}: Realm registration, heartbeat, re-registration, and SSE passed. "
          f"Reload sent {len(fake.removed)} DELETE request(s).",
          flush=True)


def wait_for_realm_stream(flows, mixed, destination):
    deadline = time.monotonic() + 6
    while True:
        with ExitStack() as attempt:
            try:
                stream = attempt.enter_context(hysteria["tcp_client"](mixed, LOOPBACK, destination))
                stream.sendall(b"R")
                echoed = stream.recv(1)
                if not echoed:
                    raise ConnectionError("Realm closed before forwarding")
            except (OSError, AssertionError):
                if time.monotonic() >= deadline:
                    raise
            else:
                assert echoed == b"R", echoed
                flows.enter_context(attempt.pop_all())
                return stream
        time.sleep(0.05)


def exercise_real_endpoints(binary, original, env, *, client_binary=None, server_binary=None, scenario="plain"):
    ctl, mixed, realm_port, server_ctl, server_mixed, server_port, client_ctl, client_mixed, unused, hop_ctl, hop_mixed = free_ports(11)
    client_binary = client_binary or original
    testing_inbound = server_binary is not None
    server_binary = server_binary or original
    host = "::1" if scenario == "ipv6" else LOOPBACK
    authority = f"[{host}]" if ":" in host else host
    with tempfile.TemporaryDirectory(prefix="mahoro-realm-endpoints-") as directory, ExitStack() as stack:
        cert, key = hysteria["certificate"](directory)
        tcp = stack.enter_context(controller["serving"](socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), hysteria["TcpEcho"])))
        udp = stack.enter_context(controller["serving"](socketserver.ThreadingUDPServer(
            (LOOPBACK, 0), hysteria["socks"]["Echo"])))
        stun_type = StunEcho6 if scenario == "ipv6" else socketserver.ThreadingUDPServer
        stun = stun_type((host, 0), StunEcho)
        stun.observed_ports = set()
        stun_port = stack.enter_context(controller["serving"](stun))
        observed_stun = [stun]
        realm = {"enable": True, "server-url": f"http://{authority}:{realm_port}", "token": TOKEN,
                 "realm-id": "real-endpoints", "stun-servers": [f"{authority}:{stun_port}"]}
        realm_listener = config(realm_port, mixed, listen=host)
        if scenario == "dual":
            stun6 = StunEcho6(("::1", 0), StunEcho)
            stun6.observed_ports = set()
            observed_stun.append(stun6)
            port = stack.enter_context(controller["serving"](stun6))
            realm["stun-servers"].append(f"[::1]:{port}")
        if scenario == "subscription":
            stun2 = socketserver.ThreadingUDPServer((LOOPBACK, 0), StunEcho)
            stun2.observed_ports = set()
            observed_stun.append(stun2)
            port = stack.enter_context(controller["serving"](stun2))
            control_cert, control_key = stack.enter_context(hysteria["providers"]["loopback_certificate"]())
            realm_listener["listeners"][0].update(
                token="fixture:realm/token", certificate=control_cert.read_text(),
                **{"private-key": control_key.read_text()},
            )
            realm.update({
                "server-url": f"https://{authority}:{realm_port}",
                "token": "fixture:realm/token",
                "realm-id": "fixture_uri",
                "stun-servers": [f"{authority}:{stun_port}", f"{authority}:{port}"],
            })
            env = {**env, "SSL_CERT_FILE": str(control_cert)}
        if scenario == "redirect":
            redirector = http.server.ThreadingHTTPServer((LOOPBACK, 0), Redirect)
            redirector.origin = realm["server-url"]
            port = stack.enter_context(controller["serving"](redirector))
            realm["server-url"] = f"http://{LOOPBACK}:{port}"
        if scenario == "https":
            control_cert, control_key = ech["certificate"](Path(directory), "control")
            ca, client, _ = mtls["credentials"](Path(directory))
            realm_listener["listeners"][0].update(certificate=control_cert.read_text(), **{
                "private-key": control_key.read_text(), "client-auth-cert": ca.read_text(),
            })
            realm.update({"server-url": f"https://{authority}:{realm_port}", "sni": ech["INNER"],
                          "name-cert-verify": ech["OUTER"], "certificate": client[0].read_text(),
                          "private-key": client[1].read_text(), "fingerprint": ech["fingerprint"](control_cert)})
        listener = {
            "type": "hysteria2", "name": "HY2", "listen": "::" if scenario == "dual" else host, "port": server_port,
            "users": {"fixture": TOKEN}, "certificate": cert.read_text(), "private-key": key.read_text(),
            "realm-opts": realm,
        }
        proxy = {
            "type": "hysteria2", "name": "HY2", "server": LOOPBACK, "port": unused,
            "password": TOKEN, "sni": "localhost", "skip-cert-verify": True, "realm-opts": realm,
        }
        if scenario in ("ipv6", "socks"):
            listener.update(obfs="salamander", **{"obfs-password": "realm-salamander"})
            proxy.update(obfs="salamander", **{"obfs-password": "realm-salamander"})
        proxies = [proxy]
        server_config = {"mixed-port": server_mixed, "ipv6": True, "listeners": [listener]}
        if scenario == "subscription":
            server_config["tls"] = {"custom-certifactes": [control_cert.read_text()]}
        if scenario == "socks":
            stack.enter_context(daemon(original, json.dumps({"mixed-port": hop_mixed, "mode": "direct"}),
                                       hop_ctl, hop_mixed, env=env))
            hop = {"type": "socks5", "name": "HOP", "server": LOOPBACK, "port": hop_mixed, "udp": True}
            if testing_inbound:
                listener["realm-opts"] = {**realm, "proxy": "HOP"}
                server_config["proxies"] = [hop]
            else:
                proxies.append(hop)
                proxy["dialer-proxy"] = "HOP"
        stack.enter_context(daemon(binary, json.dumps(realm_listener), ctl, mixed, env=env))
        stack.enter_context(daemon(server_binary, json.dumps(server_config), server_ctl, server_mixed, env=env))
        client_config = {
            "mixed-port": client_mixed, "mode": "rule", "ipv6": True, "proxies": proxies, "rules": ["MATCH,HY2"],
        }
        files = {}
        node_names = []
        if scenario == "subscription":
            query = urlencode({"auth": TOKEN, "sni": "localhost", "insecure": "true",
                               "stun": realm["stun-servers"]}, doseq=True)
            token = quote(realm["token"], safe="")
            links = []
            for scheme in ("hysteria2+realm", "hy2+realm"):
                node_names.append(scheme)
                links.append(f"{scheme}://{token}@{authority}:{realm_port}/fixture%5Furi?{query}#{scheme}")
            files["nodes.txt"] = ("\n".join(links) + "\n").encode()
            client_config.update({
                "tls": {"custom-certifactes": [control_cert.read_text()]},
                "proxies": [],
                "proxy-providers": {"RealmNodes": {"type": "file", "path": "nodes.txt"}},
                "proxy-groups": [{"name": "RealmChoice", "type": "select", "use": ["RealmNodes"]}],
                "rules": ["MATCH,RealmChoice"],
            })
        stack.enter_context(daemon(client_binary, json.dumps(client_config), client_ctl, client_mixed,
                                   fixtures=files, env=env))
        if node_names:
            _, _, listed = hysteria["providers"]["wait_until"](
                lambda: control(client_ctl, "GET", "/providers/proxies/RealmNodes"),
                lambda reply: reply[0] == 200 and len(reply[2]["proxies"]) == len(node_names),
                "Realm subscription did not load",
            )
            assert [node["name"] for node in listed["proxies"]] == node_names, listed
            assert all(node["type"] == "Hysteria2" and node["udp"] for node in listed["proxies"]), listed
        for name in node_names or [None]:
            if name:
                assert control(client_ctl, "PUT", "/proxies/RealmChoice", {"name": name})[0] == 204
            with ExitStack() as flows:
                stream = wait_for_realm_stream(flows, client_mixed, tcp)
                hysteria["tcp_echo"](stream, bytes(range(256)) * 512)
                client = hysteria["socks"]["start_client"](flows)
                hysteria["exchange"](client, client_mixed, hysteria["target"](LOOPBACK, udp), b"Realm UDP")
                if name:
                    client_entries = control(client_ctl, "GET", "/connections")[2]["connections"]
                    assert any(name in entry["chains"] and entry["metadata"]["network"] == "tcp"
                               for entry in client_entries), (name, client_entries)
                entries = control(server_ctl, "GET", "/connections")[2]["connections"]
                sources = {int(entry["metadata"]["sourcePort"]) for entry in entries
                           if entry["metadata"]["inboundName"] == "HY2" and entry["metadata"]["network"] == "tcp"}
                mapped = set().union(*(probe.observed_ports for probe in observed_stun))
                assert sources and sources.issubset(mapped), (name, sources, mapped)
                assert server_port in mapped, (server_port, mapped)
                if scenario in ("dual", "subscription"):
                    assert all(len(probe.observed_ports) >= 2 for probe in observed_stun), mapped
        if scenario == "socks" and testing_inbound:
            hop_entries = control(hop_ctl, "GET", "/connections")[2]["connections"]
            assert any(int(entry["metadata"]["destinationPort"]) == realm_port for entry in hop_entries), hop_entries
    print(f"{client_binary} -> {server_binary}: Realm {scenario} via {binary} completed TCP/UDP on the STUN socket",
          flush=True)


def startup_error(log, offset, name):
    prefix = f"Listener {name} listen err: "
    until = time.monotonic() + 4
    while time.monotonic() < until:
        for line in log.read_bytes()[offset:].decode().splitlines():
            if prefix not in line:
                continue
            if ' msg="' in line:
                line = json.loads(line.split(" msg=", 1)[1])
            return line.split(prefix, 1)[1]
        time.sleep(0.01)
    raise AssertionError(log.read_text())


def rejected_patterns():
    yield "[", "missing closing ]", "["
    yield "prefix[a-z", "missing closing ]", "[a-z"
    yield "(", "missing closing )", "("
    yield ")", "unexpected )", ")"
    yield "(?=abc)", "invalid or unsupported Perl syntax", "(?="
    yield "(?<=abc)", "invalid named capture", "(?<=abc)"
    yield "(?x)", "invalid or unsupported Perl syntax", "(?x"
    yield r"\q", "invalid escape sequence", r"\q"
    yield r"\1", "invalid escape sequence", r"\1"
    yield "\\", "trailing backslash at end of expression", ""
    yield "[z-a]", "invalid character class range", "z-a"
    yield "[[:bogus:]]", "invalid character class range", "[:bogus:]"
    yield r"\p{unknown}", "invalid character class range", r"\p{unknown}"
    yield "x{1001}", "invalid repeat count", "{1001}"
    yield "x{2,1}", "invalid repeat count", "{2,1}"
    yield "x*+", "invalid nested repetition operator", "*+"
    yield "*?", "missing argument to repetition operator", "*?"


def exercise_config(binary, home, env):
    ctl, mixed, port = free_ports(3)
    for opts, expected in (({}, 0), ({"realm-name-pattern": "["}, 0), ({"token": ""}, 0), ({"token": None}, 1)):
        raw = config(port, mixed, **opts)
        if opts.get("token", TOKEN) is None:
            del raw["listeners"][0]["token"]
        path = home / "config.yaml"
        path.write_text(json.dumps(raw))
        result = subprocess.run([binary, "-d", home, "-f", path, "-t"],
                                capture_output=True, text=True, env={**os.environ, **env}, timeout=5)
        assert result.returncode == expected, (opts, result)
        if expected:
            assert "has unset fields: token" in result.stdout + result.stderr
    patterns = list(rejected_patterns())
    raw = config(port, mixed, **{"realm-name-pattern": patterns[0][0]})
    with daemon(binary, json.dumps(raw), ctl, mixed, env=env) as running:
        log = running / "process.log"

        def replace(pattern):
            updated = config(port, mixed, **{"realm-name-pattern": pattern})
            status, _, data = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(updated)})
            assert status == 204, (binary, pattern, status, data)

        for index, (pattern, error_type, token) in enumerate(patterns):
            offset = 0
            if index:
                offset = log.stat().st_size
                replace(pattern)
            actual = startup_error(log, offset, "REALM")
            expected = f"invalid realm name pattern {json.dumps(pattern)}: error parsing regexp: {error_type}: `{token}`"
            assert actual == expected, (binary, pattern, actual, expected)
            with socket.socket() as stream:
                stream.bind((LOOPBACK, port))
        replace(r"^zone-[[:digit:]]+-\141{1,2}$")
        session = register(port, "zone-25-aa")
        assert request(port, "DELETE", "/v1/zone-25-aa", token=session) == (204, None)
        assert request(port, "POST", "/v1/zone-25-aaa", {"addresses": ADDRESS_A}, TOKEN) == error(
            400, "bad_request", "invalid realm name")
    print(f"{binary}: Realm configuration, {len(patterns)} regexp errors and recovery passed", flush=True)


def exercise_outbound_configuration(binary, home, env):
    proxy = {"type": "hysteria2", "name": "HY2", "server": LOOPBACK, "port": 443, "password": TOKEN}
    options = {"enable": True, "server-url": f"http://{LOOPBACK}:1", "realm-id": "fixture", "token": TOKEN}
    variants = [
        ({}, {"enable": False}, None),
        ({}, options, None),
        ({"ports": "12443-12445"}, options, "realm and port hopping are mutually exclusive"),
        ({}, {**options, "server-url": ""}, "create control client: control server URL is required"),
    ]
    for extra, realm, diagnostic in variants:
        path = home / "config.yaml"
        path.write_text(json.dumps({"proxies": [{**proxy, **extra, "realm-opts": realm}]}))
        result = subprocess.run([binary, "-d", home, "-f", path, "-t"], capture_output=True, text=True,
                                env={**os.environ, **env}, timeout=5)
        assert result.returncode == bool(diagnostic), result
        if diagnostic:
            assert f"proxy 0: {diagnostic}" in result.stdout + result.stderr, result
    print(f"{binary}: outbound Realm validation {len(variants)}/{len(variants)}", flush=True)


def rejected_controls():
    valid = {"enable": True, "server-url": f"http://{LOOPBACK}:1", "realm-id": "fixture",
             "stun-servers": [f"{LOOPBACK}:1"]}
    missing_url = "create realm server: control server URL is required"
    for field, diagnostic in (
        ("server-url", missing_url),
        ("realm-id", "create realm server: realm ID is required"),
        ("stun-servers", "create realm server: at least one STUN server is required"),
    ):
        yield {key: value for key, value in valid.items() if key != field}, {}, diagnostic

    decode = "fingerprint string decode error: encoding/hex: "
    length = "fingerprint string length error,need sha256 fingerprint"
    for fingerprint, diagnostic in (
        ("chrome", "`fingerprint` is used for TLS certificate pinning. "
                   "If you need to specify the browser fingerprint, use `client-fingerprint`"),
        ("Chrome", decode + "invalid byte: U+0068 'h'"),
        ("z", decode + "invalid byte: U+007A 'z'"),
        ("00:1", decode + "odd length hex string"),
        ("ab cd", decode + "invalid byte: U+0020 ' '"),
        ("é1", decode + "invalid byte: U+00C3 'Ã'"),
        ("ab:01", length),
        (": ", length),
        (": " + "ab:" * 32 + " :", missing_url),
    ):
        yield {"enable": True, "fingerprint": fingerprint}, {}, diagnostic

    error = "tls: failed to find any PEM data in certificate input"
    prefix = f"parse certificate failed, maybe format error:{error}, or path error: "
    missing = prefix + "open <HOME>/missing-cert: no such file or directory"
    yield {"enable": True, "certificate": "missing-cert"}, {}, missing
    yield {"enable": True, "private-key": "missing-key"}, {}, prefix + "read <HOME>: is a directory"
    yield {"enable": True, "certificate": "missing-cert", "private-key": "missing-key"}, {}, missing
    yield {"enable": True, "certificate": "bad.pem", "private-key": "bad.key"}, {}, prefix + error
    yield {"enable": True, "certificate": "missing-cert", "fingerprint": "ab"}, {}, length
    gecko = {"obfs": "gecko", "obfs-password": "fixture", "obfs-min-packet-size": -1}
    yield {"enable": True}, gecko, "gecko: invalid packet size range"
    yield {"enable": True, "fingerprint": "aa"}, gecko, length
    yield {"enable": True, "fingerprint": "aa"}, {"obfs": "gecko"}, "missing obfs password"
    yield {"enable": True, "fingerprint": "aa"}, {"masquerade": "bad://a"}, "unknown masquerade URL scheme: bad"


def exercise_inbound_configuration(binary, home, env):
    ctl, mixed, port = free_ports(3)
    listener = {"type": "hysteria2", "name": "HY2", "listen": LOOPBACK, "port": port,
                "certificate": "", "private-key": ""}
    failures = list(rejected_controls())
    for realm, extra, diagnostic in failures:
        raw = json.dumps({"mixed-port": mixed, "listeners": [{**listener, **extra, "realm-opts": realm}]})
        path = home / "config.yaml"
        path.write_text(raw)
        checked = subprocess.run([binary, "-d", home, "-f", path, "-t"], capture_output=True, text=True,
                                 env={**os.environ, **env}, timeout=5)
        assert checked.returncode == 0, checked
        fixtures = {"bad.pem": b"not a certificate", "bad.key": b"not a key"}
        with daemon(binary, raw, ctl, mixed, env=env, fixtures=fixtures) as running:
            actual = startup_error(running / "process.log", 0, "HY2").replace(str(running), "<HOME>")
            assert actual == diagnostic, (binary, realm, extra, actual, diagnostic)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((LOOPBACK, port))
    print(f"{binary}: inbound Realm validation {len(failures)}/{len(failures)}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True)
    parser.add_argument("--ech-probe")
    parser.add_argument("--expiry", action="store_true")
    parser.add_argument("--outbound", action="store_true")
    parser.add_argument("--subscription", action="store_true")
    parser.add_argument("--inbound", action="store_true")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-realm-parity-") as directory:
        home = Path(directory)
        server = ech["certificate"](home, "server")
        ca, client, foreign = mtls["credentials"](home)
        keys = ech["ech_key"](args.original)

        def check(index, binary):
            per_binary = home / str(index)
            per_binary.mkdir()
            fallback = per_binary / "fallback.log"
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}
            if args.subscription:
                exercise_real_endpoints(args.original, args.original, env, client_binary=binary, scenario="subscription")
            elif args.outbound:
                exercise_outbound_configuration(binary, per_binary, env)
                for scenario in ("plain", "ipv6", "dual", "socks", "redirect", "https"):
                    exercise_real_endpoints(args.original, args.original, env, client_binary=binary, scenario=scenario)
            elif args.inbound:
                exercise_inbound_configuration(binary, per_binary, env)
                exercise_inbound_lifecycle(binary, env, expect_deregister=binary != args.original)
                for scenario in ("plain", "ipv6", "dual", "socks", "redirect", "https"):
                    exercise_real_endpoints(args.original, args.original, env, server_binary=binary, scenario=scenario)
                if binary != args.original:
                    exercise_real_endpoints(binary, args.original, env, server_binary=binary, client_binary=binary)
            elif args.expiry:
                exercise_expiry(binary, env)
            else:
                exercise_config(binary, per_binary, env)
                exercise_api(binary, env)
                exercise_tls(binary, env, server, ca, client, foreign, keys, args.ech_probe)
                exercise_real_endpoints(binary, args.original, env)
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()

        with ThreadPoolExecutor() as pool:
            futures = [pool.submit(check, i, binary) for i, binary in enumerate([args.original, *args.binaries])]
            for task in futures:
                task.result()


if __name__ == "__main__":
    main()
