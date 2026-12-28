#!/usr/bin/env python3
"""Compare live External Controller contracts against the pinned mihomo binary."""

import argparse
import base64
import contextlib
import difflib
import errno
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid

LOOPBACK = "127.0.0.1"
SECRET = "wave-2e-loopback"
BEARER = f"Bearer {SECRET}"
TOKEN_QUERY = f"token={SECRET}"
WEBSOCKET_KEY = "dGhlIHNhbXBsZSBub25jZQ=="
SELECTOR = "/proxies/Choose%2FProxy"
HEADERS = {
    "content-type",
    "sec-websocket-version",
    "vary",
    "access-control-allow-origin",
    "access-control-allow-headers",
    "access-control-allow-methods",
    "access-control-allow-private-network",
    "access-control-max-age",
}


class Target(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def dns_strings(*strings):
    return b"".join(bytes([len(value)]) + value for value in strings)


def dns_service_binding():
    params = {
        0: struct.pack("!4H", 1, 3, 7, 65400),
        1: dns_strings(b"h2", b"h3", b'x,\\ "\x00\xc3\xa9'),
        2: b"",
        3: struct.pack("!H", 8443),
        4: socket.inet_aton("192.0.2.12") + socket.inet_aton("192.0.2.13"),
        5: b"\x00\x02\xfe\x0d",
        6: socket.inet_pton(socket.AF_INET6, "2001:db8::12") + socket.inet_pton(socket.AF_INET6, "2001:db8::13"),
        7: b"/dns-query{?dns}",
        8: b"",
        65400: b'"\\;\x20\x00\x7f\xff',
    }
    return b"\x00\x01\x00" + b"".join(
        struct.pack("!HH", key, len(value)) + value for key, value in params.items()
    )


class DnsTarget(socketserver.BaseRequestHandler):
    samples = {
        13: dns_strings(b'Virtual "CPU"', b"test\\os"),
        16: dns_strings(b"v=spf1 ", b"-all", b"", b'"\\\x00\x1f\x7f\xff\xc3\xa9'),
        35: struct.pack("!HH", 100, 10) + dns_strings(b"u", b"E2U+email", rb"!^(.*)$!mailto:\1@ex.test!") + b"\x00",
        56: dns_strings(b"zone", b"notes"),
        64: dns_service_binding(),
        65: dns_service_binding(),
        99: dns_strings(b"v=spf1", b"-all"),
        100: dns_strings(b"user info"),
        258: dns_strings(b"app=example", rb"env=\.test"),
    }

    def handle(self):
        packet, server = self.request
        end = packet.index(b"\x00", 12) + 5
        question = packet[12:end]
        query_type = struct.unpack_from("!H", packet, end - 4)[0]
        data = self.samples.get(query_type)
        if query_type in (64, 65) and question.startswith(b"\x05alias"):
            data = b"\x00\x00" + dns_strings(b"Target", b"xn--bcher-kva", b"test", b"")
        if query_type in (64, 65) and question.startswith(b"\x06binary"):
            alpn = dns_strings(b"h2", b"\xff", b"\x80,\x00\\")
            data = b"\x00\x01\x00" + struct.pack("!HH", 1, len(alpn)) + alpn
        if data is None:
            query_type, data = 1, socket.inet_aton("192.0.2.8")
        rr = b"\xc0\x0c" + struct.pack("!HHIH", query_type, 1, 60, len(data)) + data
        count = int(query_type in (16, 64, 65))
        response = packet[:2] + struct.pack("!5H", 0x8180, 1, 1, count, count)
        server.sendto(response + question + rr * (1 + 2 * count), self.client_address)


@contextlib.contextmanager
def serving(server):
    with server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[1]
        finally:
            server.shutdown()
            worker.join()


def free_ports(count):
    with contextlib.ExitStack() as stack:
        ports = []
        for _ in range(count):
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            for remaining in reversed(range(256)):
                tcp = stack.enter_context(socket.socket())
                tcp.bind((LOOPBACK, 0))
                address = tcp.getsockname()
                try:
                    udp.bind(address)
                except OSError as error:
                    # On Windows, the TCP ephemeral allocator can return a
                    # port reserved for UDP (WSAEACCES) or exclusively bound
                    # by another UDP socket. Never retry a general EACCES.
                    if not remaining or (
                        error.errno != errno.EADDRINUSE
                        and getattr(error, "winerror", None) not in (10013, 10048)
                    ):
                        raise
                    # Keep the rejected TCP port reserved for this allocation.
                    continue
                ports.append(address[1])
                break
        return tuple(ports)


@contextlib.contextmanager
def daemon(binary, body, controller_port, mixed_port, fixtures=None, *,
           home=None, env=None, prefix=(), native_path=os.fspath, pass_fds=(), with_process=False,
           command=None):
    directory = (tempfile.TemporaryDirectory(prefix="mahoro-controller-")
                 if home is None else contextlib.nullcontext(str(home)))
    with directory as home:
        config = Path(home, "config.yaml")
        config.write_text(body)
        for relative, contents in (fixtures or {}).items():
            fixture = Path(home, relative)
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes(contents)
        with open(Path(home, "process.log"), "w+") as log:
            argv = (command(binary, home, config) if command else
                    [binary, "-d", native_path(home), "-f", native_path(config),
                     "-ext-ctl", f"{LOOPBACK}:{controller_port}", "-secret", SECRET])
            process = subprocess.Popen(
                [*prefix, *argv],
                stdout=log, stderr=subprocess.STDOUT, env={**os.environ, "TZ": "UTC", **(env or {})},
                pass_fds=pass_fds,
            )
            try:
                for _ in range(200):
                    if process.poll() is not None:
                        break
                    try:
                        status, _, current = request(controller_port, "GET", "/configs")
                        ready = status == 200 and current["mixed-port"] == mixed_port
                    except OSError:
                        ready = False
                    if ready:
                        yield (Path(home), process) if with_process else Path(home)
                        return
                    time.sleep(0.025)
                raise RuntimeError(f"{binary} failed to start")
            except Exception:
                log.seek(0)
                print(f"Process log for {binary}\n{log.read()}")
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def listener_snapshot(process, controller_port):
    """Return a predicate for this daemon's listeners on Windows (psutil >= 6).

    Windows may allow a specific IPv4 bind alongside a dual-stack wildcard
    UDP socket, and refused TCP connects can outlast short socket timeouts.
    Inspect the test process only, and verify wildcard reachability separately.
    """
    if os.name != "nt" and os.getenv("MAHORO_TEST_SOCKET_TABLE") != "1":
        return None
    import psutil

    ports = set()
    for row in psutil.Process(process.pid).net_connections(kind="inet"):
        if not row.laddr or row.type == socket.SOCK_STREAM and row.status != psutil.CONN_LISTEN:
            continue
        ports.add((row.type, row.laddr.ip, row.laddr.port))
    assert (socket.SOCK_STREAM, LOOPBACK, controller_port) in ports, "controller missing from socket table"

    def bound(host, port):
        addresses = (host, "::") if ":" in host else (host, "0.0.0.0", "::", "::ffff:" + host)
        return tuple(any((kind, addr, port) in ports for addr in addresses)
                     for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM))

    return bound


def request(port, method, path, body=None, auth=BEARER, headers=None, *, http10=False, timeout=5):
    fields = {} if headers is None else dict(headers)
    if auth is not None:
        fields["Authorization"] = auth
    if isinstance(body, dict):
        body = json.dumps(body)
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=timeout)
    if http10:
        connection._http_vsn, connection._http_vsn_str = 10, "HTTP/1.0"
    try:
        connection.request(method, path, body, fields)
        response = connection.getresponse()
        content_type = response.headers.get_content_type()
        picked_headers = {
            name: response.getheader(name) for name in HEADERS
            if response.getheader(name) is not None
        }
        if "vary" in picked_headers:
            picked_headers["vary"] = sorted(name.strip() for name in picked_headers["vary"].split(","))
        raw = response.readline() if path in ("/traffic", "/memory") and response.status == 200 else response.read()
        value = json.loads(raw) if content_type == "application/json" and raw else raw.decode()
        return response.status, picked_headers, value
    finally:
        connection.close()


@contextlib.contextmanager
def websocket(port, path, auth=None):
    key = WEBSOCKET_KEY
    with socket.create_connection((LOOPBACK, port), timeout=5) as client, client.makefile("rb") as reader:
        headers = [
            f"GET {path} HTTP/1.1", f"Host: {LOOPBACK}:{port}", "Upgrade: websocket",
            "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13",
        ]
        if auth is not None:
            headers.append(f"Authorization: {auth}")
        client.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
        status = int(reader.readline().split()[1])
        response = http.client.parse_headers(reader)
        assert status == 101, (path, status, dict(response))
        accept = base64.b64encode(hashlib.sha1(f"{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11".encode()).digest())
        assert response["Sec-WebSocket-Accept"].encode() == accept

        def receive():
            opcode, size = reader.read(2)
            assert opcode == 0x81 and size < 128, (opcode, size)
            if size == 126:
                size = struct.unpack("!H", reader.read(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", reader.read(8))[0]
            return json.loads(reader.read(size))

        yield receive


def set_dynamic_fields(response, key):
    status, headers, body = response
    assert status == 200, response
    if key == "version":
        assert isinstance(body["version"], str)
        body["version"] = "<build version>"
    elif key in ("proxies", "group"):
        proxies = body["proxies"]
        if isinstance(proxies, dict):
            proxies = proxies.values()
        for proxy in proxies:
            if "id" in proxy:
                body_id = uuid.UUID(proxy["id"])
                proxy["id"] = "nil UUID" if body_id.int == 0 else f"UUID v{body_id.version}"
    elif key == "rules":
        for rule in body["rules"]:
            for field in ("hitAt", "missAt"):
                assert isinstance(rule["extra"][field], str)
    elif key == "delay":
        for name, delay in body.items():
            assert type(delay) is int and 0 < delay <= 65535
            body[name] = "<delay in ms>"
    return status, headers, body


def read_exact(stream, size, *, allow_eof=False):
    # A socket with a Python timeout uses nonblocking I/O. Winsock rejects
    # MSG_WAITALL on these sockets. Loop until the complete frame arrives.
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        if allow_eof and not result and not part:
            return b""
        assert part, f"unexpected EOF after {result!r}"
        result.extend(part)
    return bytes(result)


def proxy_client(port, target_port, protocol):
    client = socket.create_connection((LOOPBACK, port), timeout=5)
    try:
        if protocol == "http":
            target = f"{LOOPBACK}:{target_port}"
            client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            with client.makefile("rb") as reader:
                assert b" 200 " in reader.readline()
                http.client.parse_headers(reader)
        elif protocol == "socks5":
            client.sendall(b"\x05\x01\x00")
            assert read_exact(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", target_port))
            header = read_exact(client, 4)
            assert header[:2] == b"\x05\x00", header
            assert header[3] in (1, 4)
            read_exact(client, 6 if header[3] == 1 else 18)
        else:
            client.sendall(b"\x04\x01" + struct.pack("!H", target_port) + socket.inet_aton(LOOPBACK) + b"test\x00")
            assert read_exact(client, 8)[:2] == b"\x00\x5a"
        return client
    except BaseException:
        client.close()
        raise


def record(binary, ports, dns_port, http_port):
    port, mixed, next_port, http_in, socks_in = ports
    dns_config = f"""
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ["udp://{LOOPBACK}:{dns_port}"]
"""
    config = f"""
mixed-port: {mixed}
port: {http_in}
socks-port: {socks_in}
external-controller: "{LOOPBACK}:1"
external-controller-pipe: ignored-outside-windows
secret: overwritten-by-flag
global-ua: parity-fixture/1
log-level: info
find-process-mode: off
proxy-groups:
  - name: Choose/Proxy
    type: select
    proxies: [DIRECT, REJECT]
rules:
  - DOMAIN-SUFFIX,example.test,Choose/Proxy
  - MATCH,DIRECT
""" + dns_config
    delay_query = urllib.parse.urlencode({"url": f"http://{LOOPBACK}:{http_port}/delay", "timeout": "1000", "expected": "200-299"})
    cases = {}
    with daemon(binary, config, port, mixed, env={"TZ": "Asia/Shanghai"}):
        # Mihomo applies updater defaults after the controller and mixed listener start.
        deadline = time.monotonic() + 5
        while True:
            status, _, current = request(port, "GET", "/configs")
            if status == 200 and current.get("geo-update-interval") == 24:
                break
            assert time.monotonic() < deadline, ("Geo updater did not apply its default interval", current)
            time.sleep(0.025)

        def case(name, method, path, body=None, *, auth=BEARER, headers=None, dynamic=None, http10=False):
            result = request(port, method, path, body, auth, headers, http10=http10)
            cases[name] = set_dynamic_fields(result, dynamic) if dynamic else result
            return result[2]

        case("root", "GET", "/")
        case("version", "GET", "/version", dynamic="version")
        case("missing Bearer", "GET", "/", auth=None)
        case("wrong Bearer", "GET", "/", auth="Bearer overwritten-by-flag")
        case("lowercase scheme", "GET", "/", auth=f"bearer {SECRET}")
        case("query token on HTTP", "GET", f"/?{TOKEN_QUERY}", auth=None)
        case("unknown path", "GET", "/missing", auth=None)
        case("version HEAD", "HEAD", "/version")
        case("unregistered version method", "POST", "/version", auth=None)
        case("unregistered method on missing proxy", "POST", "/proxies/missing")
        cors = {"Origin": "https://panel.example.test"}
        case("CORS unauthorized", "GET", "/", auth=None, headers=cors)
        preflight = {**cors, "Access-Control-Request-Method": "PATCH", "Access-Control-Request-Headers": "authorization, content-type",
                     "Access-Control-Request-Private-Network": "true"}
        case("CORS preflight", "OPTIONS", "/configs", auth=None, headers=preflight)
        case("CORS denied header", "OPTIONS", "/configs", auth=None, headers={**preflight, "Access-Control-Request-Headers": "x-other"})
        upgrade = {"Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Key": WEBSOCKET_KEY,
                   "Sec-WebSocket-Version": "13"}
        for path in ("/connections", "/traffic", "/memory", "/logs"):
            for name, header, value in (
                ("unsupported version", "Sec-WebSocket-Version", "12"),
                ("missing version", "Sec-WebSocket-Version", None),
                ("missing key", "Sec-WebSocket-Key", None),
                ("short key", "Sec-WebSocket-Key", "short"),
                ("missing Connection", "Connection", None),
                ("empty Host", "Host", ""),
            ):
                headers = {**upgrade, header: value}
                case(f"{path} WebSocket {name}", "GET", path,
                     headers={key: val for key, val in headers.items() if val is not None})
            case(f"{path} WebSocket HTTP/1.0", "GET", path,
                 headers={**upgrade, "Host": LOOPBACK}, http10=True)
            case(f"{path} WebSocket unauthorized", "GET", path, auth=None,
                 headers={**upgrade, "Sec-WebSocket-Version": "12"})
        case("configs", "GET", "/configs")
        case("invalid PATCH", "PATCH", "/configs", {"mode": "invalid"})
        case("patch configs", "PATCH", "/configs", {"mode": "GLOBAL", "sniffing": True})
        case("patched configs", "GET", "/configs/")
        case("reset mode", "PATCH", "/configs", {"mode": "rule", "sniffing": False})
        case("relative reload path", "PUT", "/configs", {"path": "config.yaml"})
        case("proxy registry", "GET", "/proxies", dynamic="proxies")
        case("proxy missing", "GET", "/proxies/missing")
        case("proxy detail", "GET", SELECTOR + "/")
        case("select unknown", "PUT", SELECTOR, {"name": "missing"})
        case("select proxy", "PUT", SELECTOR, {"name": "REJECT"})
        case("selected detail", "GET", SELECTOR)
        case("unfix selector", "DELETE", SELECTOR)
        case("reset selector", "PUT", SELECTOR, {"name": "DIRECT"})
        case("not a group", "GET", "/group/DIRECT")
        case("group list", "GET", "/group", dynamic="group")
        cases["group list"][2]["proxies"].sort(key=lambda proxy: proxy["name"])
        case("group detail", "GET", "/group/Choose%2FProxy")
        case("rules", "GET", "/rules", dynamic="rules")
        case("disable rule", "PATCH", "/rules/disable", {"-1": True, "0": True, "9": True})
        case("disabled rule", "GET", "/rules", dynamic="rules")
        case("invalid rules patch", "PATCH", "/rules/disable", {"NaN": True})
        case("DNS A", "GET", "/dns/query?name=api.example.test&type=A")
        for kind in ("TXT", "HINFO", "NAPTR", "NINFO", "SPF", "UINFO", "AVC"):
            case(f"DNS {kind}", "GET", f"/dns/query?name=text.example.test&type={kind}")
        for kind in ("SVCB", "HTTPS"):
            case(f"DNS {kind} AliasMode", "GET", f"/dns/query?name=alias.example.test&type={kind}")
            case(f"DNS {kind} ServiceMode", "GET", f"/dns/query?name=service.example.test&type={kind}")
            case(f"DNS {kind} binary ALPN", "GET", f"/dns/query?name=binary.example.test&type={kind}")
        case("invalid DNS type", "GET", "/dns/query?name=api.example.test&type=a")
        case("flush fakeip", "POST", "/cache/fakeip/flush")
        case("flush DNS", "POST", "/cache/dns/flush")
        case("get missing storage", "GET", "/storage/abc%2Fdef")
        case("put storage", "PUT", "/storage/abc%2Fdef", '{"enabled": true}')
        case("get storage", "GET", "/storage/abc%2Fdef")
        case("invalid storage", "PUT", "/storage/abc%2Fdef", "bad JSON")
        long_key = "/storage/" + ("a" * 65)
        case("long storage key", "PUT", long_key, "true")
        case("get long storage key", "GET", long_key)
        case("oversize storage", "PUT", "/storage/large", '"' + ("x" * (1024 * 1024)) + '"')
        case("delete storage", "DELETE", "/storage/abc%2Fdef")
        case("deleted storage", "GET", "/storage/abc%2Fdef")
        case("empty snapshot", "GET", "/connections")
        case("delete unknown connection", "DELETE", "/connections/absent")
        case("delete all connections", "DELETE", "/connections")
        case("proxy delay invalid expected", "GET", "/proxies/DIRECT/delay?timeout=1&expected=abc")
        case("proxy delay", "GET", f"/proxies/DIRECT/delay?{delay_query}", dynamic="delay")
        reversed_range = delay_query.replace("200-299", "299-200")
        case("delay reversed expected range", "GET", f"/proxies/DIRECT/delay?{reversed_range}", dynamic="delay")
        case("group delay", "GET", f"/group/Choose%2FProxy/delay?{delay_query}", dynamic="delay")
        case("proxy timeout", "GET", "/proxies/DIRECT/delay?timeout=0")
        case("invalid log level", "GET", "/logs?level=bogus")
        upgrade_headers = {"Upgrade": "websocket", "Connection": "Upgrade"}
        case("invalid WS token overrides Bearer", "GET", "/connections?token=bogus", headers=upgrade_headers)
        with websocket(port, f"/connections?{TOKEN_QUERY}&interval=50") as receive:
            cases["connections WS query token"] = receive()
            cases["connections WS interval"] = receive()
        with websocket(port, "/traffic", auth=BEARER) as receive:
            cases["traffic WS"] = receive()
        with websocket(port, f"/memory?{TOKEN_QUERY}") as receive:
            cases["memory WS initial"] = receive()
            memory = receive()
            assert memory["inuse"] > 0
            cases["memory WS later"] = {**memory, "inuse": "<memory bytes>"}
        case("traffic HTTP stream", "GET", "/traffic")

        with socket.socket() as backend:
            backend.bind((LOOPBACK, 0))
            backend.listen()
            backend.settimeout(5)
            target = backend.getsockname()[1]
            for name, inbound, protocol in (
                ("mixed HTTP", mixed, "http"), ("mixed SOCKS4", mixed, "socks4"),
                ("mixed SOCKS5", mixed, "socks5"), ("HTTP", http_in, "http"), ("SOCKS5", socks_in, "socks5"),
            ):
                with proxy_client(inbound, target, protocol) as client:
                    upstream, _ = backend.accept()
                    with upstream:
                        upstream.settimeout(5)
                        client.sendall(b"up")
                        assert read_exact(upstream, 2) == b"up"
                        upstream.sendall(b"down")
                        assert read_exact(client, 4) == b"down"
                        deadline = time.monotonic() + 2
                        while True:
                            snapshot = request(port, "GET", "/connections")[2]
                            active = snapshot["connections"]
                            if (active and active[0]["upload"] >= 2 and active[0]["download"] >= 4):
                                break
                            if time.monotonic() >= deadline:
                                break
                            time.sleep(0.01)
                        assert active and len(active) == 1, snapshot
                        tracked = active[0]
                        assert tracked["upload"] >= 2 and tracked["download"] >= 4, tracked
                        identity = uuid.UUID(tracked["id"])
                        assert identity.version == 4 and str(identity) == tracked["id"], tracked
                        alternate_id = tracked["id"].replace("-", "")
                        ignored = request(port, "DELETE", f"/connections/{alternate_id}")
                        assert ignored[0] == 204, ignored
                        remaining = request(port, "GET", "/connections")[2]["connections"]
                        assert [item["id"] for item in remaining] == [tracked["id"]], remaining
                        cases[f"{name} noncanonical ID"] = ignored
                        result = request(port, "DELETE", f"/connections/{tracked['id']}")
                        assert client.recv(1) == b""
                        tracked["id"] = "<connection ID>"
                        start = re.search(r"T\d\d:\d\d:\d\d(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$", tracked["start"])
                        assert start and start[2] == "+08:00", tracked["start"]
                        assert not start[1] or not start[1].endswith("0"), tracked["start"]
                        cases[f"{name} start timezone"] = start[2]
                        tracked["start"] = "<start time>"
                        metadata = tracked["metadata"]
                        assert metadata["sourcePort"] == str(client.getsockname()[1])
                        metadata["sourcePort"] = "<client port>"
                        assert metadata["destinationPort"] == str(target)
                        metadata["destinationPort"] = "<target port>"
                        tracked["upload"] = "<upload bytes>"
                        tracked["download"] = "<download bytes>"
                        cases[f"{name} tracker"] = tracked
                        cases[f"{name} closed"] = result

            with contextlib.ExitStack() as stack:
                clients = []
                # CONNECT can reply before dialing. Pair each client with its own backend connection.
                for _ in range(2):
                    client = stack.enter_context(proxy_client(mixed, target, "http"))
                    clients.append(client)
                    upstream, _ = backend.accept()
                    stack.enter_context(upstream).settimeout(5)
                    client.sendall(b"both")
                    assert read_exact(upstream, 4) == b"both"
                active = request(port, "GET", "/connections")[2]["connections"]
                assert len(active) == 2, active
                by_source = {item["metadata"]["sourcePort"]: item["id"] for item in active}
                first, second = (by_source[str(client.getsockname()[1])] for client in clients)
                assert first != second
                assert request(port, "DELETE", f"/connections/{first}")[0] == 204
                assert clients[0].recv(1) == b""
                remaining = request(port, "GET", "/connections")[2]["connections"]
                assert len(remaining) == 1 and remaining[0]["id"] == second, remaining
                clients[1].sendall(b"survives")
                assert read_exact(upstream, 8) == b"survives"
                result = request(port, "DELETE", "/connections")
                assert result[0] == 204, result
                assert all(client.recv(1) == b"" for client in clients)
                snapshot = request(port, "GET", "/connections")[2]
                assert snapshot["connections"] is None, snapshot
                cases["close all active connections"] = result

        with websocket(port, f"/logs?{TOKEN_QUERY}&level=info&format=structured") as receive:
            case("PATCH HTTP port", "PATCH", "/configs", {"port": next_port})
            log = receive()
            assert re.fullmatch(r"\d\d:\d\d:\d\d", log["time"]) and log["message"]
            cases["structured logs WS"] = {**log, "time": "<timestamp>", "message": "<log message>"}
        with socket.create_connection((LOOPBACK, next_port), timeout=2):
            pass
        case("PUT config payload", "PUT", "/configs?force=true", {"payload": "mode: direct\nlog-level: silent"})
        reloaded = case("reloaded config", "GET", "/configs")
        assert re.fullmatch(r"clash\.meta/[\w.-]+", reloaded["global-ua"])
        reloaded["global-ua"] = "clash.meta/<build version>"
        case("DNS disabled", "GET", "/dns/query?name=api.example.test")
    return cases


def verify_generators(original, build):
    def output(binary, name, *args):
        return subprocess.check_output([binary, "generate", name, *args], text=True)

    for name, length in (("vless-mlkem768", 64), ("vless-x25519", 32)):
        seed = base64.urlsafe_b64encode(bytes(range(length))).decode().rstrip("=")
        assert output(original, name, seed) == output(build, name, seed), name

    def ech_shape(binary):
        lines = output(binary, "ech-keypair", "cover.example.test").splitlines()
        assert lines[0].startswith("Config: ")
        assert lines[1] == "Key: -----BEGIN ECH KEYS-----"
        end = lines.index("-----END ECH KEYS-----")
        keys = base64.b64decode("".join(lines[2:end]), validate=True)
        config_list = base64.b64decode(lines[0].removeprefix("Config: "), validate=True)
        config = config_list[2:]
        assert int.from_bytes(config_list[:2], "big") == len(config)
        assert keys[:2] == b"\x00\x20"
        assert int.from_bytes(keys[34:36], "big") == len(config) and keys[36:] == config
        assert config[:2] == b"\xfe\x0d" and config[7:9] == b"\x00\x20"
        return config[:9] + config[41:]

    assert ech_shape(original) == ech_shape(build), "ech-keypair"
    for binary in (original, build):
        private, public = output(binary, "sudoku-keypair").splitlines()
        assert re.fullmatch(r"PrivateKey: [0-9a-f]{128}", private)
        assert re.fullmatch(r"PublicKey: [0-9a-f]{64}", public)
        v2_lines = output(binary, "sudoku-v2-keypair").splitlines()
        assert len(v2_lines) == 7, v2_lines
        assert re.fullmatch(r"PrivateKey: [A-Za-z0-9_-]{43}", v2_lines[0])
        assert re.fullmatch(r"PublicKey: [A-Za-z0-9_-]{43}", v2_lines[1])
        assert v2_lines[2:5] == ["-----------------------", "      Lazy-Config      ", "-----------------------"]
        assert v2_lines[5] == f'[Server] key: "{v2_lines[0].removeprefix("PrivateKey: ")}"'
        assert v2_lines[6] == f'[Client] server-key: "{v2_lines[1].removeprefix("PublicKey: ")}"'
        user_lines = output(binary, "sudoku-v2-user").splitlines()
        assert len(user_lines) == 7, user_lines
        assert re.fullmatch(r"PrivateKey: [A-Za-z0-9_-]{43}", user_lines[0])
        assert re.fullmatch(r"Credential: [A-Za-z0-9_-]{54}", user_lines[1])
        assert user_lines[2:5] == ["-----------------------", "      Lazy-Config      ", "-----------------------"]
        assert user_lines[5] == f'[Server] users: [{{key: "{user_lines[1].removeprefix("Credential: ")}"}}]'
        assert user_lines[6] == f'[Client] key: "{user_lines[0].removeprefix("PrivateKey: ")}"'
    print("CLI generator parity 6/6")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    ports = free_ports(5)
    with serving(http.server.ThreadingHTTPServer((LOOPBACK, 0), Target)) as http_port, \
         serving(socketserver.ThreadingUDPServer((LOOPBACK, 0), DnsTarget)) as dns_port:
        original = record(args.original, ports, dns_port, http_port)
        build = record(args.build, ports, dns_port, http_port)
    failed = 0
    for name, expected in original.items():
        actual = build[name]
        if name == "long storage key":
            # Intentional difference: never acknowledge a write that was discarded.
            assert expected[0] == 204, expected
            assert actual[::2] == (400, {"message": "storage key exceeds 64-byte limit"}), actual
            continue
        if expected != actual:
            failed += 1
            def lines(value):
                return json.dumps(value, indent=2, sort_keys=True).splitlines()
            print(f"FAIL {name}")
            print("\n".join(difflib.unified_diff(lines(expected), lines(actual), fromfile="mihomo", tofile="mahoro", lineterm="")))
    print(f"External Controller parity {len(original) - 1 - failed}/{len(original) - 1}; "
          "long storage key rejection verified separately")
    verify_generators(args.original, args.build)
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
