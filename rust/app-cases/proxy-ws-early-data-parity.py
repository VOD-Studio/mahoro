#!/usr/bin/env python3
"""Verify early data and HTTPUpgrade fast open using a loopback wire relay."""

import argparse
import asyncio
import base64
from contextlib import AsyncExitStack, ExitStack, suppress
import hashlib
import os
from pathlib import Path
from queue import Queue
import re
import runpy
import socketserver
import ssl
import struct
import subprocess
import tempfile
from urllib.parse import urlsplit


CASES = Path(__file__).resolve().parent
http = runpy.run_path(str(CASES / "proxy-http1-parity.py"))
trojan = runpy.run_path(str(CASES / "trojan-udp-parity.py"))
subscriptions = runpy.run_path(str(CASES / "proxy-subscription-parity.py"))
vmess, vless, framing = http["vmess"], http["vless"], http["framing"]
daemon, serving, LOOPBACK = http["daemon"], http["serving"], http["LOOPBACK"]
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def decode_data(encoded):
    assert encoded and "=" not in encoded, encoded
    return base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)


class Relay(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, backend, frontend_tls, backend_tls):
        self.backend = backend
        self.frontend_tls = frontend_tls
        self.backend_tls = backend_tls
        self.requests = Queue()
        super().__init__((LOOPBACK, 0), RelayHandler)


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        with suppress(ConnectionResetError, BrokenPipeError):
            asyncio.run(self.relay())

    async def relay(self):
        loop = asyncio.get_running_loop()
        frontend_tls = self.server.frontend_tls
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        transport, _ = await loop.connect_accepted_socket(
            lambda: protocol, self.request, ssl=frontend_tls,
            ssl_shutdown_timeout=1 if frontend_tls else None,
        )
        client = asyncio.StreamWriter(transport, protocol, reader, loop)
        async with asyncio.timeout(8), AsyncExitStack() as stack:
            stack.push_async_callback(self.close_stream, client)
            first_line = (await reader.readline()).decode().rstrip("\r\n")
            if not first_line:
                return
            method, target, version = first_line.split(" ")
            headers = {}
            while (line := await reader.readline()) != b"\r\n":
                assert line, "incomplete request"
                key, value = line.decode().split(":", 1)
                key = key.lower()
                assert key not in headers, headers
                headers[key] = value.strip()
            path = urlsplit(target)
            key = headers.get("sec-websocket-key")
            early = path.path.removeprefix("/path/") if path.path.startswith("/path/") else (
                headers.get("x-early-data") or headers.get("sec-websocket-protocol"))
            first_byte = b""
            if path.path.startswith("/fast-"):
                assert key is None, headers
                # Withhold the response until the client writes raw data outside the GET request.
                first_byte = await reader.read(1)
                assert first_byte, "peer closed before sending any bytes before 101"
            tls = client.get_extra_info("ssl_object")
            certificate = tls.getpeercert(binary_form=True) if tls else None
            self.server.requests.put((method, path, version, headers, bool(key),
                                      getattr(tls, "fixture_sni", None),
                                      tls.selected_alpn_protocol() if tls else None, first_byte,
                                      hashlib.sha256(certificate).hexdigest() if certificate else None))
            rejected = {
                "/fast-bad-status": b"HTTP/1.1 403 Forbidden\r\nConnection: Upgrade\r\nUpgrade: websocket",
                "/fast-bad-connection": b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive\r\nUpgrade: websocket",
                "/fast-bad-upgrade": b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c",
            }.get(path.path)
            if rejected:
                client.write(rejected + b"\r\n\r\nunexpected proxy bytes")
                await client.drain()
                return
            backend_tls = self.server.backend_tls
            responses, backend = await asyncio.open_connection(
                LOOPBACK, self.server.backend, ssl=backend_tls,
                ssl_shutdown_timeout=1 if backend_tls else None,
            )
            stack.push_async_callback(self.close_stream, backend)
            responses, backend = self.wrap_backend(responses, backend)
            if early:
                backend.write(decode_data(early))
            if first_byte:
                backend.write(first_byte)
            await backend.drain()

            response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            if key:
                accept = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest())
                response += b"Sec-WebSocket-Accept: " + accept + b"\r\n"
            client.write(response + b"\r\n")
            await client.drain()
            directions = [asyncio.create_task(self.upload(reader, backend, bool(key))),
                          asyncio.create_task(self.download(responses, client, bool(key)))]
            try:
                completed, _ = await asyncio.wait(directions, return_when=asyncio.FIRST_COMPLETED)
                for task in completed:
                    task.result()
            finally:
                for task in directions:
                    task.cancel()
                await asyncio.gather(*directions, return_exceptions=True)

    @staticmethod
    def wrap_backend(reader, writer):
        return reader, writer

    @staticmethod
    async def close_stream(writer):
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()

    @staticmethod
    async def download(backend, client, framed):
        while data := await backend.read(16384):
            if framed:
                header = (b"\x82\x7e" + struct.pack("!H", len(data)) if len(data) >= 126
                          else bytes((0x82, len(data))))
                client.write(header)
            client.write(data)
            await client.drain()

    @staticmethod
    async def upload(reader, backend, framed):
        if not framed:
            while data := await reader.read(16384):
                backend.write(data)
                await backend.drain()
            return
        while first := await reader.read(1):
            second = (await reader.readexactly(1))[0]
            assert second & 0x80, second
            size = second & 0x7f
            if size > 125:
                size = int.from_bytes(await reader.readexactly(2 if size == 126 else 8))
            mask = await reader.readexactly(4)
            data = await reader.readexactly(size)
            if first[0] & 0x0f == 8:
                break
            assert first[0] & 0x0f in (0, 2), first
            backend.write(bytes(value ^ mask[i % 4] for i, value in enumerate(data)))
            await backend.drain()


def check_request(relay, protocol, secure, framed, path, query, field, count):
    method, target, version, headers, got_framed, sni, alpn, first_byte, _ = relay.requests.get(timeout=5)
    assert (method, version, got_framed) == ("GET", "HTTP/1.1", framed), (method, target, version, headers)
    assert target.query == query and not target.fragment, target
    assert headers["upgrade"].lower() == "websocket" and headers["connection"].lower() == "upgrade", headers
    assert (sni, alpn) == (("tunnel-sni.test", "http/1.1") if secure else (None, None)), (sni, alpn)
    assert bool(first_byte) == path.startswith("/fast-"), (path, first_byte)
    if field == "path":
        assert target.path.startswith(path), target
        encoded = target.path[len(path):]
    else:
        assert target.path == path, target
        encoded = headers[field] if count else ""
        if not count:
            assert field not in headers, headers
    if count:
        decoded = decode_data(encoded)
        assert len(decoded) == count, (len(decoded), count)
        if protocol == "vless":
            prefix = b"\0" + bytes.fromhex(vless["UUID"].replace("-", ""))
            assert decoded.startswith(prefix[:count]), decoded
        if protocol == "trojan":
            assert decoded == hashlib.sha224(b"loopback-udp").hexdigest().encode()[:count], decoded


def verify(binary, relays, ports, tcp_port, udp_port):
    tls = "    tls: true\n    skip-cert-verify: true\n    servername: tunnel-sni.test\n    alpn: [http/1.1]\n"
    ws = "    network: ws\n"
    fast_open = "v2ray-http-upgrade: true, v2ray-http-upgrade-fast-open: true"
    no_early_data = "sec-websocket-protocol"
    cases = [
        ("vm-path", "vmess", False, True, ws + "    ws-opts: {path: '/path/?x=1', max-early-data: 32}\n",
         "/path/", "x=1", "path", 32),
        ("vl-header", "vless", False, True, ws + """    ws-opts:
      path: /header
      max-early-data: 8
      early-data-header-name: X-Early-Data
      headers: {X-Early-Data: placeholder}
""", "/header", "", "x-early-data", 8),
        ("vl-legacy-ed", "vless", True, True, ws + tls + """    ws-opts:
      path: '/encoded%2F?z=two&ed=8&ed=17&a=%7e#fragment'
      max-early-data: 3
      early-data-header-name: X-Early-Data
""", "/encoded/", "a=~&z=two", "sec-websocket-protocol", 8),
        ("vm-upgrade", "vmess", False, False, ws + """    ws-opts:
      path: /upgrade
      v2ray-http-upgrade: true
      max-early-data: 32
      early-data-header-name: Sec-WebSocket-Protocol
""", "/upgrade", "", "sec-websocket-protocol", 32),
        ("tr-header", "trojan", True, True, """    sni: tunnel-sni.test
    ws-opts: {path: /trojan, max-early-data: 16, early-data-header-name: X-Early-Data}
""", "/trojan", "", "x-early-data", 16),
        ("vl-disabled", "vless", False, True, ws + """    ws-opts:
      path: '/disabled?ed=0&x=1'
      max-early-data: 8
      early-data-header-name: X-Early-Data
      v2ray-http-upgrade-fast-open: true
""", "/disabled", "x=1", "sec-websocket-protocol", 0),
        ("vm-fast", "vmess", False, False, ws + f"    ws-opts: {{path: /fast-vmess, {fast_open}}}\n",
         "/fast-vmess", "", no_early_data, 0),
        ("vl-fast-early", "vless", True, False, ws + tls + """    ws-opts:
      path: /fast-early
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: true
      max-early-data: 8
      early-data-header-name: X-Early-Data
""", "/fast-early", "", "x-early-data", 8),
        ("tr-fast", "trojan", True, False, f"""    sni: tunnel-sni.test
    ws-opts: {{path: /fast-trojan, {fast_open}}}
""", "/fast-trojan", "", no_early_data, 0),
    ]
    rejected = ("status", "connection", "upgrade")
    for fault in rejected:
        path = "/fast-bad-" + fault
        cases.append(("reject-" + fault, "vless", False, False,
                      ws + f"    ws-opts: {{path: {path}, {fast_open}}}\n", path, "", no_early_data, 0))
    ctl, mixed = vmess["free_ports"](2)
    config = f"mixed-port: {mixed}\nmode: rule\nlog-level: warning\nproxies:"
    for name, protocol, secure, _, options, *_ in cases:
        port = ports[protocol, secure]
        if protocol == "trojan":
            config += trojan["node"](name, port, "tls") + ws + options
        elif protocol == "vmess":
            config += vmess["node"](name, port, "aes-128-gcm", options)
        else:
            config += vless["node"](name, port, options)
    uri = (f"vless://{vless['UUID']}@{LOOPBACK}:{ports['vless', False]}"
           "?type=httpupgrade&ed=2048&path=%2Ffast-uri#From-URI")
    feed = {"fast-open.txt": (uri + "\n").encode()}
    config += f"""
proxy-providers:
  fast-feed: {{type: file, path: fast-open.txt}}
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(case[0] for case in cases)}], use: [fast-feed]}}
rules: ["MATCH,Choose"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-ws-early-data-") as directory:
        invalid = Path(directory, "invalid.yaml")
        invalid.write_text(config.replace("max-early-data: 32", "max-early-data: invalid", 1))
        Path(directory, "fast-open.txt").write_bytes(feed["fast-open.txt"])
        validation_log = Path(directory, "validation-fallback.log")
        validation = subprocess.run([binary, "-d", directory, "-f", str(invalid), "-t"],
                                    capture_output=True, text=True, timeout=5,
                                    env={**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(validation_log)})
        assert validation.returncode == 1 and "max-early-data" in (validation.stdout + validation.stderr), validation
        validation_via_go = validation_log.exists() and bool(validation_log.read_bytes())
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, feed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            subscriptions["provider_state"](ctl, "fast-feed", ["From-URI"])
            cases.append(("From-URI", "vless", False, False, "", "/fast-uri", "", no_early_data, 0))
            for name, proto, secure, framed, _, path, query, field, count in cases:
                assert vmess["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                relay = relays[proto, secure]
                try:
                    if name.startswith("reject-"):
                        http["parity"]["expect_rejected"](mixed, tcp_port)
                    else:
                        framing["tcp_roundtrip"](mixed, tcp_port)
                    check_request(relay, proto, secure, framed, path, query, field, count)
                    if not name.startswith("reject-"):
                        framing["udp_roundtrip"](ctl, mixed, udp_port)
                        check_request(relay, proto, secure, framed, path, query, field, count)
                except Exception as error:
                    raise AssertionError(f"{binary}: {name}") from error
        assert not fallback.exists() or not fallback.read_bytes(), binary
    diagnostic = " (invalid-config diagnostic from Go)" if validation_via_go else ""
    checks = len(cases) * 2 - len(rejected) + 1
    print(f"{binary}: {checks} WebSocket early data and HTTPUpgrade checks passed{diagnostic}", flush=True)


def verify_cover_headers(binary, relays, ports, tcp_port):
    reference = CASES.parents[1] / "reference/mihomo/common/convert/util.go"
    source = reference.read_text()

    def go_list(name):
        block = re.search(rf"var {name} = \[\]string\{{(.*?)\n\}}", source, re.S)[1]
        return re.findall(r'"([^"]*)"', block)

    user_agents = set(go_list("userAgents"))
    suffixes = "|".join(map(re.escape, go_list("hostsSuffix")))
    random_host = re.compile(rf"[a-z0-9]{{3}}---[a-z0-9]{{2}}-[a-z0-9]{{8}}(?:{suffixes})$")
    ctl, mixed = vmess["free_ports"](2)
    client = f"mixed-port: {mixed}\nmode: rule\nlog-level: warning\nproxies:"
    configured = [
        ("plain", False, True, "", None, None),
        ("plain-custom-ua", False, True, "uSeR-aGeNt: fixture-agent", None, "fixture-agent"),
    ]
    for label, framed in (("ws", True), ("upgrade", False)):
        for secure, host in ((False, "explicit.test"), (True, LOOPBACK)):
            for suffix, agent_header, expected in (
                ("default", "", "Go-http-client/1.1"),
                ("empty", "uSeR-aGeNt: ''", ""),
                ("custom", "uSeR-aGeNt: fixture-agent", "fixture-agent"),
            ):
                headers = ", ".join(filter(None, ("" if secure else f"Host: {host}", agent_header)))
                name = f"{label}-{'tls' if secure else 'host'}-{suffix}"
                configured.append((name, secure, framed, headers, host, expected))
    for name, secure, framed, headers, _, _ in configured:
        transport = "    network: ws\n"
        if secure:
            transport += "    tls: true\n    skip-cert-verify: true\n    servername: tunnel-sni.test\n"
        upgrade = "" if framed else ", v2ray-http-upgrade: true"
        transport += f"    ws-opts: {{path: /headers, headers: {{{headers}}}{upgrade}}}\n"
        client += vless["node"](name, ports["vless", secure], transport)
    subscriptions_cases = [
        ("vless-ws", "vless", False, True, None),
        ("vless-upgrade", "vless", False, False, None),
        ("vmess-ws", "vmess", False, True, "explicit.test"),
        ("trojan-ws", "trojan", True, True, "tunnel-sni.test"),
    ]
    feed = []
    for name, proto, secure, framed, host in subscriptions_cases:
        auth = vless["UUID"] if proto == "vless" else vmess["UUID"] if proto == "vmess" else "loopback-udp"
        address = f"{LOOPBACK}:{ports[proto, secure]}"
        carrier = "ws" if framed else "httpupgrade"
        query = f"type={carrier}&path=%2Fheaders"
        if proto == "vmess":
            query += "&host=explicit.test&encryption=aes-128-gcm"
        if proto == "trojan":
            query += "&allowInsecure=true&sni=tunnel-sni.test&alpn=http%2F1.1"
        feed.append(f"{proto}://{auth}@{address}?{query}#{name}")
    client += f"""
proxy-providers:
  headers: {{type: file, path: headers.txt}}
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(name for name, *_ in configured)}], use: [headers]}}
rules: ["MATCH,Choose"]
"""

    def expect_requests(name, proto, secure, framed, host, agent, uri):
        assert vmess["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
        observations = []
        for _ in range(2):
            framing["tcp_roundtrip"](mixed, tcp_port)
            method, path, version, headers, actual_framed, *_ = relays[proto, secure].requests.get(timeout=5)
            assert (method, path.path, version, actual_framed) == ("GET", "/headers", "HTTP/1.1", framed)
            actual_host = headers["host"]
            actual_agent = headers.get("user-agent")
            if host is None:
                assert random_host.fullmatch(actual_host), (name, headers)
            elif host == LOOPBACK:
                assert actual_host in (LOOPBACK, f"{LOOPBACK}:{ports[proto, secure]}"), (name, headers)
            else:
                assert actual_host == host, (name, headers)
            if agent == "":
                assert actual_agent is None, (name, headers)
            elif agent is not None:
                assert actual_agent == agent, (name, headers)
            else:
                assert actual_agent in user_agents, (name, headers)
            observations.append((actual_host, actual_agent))
        if host is None:
            assert observations[0][0] != observations[1][0], (name, observations)
        if uri:
            assert observations[0][1] == observations[1][1], (name, observations)

    with tempfile.TemporaryDirectory(prefix="mahoro-ws-cover-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, client, ctl, mixed, {"headers.txt": ("\n".join(feed) + "\n").encode()},
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            subscriptions["provider_state"](ctl, "headers", [name for name, *_ in subscriptions_cases])
            for name, secure, framed, _, host, agent in configured:
                expect_requests(name, "vless", secure, framed, host, agent, False)
            for name, proto, secure, framed, host in subscriptions_cases:
                expect_requests(name, proto, secure, framed, host, None, True)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: {(len(configured) + len(subscriptions_cases)) * 2} WebSocket and HTTPUpgrade header checks passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--cover-headers", action="store_true", help="verify V2Ray and Trojan WebSocket cover headers")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ws-relay-")))
        tls = http["tls_context"](directory)
        backend_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        backend_tls.check_hostname = False
        backend_tls.verify_mode = ssl.CERT_NONE
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), vmess["Echo"])))
        ctl, mixed, vm_port, vl_port, tr_port = vmess["free_ports"](5)
        config = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        config += vmess["listener"]("vmess", vm_port) + vless["listener"]("vless", vl_port)
        config += trojan["listener"]("trojan", tr_port)
        stack.enter_context(daemon(original, config, ctl, mixed, {
            name: (directory / name).read_bytes() for name in ("cert.pem", "key.pem")
        }))
        for binary in (original, args.build, args.front_door):
            if binary:
                with ExitStack() as probes:
                    relays = {
                        ("vmess", False): Relay(vm_port, None, None),
                        ("vless", False): Relay(vl_port, None, None),
                        ("vless", True): Relay(vl_port, tls, None),
                        ("trojan", True): Relay(tr_port, tls, backend_tls),
                    }
                    ports = {key: probes.enter_context(serving(relay)) for key, relay in relays.items()}
                    if args.cover_headers:
                        verify_cover_headers(str(Path(binary).resolve()), relays, ports, tcp_port)
                    else:
                        verify(str(Path(binary).resolve()), relays, ports, tcp_port, udp_port)


if __name__ == "__main__":
    main()
