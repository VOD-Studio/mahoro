#!/usr/bin/env python3
"""Verify WebSocket and HTTPUpgrade first-write data using a loopback wire relay."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
from queue import Queue
import runpy
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
from threading import Thread
from urllib.parse import urlsplit


CASES = Path(__file__).resolve().parent
http = runpy.run_path(str(CASES / "proxy-http1-parity.py"))
trojan = runpy.run_path(str(CASES / "trojan-udp-parity.py"))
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
        self.request.settimeout(5)
        with ExitStack() as stack:
            client = self.request
            if self.server.frontend_tls:
                client = stack.enter_context(self.server.frontend_tls.wrap_socket(client, server_side=True))
            reader = stack.enter_context(client.makefile("rb"))
            first_line = reader.readline().decode().rstrip("\r\n")
            if not first_line:
                return
            method, target, version = first_line.split(" ")
            headers = {}
            while (line := reader.readline()) != b"\r\n":
                assert line, "incomplete request"
                key, value = line.decode().split(":", 1)
                key = key.lower()
                assert key not in headers, headers
                headers[key] = value.strip()
            path = urlsplit(target)
            key = headers.get("sec-websocket-key")
            early = path.path.removeprefix("/path/") if path.path.startswith("/path/") else (
                headers.get("x-early-data") or headers.get("sec-websocket-protocol"))
            self.server.requests.put((method, path, version, headers, bool(key),
                                      getattr(client, "fixture_sni", None),
                                      client.selected_alpn_protocol() if self.server.frontend_tls else None))
            backend = stack.enter_context(socket.create_connection((LOOPBACK, self.server.backend), timeout=5))
            if self.server.backend_tls:
                backend = stack.enter_context(self.server.backend_tls.wrap_socket(backend))
            if early:
                backend.sendall(decode_data(early))

            response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
            if key:
                accept = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID).digest())
                response += b"Sec-WebSocket-Accept: " + accept + b"\r\n"
            client.sendall(response + b"\r\n")
            sender = Thread(target=self.upload, args=(reader, backend, bool(key)), daemon=True)
            sender.start()
            try:
                while data := backend.recv(16384):
                    if key:
                        data = b"\x82\x7e" + struct.pack("!H", len(data)) + data if len(data) >= 126 else (
                            bytes((0x82, len(data))) + data)
                    client.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sender.join(timeout=6)

    @staticmethod
    def upload(reader, backend, framed):
        try:
            if framed:
                while head := reader.read(2):
                    assert len(head) == 2 and head[1] & 0x80, head
                    size = head[1] & 0x7f
                    if size > 125:
                        size = int.from_bytes(reader.read(2 if size == 126 else 8))
                    mask = reader.read(4)
                    data = reader.read(size)
                    assert len(mask) == 4 and len(data) == size
                    if head[0] & 0x0f == 8:
                        break
                    assert head[0] & 0x0f in (0, 2), head
                    backend.sendall(bytes(value ^ mask[i % 4] for i, value in enumerate(data)))
            else:
                while data := reader.read1(16384):
                    backend.sendall(data)
            backend.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def check_request(relay, protocol, secure, framed, path, query, field, count):
    method, target, version, headers, got_framed, sni, alpn = relay.requests.get(timeout=5)
    assert (method, version, got_framed) == ("GET", "HTTP/1.1", framed), (method, target, version, headers)
    assert target.query == query and not target.fragment, target
    assert headers["upgrade"].lower() == "websocket" and headers["connection"].lower() == "upgrade", headers
    assert (sni, alpn) == (("tunnel-sni.test", "http/1.1") if secure else (None, None)), (sni, alpn)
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
""", "/disabled", "x=1", "sec-websocket-protocol", 0),
    ]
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
    config += f"""
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(case[0] for case in cases)}]}}
rules: ["MATCH,Choose"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-ws-early-data-") as directory:
        invalid = Path(directory, "invalid.yaml")
        invalid.write_text(config.replace("max-early-data: 32", "max-early-data: invalid", 1))
        validation_log = Path(directory, "validation-fallback.log")
        validation = subprocess.run([binary, "-d", directory, "-f", str(invalid), "-t"],
                                    capture_output=True, text=True, timeout=5,
                                    env={**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(validation_log)})
        assert validation.returncode == 1 and "max-early-data" in (validation.stdout + validation.stderr), validation
        validation_via_go = validation_log.exists() and bool(validation_log.read_bytes())
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for name, proto, secure, framed, _, path, query, field, count in cases:
                assert vmess["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                relay = relays[proto, secure]
                try:
                    framing["tcp_roundtrip"](mixed, tcp_port)
                    check_request(relay, proto, secure, framed, path, query, field, count)
                    framing["udp_roundtrip"](ctl, mixed, udp_port)
                    check_request(relay, proto, secure, framed, path, query, field, count)
                except Exception as error:
                    raise AssertionError(f"{binary}: {name}") from error
        assert not fallback.exists() or not fallback.read_bytes(), binary
    diagnostic = " (invalid-config diagnostic from Go)" if validation_via_go else ""
    print(f"{binary}: {len(cases) * 2 + 1} WebSocket early data checks passed{diagnostic}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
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
                    verify(str(Path(binary).resolve()), relays, ports, tcp_port, udp_port)


if __name__ == "__main__":
    main()
