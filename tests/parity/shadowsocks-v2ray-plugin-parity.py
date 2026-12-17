#!/usr/bin/env python3
"""Compare Shadowsocks v2ray-plugin against mihomo over local proxy and echo servers."""

import argparse
from contextlib import ExitStack, contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
from urllib.parse import quote


CASES = Path(__file__).resolve().parent
ws = runpy.run_path(str(CASES / "proxy-ws-early-data-parity.py"))
ss = runpy.run_path(str(CASES / "shadowsocks-udp-parity.py"))
daemon, serving, LOOPBACK = ss["daemon"], ss["serving"], ss["LOOPBACK"]
OPEN = bytes.fromhex("000c00000100010000017f000001")
KEEP = bytes.fromhex("000400000201")
KEEPALIVE = bytes.fromhex("000400000400")
END = bytes.fromhex("000400000300")


class MuxUpload:
    def __init__(self, writer):
        self.writer = writer
        self.buffer = bytearray()
        self.opened = False

    def write(self, data):
        self.buffer.extend(data)

    async def drain(self):
        if not self.opened:
            if len(self.buffer) < len(OPEN):
                return
            assert self.buffer.startswith(OPEN), self.buffer[:len(OPEN)].hex()
            del self.buffer[:len(OPEN)]
            self.opened = True
        while len(self.buffer) >= len(KEEP):
            if self.buffer.startswith(END):
                del self.buffer[:len(END)]
                self.writer.write_eof()
                break
            assert self.buffer.startswith(KEEP), self.buffer[:len(KEEP)].hex()
            if len(self.buffer) < 8:
                break
            end = 8 + int.from_bytes(self.buffer[6:8])
            if len(self.buffer) < end:
                break
            self.writer.write(self.buffer[8:end])
            del self.buffer[:end]
        await self.writer.drain()


class MuxDownload:
    def __init__(self, reader):
        self.reader = reader
        self.first = True

    async def read(self, size):
        data = await self.reader.read(size - 14)
        if not data:
            return b""
        packet = KEEP + len(data).to_bytes(2, "big") + data
        if self.first:
            self.first = False
            return KEEPALIVE + packet
        return packet


class MuxRelayHandler(ws["RelayHandler"]):
    @staticmethod
    def wrap_backend(reader, writer):
        return MuxDownload(reader), MuxUpload(writer)


class DatagramRelay(socketserver.BaseRequestHandler):
    def handle(self):
        data, listener = self.request
        self.server.upstream.send(data)
        response = self.server.upstream.recv(65535)
        listener.sendto(response, self.client_address)


@contextmanager
def plain_relay(upstream):
    for _ in range(16):
        relay = ws["Relay"](upstream, None, None)
        try:
            server = socketserver.UDPServer((LOOPBACK, relay.server_address[1]), DatagramRelay)
        except OSError as error:
            relay.server_close()
            if error.errno != errno.EADDRINUSE:
                raise
        else:
            break
    else:
        raise RuntimeError("could not reserve a common TCP and UDP port")
    with relay, server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conn:
        conn.settimeout(4)
        conn.connect((LOOPBACK, upstream))
        server.upstream = conn
        with serving(server), serving(relay) as port:
            yield relay, port


def plugin(path, extra=""):
    return f"    plugin: v2ray-plugin\n    plugin-opts:\n      mode: websocket\n      path: '{path}'\n" + extra


def pem_option(name, path):
    return f"      {name}: |\n" + "".join(f"        {line}\n" for line in path.read_text().splitlines())


def certificate_id(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


def verify(binary, ports, relays, hop, tcp_port, udp_port, cert_dir):
    ctl, mixed = ss["free_ports"](2)
    cipher, password = ss["LEGACY"][0]
    pin = subprocess.check_output(
        ["openssl", "x509", "-in", cert_dir / "cert.pem", "-noout", "-fingerprint", "-sha256"],
        text=True, timeout=5,
    ).strip().split("=", 1)[1]
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop}}}
"""
    config += ss["proxy"]("plain", cipher, password, ports["plain"])
    config += plugin("/plain", "      mux: false\n      headers: {X-Fixture: plain}\n")
    config += ss["proxy"]("mux", cipher, password, ports["mux"])
    config += "    udp-over-tcp: true\n    udp-over-tcp-version: 2\n" + plugin("/mux?ed=8")
    config += ss["proxy"]("secure", *ss["SS2022"][0], ports["secure"], dialer="hop")
    config += "    udp-over-tcp: true\n" + plugin("/fast-ss", f"""      host: unused.test
      headers: {{Host: tunnel-sni.test}}
      tls: true
      fingerprint: '{pin}'
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: true
""")
    config += pem_option("certificate", cert_dir / "cert.pem") + pem_option("private-key", cert_dir / "key.pem")
    config += """
proxy-providers:
  plugin-feed: {type: file, path: plugin.txt}
proxy-groups:
  - {name: Choose, type: select, proxies: [plain, mux, secure], use: [plugin-feed]}
rules: ["MATCH,Choose"]
"""
    parameter = quote("v2ray-plugin;mode=websocket;path=/uri", safe="")
    uri = f"ss://{cipher}:{password}@{LOOPBACK}:{ports['mux']}?plugin={parameter}&uot=1#from-uri\n"
    feed = {"plugin.txt": uri.encode()}
    with tempfile.TemporaryDirectory(prefix="mahoro-ss-plugin-check-") as directory:
        Path(directory, "plugin.txt").write_bytes(feed["plugin.txt"])
        invalid = Path(directory, "invalid.yaml")
        invalid.write_text(config.replace("mode: websocket", "mode: http", 1))
        diagnostic_log = Path(directory, "validation-fallback.log")
        result = subprocess.run([binary, "-d", directory, "-f", str(invalid), "-t"],
                                capture_output=True, text=True, timeout=5,
                                env={**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(diagnostic_log)})
        assert result.returncode == 1 and "obfs mode error: http" in (result.stdout + result.stderr), result
        diagnostic = " (invalid-config diagnostic from Go)" if diagnostic_log.exists() and diagnostic_log.read_bytes() else ""
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, feed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            ws["subscriptions"]["provider_state"](ctl, "plugin-feed", ["from-uri"])
            for name, relay, path, secure, count in (
                ("plain", "plain", "/plain", False, 0),
                ("mux", "mux", "/mux", False, 8),
                ("secure", "secure", "/fast-ss", True, 0),
                ("from-uri", "mux", "/uri", False, 0),
            ):
                assert ss["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                try:
                    ws["framing"]["tcp_roundtrip"](mixed, tcp_port)
                    check_request(relays[relay], path, secure, count)
                    ws["framing"]["udp_roundtrip"](ctl, mixed, udp_port)
                    if name == "plain":
                        assert relays[relay].requests.empty(), "native UDP opened a WebSocket"
                    else:
                        check_request(relays[relay], path, secure, count)
                except Exception as error:
                    raise AssertionError(f"{binary}: {name}") from error
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: 9 Shadowsocks v2ray-plugin checks passed{diagnostic}", flush=True)


def check_request(relay, path, secure, prefix, peer_certificate=None):
    method, target, version, headers, framed, sni, alpn, raw, fingerprint = relay.requests.get(timeout=5)
    assert (method, target.path, target.query, version, framed) == ("GET", path, "", "HTTP/1.1", not secure)
    host = "tunnel-sni.test" if secure else {"/uri": ":"}.get(path, "bing.com")
    assert headers["host"] == host and headers["user-agent"] == "Go-http-client/1.1", headers
    assert (sni, alpn) == (("tunnel-sni.test", "http/1.1") if secure else (None, None))
    assert bool(raw) == secure
    if peer_certificate:
        assert fingerprint == peer_certificate, (fingerprint, peer_certificate)
    if path == "/plain":
        assert headers["x-fixture"] == "plain", headers
    if prefix:
        assert ws["decode_data"](headers["sec-websocket-protocol"]) == OPEN[:prefix], headers
    else:
        assert "sec-websocket-protocol" not in headers, headers


def verify_certificate_files(binary, relay, port, tcp_port, cert_dir):
    ctl, mixed = ss["free_ports"](2)
    original_cert = cert_dir / "cert.pem"
    original_key = cert_dir / "key.pem"
    rotated_cert = cert_dir / "rotated.pem"
    rotated_key = cert_dir / "rotated-key.pem"
    pinned = certificate_id(original_cert)
    new_identity = certificate_id(rotated_cert)

    def node(name, certificate, key):
        return ss["proxy"](name, *ss["SS2022"][0], port) + plugin(f"/fast-{name}", f"""      host: tunnel-sni.test
      tls: true
      fingerprint: '{pinned}'
      certificate: {json.dumps(str(certificate))}
      private-key: {json.dumps(str(key))}
      v2ray-http-upgrade: true
      v2ray-http-upgrade-fast-open: true
""")

    relative_cert, relative_key = Path("client/cert.pem"), Path("client/key.pem")
    with tempfile.TemporaryDirectory(prefix="mahoro-ss-client-keys-") as directory:
        base = Path(directory)
        home, approved = base / "home", base / "approved"
        home.mkdir()
        approved.mkdir()
        trusted_cert, trusted_key = approved / "cert.pem", approved / "key.pem"
        trusted_cert.write_bytes(original_cert.read_bytes())
        trusted_key.write_bytes(original_key.read_bytes())
        config = f"mixed-port: {mixed}\nmode: rule\nlog-level: warning\nproxies:"
        config += node("relative", relative_cert, relative_key)
        config += node("outside", original_cert, original_key)
        config += node("allowlisted", trusted_cert, trusted_key)
        config += """
proxy-providers:
  cert-provider: {type: file, path: feeds/nodes.yaml}
proxy-groups:
  - {name: Choose, type: select, proxies: [relative, outside, allowlisted], use: [cert-provider]}
rules: ["MATCH,Choose"]
"""
        env = {"SAFE_PATHS": str(approved), "SKIP_SAFE_PATH_CHECK": "false",
               "RUST_ANYTHING_FALLBACK_LOG": str(base / "fallback.log")}
        feed = {"feeds/nodes.yaml": ("proxies:" + node("provider", relative_cert, relative_key)).encode()}
        config_path = home / "test-config.yaml"
        config_path.write_text(config)
        result = subprocess.run([binary, "-d", str(home), "-f", str(config_path), "-t"],
                                capture_output=True, text=True, timeout=5, env={**os.environ, **env})
        assert result.returncode == 0, result

        def select(name):
            assert ss["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204, name

        def roundtrip(name, fingerprint):
            select(name)
            ws["framing"]["tcp_roundtrip"](mixed, tcp_port)
            check_request(relay, f"/fast-{name}", True, 0, fingerprint)

        def reject(name):
            select(name)
            ws["http"]["parity"]["expect_rejected"](mixed, tcp_port)
            assert relay.requests.empty(), name

        def replace_key_file(path, source):
            next_file = home / path.with_suffix(".next")
            next_file.parent.mkdir(parents=True, exist_ok=True)
            next_file.write_bytes(source.read_bytes())
            next_file.replace(home / path)

        proxy_client = ws["subscriptions"]["proxy_client"]
        read = ss["socks"]["read"]
        with daemon(binary, config, ctl, mixed, feed, home=home, env=env):
            ws["subscriptions"]["provider_state"](ctl, "cert-provider", ["provider"])
            reject("relative")
            replace_key_file(relative_cert, original_cert)
            replace_key_file(relative_key, original_key)
            roundtrip("provider", pinned)
            reject("outside")
            roundtrip("allowlisted", pinned)
            select("relative")
            with proxy_client(mixed, tcp_port, "socks5") as established:
                established.sendall(b"before")
                assert read(established, 6) == b"before"
                check_request(relay, "/fast-relative", True, 0, pinned)
                replace_key_file(relative_cert, rotated_cert)
                reject("relative")
                established.sendall(b"still connected")
                assert read(established, 15) == b"still connected"
                replace_key_file(relative_key, rotated_key)
                roundtrip("provider", new_identity)
                roundtrip("relative", new_identity)
        assert not (base / "fallback.log").exists() or not (base / "fallback.log").read_bytes(), binary
    print(f"{binary}: 10 file-backed Shadowsocks client-certificate checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ss-plugin-")))
        tls = ws["http"]["tls_context"](directory)
        subprocess.run([
            "openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-noenc", "-days", "1", "-subj", "/CN=rotated-ss-client.test", "-keyout", directory / "rotated-key.pem",
            "-out", directory / "rotated.pem",
        ], check=True, capture_output=True, timeout=10)
        tls.load_verify_locations(directory / "cert.pem")
        tls.load_verify_locations(directory / "rotated.pem")
        tls.verify_mode = ssl.CERT_REQUIRED
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), ws["framing"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), ss["Echo"])))
        ctl, mixed, legacy, modern = ss["free_ports"](4)
        relay_config = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        relay_config += ss["listener"]("legacy", *ss["LEGACY"][0], legacy)
        relay_config += ss["listener"]("modern", *ss["SS2022"][0], modern)
        stack.enter_context(daemon(original, relay_config, ctl, mixed))
        for binary in (original, args.build, args.front_door):
            if binary:
                with ExitStack() as probes:
                    plain, plain_port = probes.enter_context(plain_relay(legacy))
                    relays = {"mux": ws["Relay"](legacy, None, None),
                              "secure": ws["Relay"](modern, tls, None)}
                    for key in ("mux", "secure"):
                        relays[key].RequestHandlerClass = MuxRelayHandler
                    ports = {key: probes.enter_context(serving(relay)) for key, relay in relays.items()}
                    relays["plain"], ports["plain"] = plain, plain_port
                    binary = str(Path(binary).resolve())
                    verify(binary, ports, relays, mixed, tcp, udp, directory)
                    verify_certificate_files(binary, relays["secure"], ports["secure"], tcp, directory)


if __name__ == "__main__":
    main()
