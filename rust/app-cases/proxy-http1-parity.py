#!/usr/bin/env python3
"""Compare VMess and VLESS HTTP/1.1 transport with a raw loopback relay."""

import argparse
from contextlib import ExitStack
from pathlib import Path
from queue import Queue
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
from threading import Thread


CASES = Path(__file__).resolve().parent
parity = runpy.run_path(str(CASES / "proxy-http2-parity.py"))
vmess, vless, framing = parity["vmess"], parity["vless"], parity["shared"]
daemon, serving, LOOPBACK = parity["daemon"], parity["serving"], parity["LOOPBACK"]


class HttpRelay(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, upstream, tls=None):
        self.upstream = upstream
        self.tls = tls
        self.requests = Queue()
        super().__init__((LOOPBACK, 0), RelayHandler)


class RelayHandler(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(5)
        if self.server.tls:
            with self.server.tls.wrap_socket(client, server_side=True) as connection:
                self.relay(connection)
        else:
            self.relay(client)

    def relay(self, client):
        with client.makefile("rb") as reader:
            request = reader.readline().rstrip(b"\r\n")
            if not request:
                return
            method, path, version = request.decode("ascii").split(" ")
            headers = {}
            while (line := reader.readline()) != b"\r\n":
                assert line, "truncated request headers"
                name, value = line.decode().split(":", 1)
                assert name not in headers, headers
                headers[name] = value.strip()
            body = reader.read(int(headers["Content-Length"]))
            self.server.requests.put((method, path, version, headers.copy(), body,
                                      getattr(client, "fixture_sni", None),
                                      client.selected_alpn_protocol() if self.server.tls else None))
            if headers.get("X-Response") == "malformed":
                client.sendall(b"HTTP/1.1 200 OK\r\nmalformed header\r\n\r\n")
                return

            with socket.create_connection((LOOPBACK, self.server.upstream), timeout=5) as backend:
                backend.sendall(body)
                sender = Thread(target=self.upload, args=(reader, backend), daemon=True)
                sender.start()
                try:
                    # The response is a disguise. The first relay bytes follow the header block.
                    client.sendall(b"HTTP/1.1 418 Test\nContent-Length: 0\r\nX-Relay: one\r\n")
                    first = backend.recv(16384)
                    client.sendall(b" two\r\n\r\n" + first)
                    if first:
                        while data := backend.recv(16384):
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
    def upload(reader, backend):
        try:
            while data := reader.read1(16384):
                backend.sendall(data)
            backend.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def tls_context(directory):
    certificate, key = Path(directory, "cert.pem"), Path(directory, "key.pem")
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-noenc", "-days", "1", "-subj",
                    "/CN=tunnel-sni.test", "-keyout", key, "-out", certificate],
                   check=True, capture_output=True, timeout=10)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, key)
    context.set_alpn_protocols(["http/1.1"])
    context.set_servername_callback(lambda sock, name, _: setattr(sock, "fixture_sni", name))
    return context


def verify_request(relay, proto, secure, method, paths, hosts, custom_headers):
    received = relay.requests.get(timeout=5)
    got_method, got_path, version, headers, body, sni, alpn = received
    assert (got_method, version) == (method, "HTTP/1.1") and got_path in paths, received[:4]
    assert headers.pop("Host") in hosts, headers
    assert len(body) == int(headers.pop("Content-Length")) > 0
    assert headers.keys() == custom_headers.keys(), headers
    for key, value in headers.items():
        assert value in custom_headers[key], headers
    assert (sni, alpn) == (("tunnel-sni.test", "http/1.1") if secure else (None, None)), received[:4]
    if proto == "vless":
        assert body.startswith(b"\0" + bytes.fromhex(vless["UUID"].replace("-", ""))), body[:19]
    else:
        assert len(body) >= 16 + 18, len(body)


def verify(binary, relays, relay_ports, hop, tcp_port, udp_port):
    tls = "    tls: true\n    skip-cert-verify: true\n    servername: tunnel-sni.test\n    alpn: [http/1.1]\n"
    http = "    network: http\n"
    ua = {"User-Agent": ["Go-http-client/1.1"]}
    cases = [
        ("vm-clear", "vmess", False, http, "GET", ["/"], [LOOPBACK], ua),
        ("vm-tls", "vmess", True, http + tls + """    http-opts:
      method: POST
      path: [/one, '/v%? é']
      headers:
        Host: [alpha.test, beta.test:8443]
        User-Agent: ['']
        x-choice: [one, two]
        Content-Length: ['1']
        Transfer-Encoding: [chunked]
""", "POST", ["/one", "/v%25%3F%20%C3%A9"], ["alpha.test", "beta.test:8443"],
         {"X-Choice": ["one", "two"]}),
        ("vl-clear", "vless", False, http + """    http-opts:
      method: PATCH
      path: ['/v%? é']
      headers: {Host: ['écho.test:8443'], User-Agent: ['fixture']}
""", "PATCH", ["/v%25%3F%20%C3%A9"], ["xn--cho-9la.test:8443"], {"User-Agent": ["fixture"]}),
        ("vl-tls-hop", "vless", True, http + tls + "    dialer-proxy: hop\n",
         "GET", ["/"], [LOOPBACK], ua),
        ("vm-malformed", "vmess", False, http + "    http-opts: {headers: {X-Response: [malformed]}}\n",
         "GET", ["/"], [LOOPBACK], {**ua, "X-Response": ["malformed"]}),
    ]
    ctl, mixed = vmess["free_ports"](2)
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop}}}
"""
    for name, protocol, secure, options, *_ in cases:
        port = relay_ports[protocol, secure]
        config += (vmess["node"](name, port, "aes-128-gcm", options)
                   if protocol == "vmess" else vless["node"](name, port, options))
    config += f"""
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(case[0] for case in cases)}]}}
rules: ["MATCH,Choose"]
"""
    checks = 0
    with tempfile.TemporaryDirectory(prefix="mahoro-proxy-http1-") as directory:
        invalid = Path(directory, "invalid.yaml")
        for before, after, key in (("[/one, '/v%? é']", "/one", "http-opts.path"),
                                   ("[one, two]", "one", "http-opts.headers[x-choice]")):
            invalid.write_text(config.replace(before, after))
            result = subprocess.run([binary, "-d", directory, "-f", str(invalid), "-t"],
                                    capture_output=True, text=True, timeout=5)
            assert result.returncode == 1 and f"'{key}' is not a slice" in (
                result.stdout + result.stderr
            ), result
            checks += 1
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for name, proto, secure, _, method, paths, hosts, headers in cases:
                assert vmess["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                relay = relays[proto, secure]
                try:
                    if name == "vm-malformed":
                        parity["expect_rejected"](mixed, tcp_port)
                    else:
                        framing["tcp_roundtrip"](mixed, tcp_port)
                    verify_request(relay, proto, secure, method, paths, hosts, headers)
                    checks += 1
                    if name != "vm-malformed":
                        framing["udp_roundtrip"](ctl, mixed, udp_port)
                        verify_request(relay, proto, secure, method, paths, hosts, headers)
                        checks += 1
                except Exception as error:
                    raise AssertionError(f"{binary}: {name}") from error
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: {checks} HTTP/1.1 proxy checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-http1-relay-"))
        tls = tls_context(directory)
        tcp_port = stack.enter_context(
            serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), vmess["Echo"])))
        ctl, mixed, vm_port, vl_port = vmess["free_ports"](4)
        config = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        config += vmess["listener"]("vmess", vm_port) + vless["listener"]("vless", vl_port)
        stack.enter_context(daemon(original, config, ctl, mixed))
        for binary in (original, args.build, args.front_door):
            if binary:
                with ExitStack() as probes:
                    relays = {(proto, secure): HttpRelay(port, tls if secure else None)
                              for proto, port in (("vmess", vm_port), ("vless", vl_port))
                              for secure in (False, True)}
                    relay_ports = {key: probes.enter_context(serving(relay))
                                   for key, relay in relays.items()}
                    verify(str(Path(binary).resolve()), relays, relay_ports, mixed, tcp_port, udp_port)


if __name__ == "__main__":
    main()
