#!/usr/bin/env python3
"""Compare the requests made by daemon-owned HTTP resource downloads."""

import argparse
import gzip
import http.server
from pathlib import Path
import runpy
import socketserver
import ssl


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = controller["LOOPBACK"]
PROVIDER = b"proxies:\n  - {name: remote, type: http, server: 127.0.0.1, port: 1234}\n"
HEADERS = (
    "User-Agent", "Accept-Encoding", "Connection", "Referer", "Authorization",
    "Cookie", "Cookie2", "Www-Authenticate", "Proxy-Authenticate", "Proxy-Authorization",
    "X-Feed", "Range",
)


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.server.observed.append((self.path, self.client_address, {
            name: self.headers.get_all(name, []) for name in HEADERS
        }))
        status, reason, headers, body = self.server.responses[self.path]
        self.send_response(status, reason)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class DelayedTls(socketserver.StreamRequestHandler):
    def handle(self):
        while self.rfile.read(1024):
            pass


def tls_timeout(binary):
    upstream = socketserver.ThreadingTCPServer((LOOPBACK, 0), DelayedTls)
    ctl, mixed = controller["free_ports"](2)
    address = f"{LOOPBACK}:{upstream.server_address[1]}"
    config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  fixture:
    type: http
    url: "https://user:fixture-secret@{address}/stall"
    path: proxies/fixture.yaml
rules: ["MATCH,DIRECT"]
"""
    with controller["serving"](upstream), controller["daemon"](
        binary, config, ctl, mixed, {"proxies/fixture.yaml": PROVIDER}
    ):
        status, _, value = controller["request"](ctl, "PUT", "/providers/proxies/fixture", timeout=15)
        assert (status, value) == (503, {
            "message": f'Get "https://user:***@{address}/stall": net/http: TLS handshake timeout',
        }), (status, value)


def system_ca(binary):
    tls_fixture = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
    with tls_fixture["loopback_certificate"]() as (certificate, key):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        origin = http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin)
        origin.socket = context.wrap_socket(origin.socket, server_side=True)
        origin.observed = []
        origin.responses = {"/nodes": (200, None, [], PROVIDER)}
        config = f"""
log-level: silent
proxy-providers:
  fixture:
    type: http
    url: "https://{LOOPBACK}:{origin.server_port}/nodes"
    path: proxies/fixture.yaml
rules: ["MATCH,DIRECT"]
"""
        with controller["serving"](origin):
            for disabled, status in (("false", 204), ("TRUE", 503)):
                ctl, mixed = controller["free_ports"](2)
                env = {"SSL_CERT_FILE": str(certificate), "DISABLE_SYSTEM_CA": disabled}
                with controller["daemon"](
                    binary, f"mixed-port: {mixed}\n" + config, ctl, mixed,
                    {"proxies/fixture.yaml": PROVIDER}, env=env,
                ):
                    response = controller["request"](ctl, "PUT", "/providers/proxies/fixture")
                    assert response[0] == status, response


def redirect(location, body=b"short redirect body"):
    return 302, None, [("Location", location)], body


def scenario(binary):
    localhost = http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin)
    alternate = http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin)
    requests = []
    for server in localhost, alternate:
        server.observed = requests
    base = f"http://{LOOPBACK}:{localhost.server_port}"
    other = f"http://{LOOPBACK}:{alternate.server_port}"
    different = f"http://localhost:{alternate.server_port}"
    localhost.responses = {
        "/first": redirect("/second"),
        "/second": redirect(other + "/last"),
        "/domain-start": redirect(different + "/domain-hop"),
        "/domain-end": (200, None, [], PROVIDER),
        "/range": (200, None, [], PROVIDER),
        "/status": (503, "Try again tomorrow", [], b""),
        "/empty": redirect("", b""),
        "/loop": redirect("/loop", b""),
    }
    alternate.responses = {
        "/last": (200, None, [("Content-Encoding", "gzip")], gzip.compress(PROVIDER)),
        "/domain-hop": redirect(base + "/domain-end"),
    }
    ctl, mixed = controller["free_ports"](2)
    provider_names = {"headers", "cross-domain", "range", "status", "empty", "loop"}
    fixtures = {f"proxies/{name}.yaml": PROVIDER for name in provider_names}
    config = f"""
mixed-port: {mixed}
log-level: silent
global-ua: Mahoro-Parity-Fixture/1
proxy-providers:
  headers:
    type: http
    url: "http://user:%ff@{LOOPBACK}:{localhost.server_port}/first"
    path: proxies/headers.yaml
    proxy: DIRECT
    header:
      User-Agent: ["", ignored]
      Authorization: ["Basic overwritten"]
      Cookie: ["session=fixture"]
      X-Feed: [one, two]
  cross-domain:
    type: http
    url: "{base}/domain-start"
    path: proxies/cross-domain.yaml
    proxy: DIRECT
    header:
      Authorization: ["Basic dGVzdDp0ZXN0"]
      Cookie: ["session=fixture"]
      Cookie2: ["fixture=2"]
      Www-Authenticate: ["Basic fixture"]
      Proxy-Authorization: ["Basic cHJveHk6cHJveHk="]
      Proxy-Authenticate: ["Basic proxy"]
      Referer: ["https://fixture.example/"]
      User-Agent: [Custom/1, ignored]
  range:
    type: http
    url: "{base}/range"
    path: proxies/range.yaml
    header:
      Range: ["bytes=0-"]
  status:
    type: http
    url: "{base}/status"
    path: proxies/status.yaml
  empty:
    type: http
    url: "{base}/empty"
    path: proxies/empty.yaml
  loop:
    type: http
    url: "{base}/loop"
    path: proxies/loop.yaml
rules: ["MATCH,DIRECT"]
"""
    with controller["serving"](localhost), controller["serving"](alternate):
        with controller["daemon"](binary, config, ctl, mixed, fixtures):
            values = {}
            for name in sorted(provider_names):
                requests.clear()
                status, _, body = controller["request"](ctl, "PUT", f"/providers/proxies/{name}")
                peers = {}
                for _, _, headers in requests:
                    headers["Referer"] = [
                        value.replace(base + "/", "<origin>/").replace(other + "/", "<alternate>/")
                        for value in headers["Referer"]
                    ]
                values[name] = (status, body, [
                    (path, peers.setdefault(peer, len(peers)), headers)
                    for path, peer, headers in requests
                ])
    assert [item[1] for item in values["headers"][2]] == [0, 0, 1], values["headers"]
    assert values["headers"][0] == 204 and values["cross-domain"][0] == 204, values
    assert values["range"][0] == 204 and len(values["range"][2]) == 1, values["range"]
    assert values["status"][:2] == (503, {"message": "503 Try again tomorrow"}), values["status"]
    assert values["empty"][:2] == (503, {"message": "302 Found"}), values["empty"]
    assert len(values["loop"][2]) == 10, values["loop"]
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--tls-timeout", action="store_true")
    args = parser.parse_args()
    pinned = scenario(args.original)
    port = scenario(args.build)
    for label, expected in pinned.items():
        assert expected == port[label], (label, expected, port[label])
    print(f"HTTP resource requests match pinned Mihomo in {len(port)}/{len(pinned)} scenarios")
    for binary in (args.original, args.build):
        system_ca(binary)
    print("HTTP resource system CA switches match pinned Mihomo")
    if args.tls_timeout:
        for binary in (args.original, args.build):
            tls_timeout(binary)
        print("TLS handshake timeout and credential redaction match pinned Mihomo")


if __name__ == "__main__":
    main()
