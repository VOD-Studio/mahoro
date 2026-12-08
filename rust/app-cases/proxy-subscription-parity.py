#!/usr/bin/env python3
"""Compare URL subscription loading and real outbound traffic against mihomo."""

import argparse
import base64
from pathlib import Path
import runpy
import socketserver

providers = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
SocksRelay = providers["SocksRelay"]
compare = providers["compare"]
daemon = providers["daemon"]
free_ports = providers["free_ports"]
normalize_provider = providers["normalize_provider"]
proxy_client = providers["proxy_client"]
request = providers["request"]
serving = providers["serving"]
wait_until = providers["wait_until"]
LOOPBACK = providers["LOOPBACK"]


class AuthenticatedSocksRelay(SocksRelay):
    def read_greeting(self):
        assert self.rfile.read(3) == b"\x05\x01\x02"
        self.wfile.write(b"\x05\x02")
        assert self.rfile.read(2) == b"\x01\x05"
        assert self.rfile.read(5) == b"alice"
        assert self.rfile.read(1) == b"\x06"
        assert self.rfile.read(6) == b"secret"
        self.wfile.write(b"\x01\x00")
        return True


class HttpConnectRelay(socketserver.StreamRequestHandler):
    def handle(self):
        request_line = self.rfile.readline()
        if not request_line:
            return
        assert request_line.startswith(b"CONNECT ")
        headers = {}
        for line in iter(self.rfile.readline, b"\r\n"):
            if not line:
                return
            name, value = line.rstrip().split(b":", 1)
            headers[name.lower()] = value.strip()
        assert headers[b"proxy-authorization"] == b"Basic " + base64.b64encode(b"alice:secret")
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        assert self.rfile.read(4) == b"ping"
        self.wfile.write(b"pong")


def provider_state(port, name, expected):
    path = f"/providers/proxies/{name}"
    status, headers, value = wait_until(
        lambda: request(port, "GET", path),
        lambda result: result[0] == 200 and len(result[2]["proxies"]) == len(expected),
        f"{name} did not load {expected}",
    )
    assert [proxy["name"] for proxy in value["proxies"]] == expected, value
    normalize_provider(value)
    return status, headers, value


def route_through(ctl, mixed, destination, group, name, provider):
    result = request(ctl, "PUT", f"/proxies/{group}", body={"name": name})
    assert result[0] == 204
    with proxy_client(mixed, destination, "http") as stream:
        stream.sendall(b"ping")
        assert stream.recv(4) == b"pong"
        active = request(ctl, "GET", "/connections")[2]["connections"]
        connection = next(value for value in active if value["metadata"]["sourcePort"] == str(stream.getsockname()[1]))
        assert connection["chains"] == [name, group]
        assert connection["providerChains"] == [provider, ""]
        return {key: connection[key] for key in ("chains", "providerChains", "rule")}


def http_and_socks(binary):
    ctl, mixed, destination = free_ports(3)
    cases = {}
    with (
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), AuthenticatedSocksRelay)) as auth,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), HttpConnectRelay)) as http,
    ):
        credential = base64.b64encode(b"alice:secret").decode()
        lines = [
            f"socks5://{LOOPBACK}:{socks}#Echo%20Primary  ",
            f"socks://{credential}@{LOOPBACK}:{auth}#Echo%20Primary",
            f"http://alice:secret@{LOOPBACK}:{http}#Basic+HTTP",
            "https://[::1]:443#TLS",
            "http://EXAMPLE.test:80",
            "socks5h://[::1]:1080",
            "unknown://localhost:1234#Ignored",
            "http://no-port.test#Ignored",
        ]
        raw = ("\r\n".join(lines) + "\r\n").encode()
        padded = base64.b64encode(raw)
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  clear:
    type: file
    path: feeds/clear.txt
  padded:
    type: file
    path: feeds/padded.txt
    exclude-type: http
  unpadded:
    type: file
    path: feeds/unpadded.txt
    filter: "^TLS$"
proxy-groups:
  - {{name: choose, type: select, use: [clear]}}
rules: ["MATCH,choose"]
"""
        fixtures = {
            "feeds/clear.txt": raw,
            "feeds/padded.txt": b"\r\n".join(padded[index:index + 76] for index in range(0, len(padded), 76)),
            "feeds/unpadded.txt": padded.rstrip(b"="),
        }
        names = ["Echo Primary", "Echo Primary-01", "Basic+HTTP", "TLS", "EXAMPLE.test:80", "::1:1080"]
        with daemon(binary, config, ctl, mixed, fixtures) as home:
            cases["plain URI list"] = provider_state(ctl, "clear", names)
            cases["line wrapped Base64 with filtering"] = provider_state(ctl, "padded", names[:2] + names[-1:])
            cases["unpadded Base64"] = provider_state(ctl, "unpadded", ["TLS"])
            for node in names[:3]:
                cases[f"routed via {node}"] = route_through(ctl, mixed, destination, "choose", node, "clear")
            (home / "feeds" / "clear.txt").write_text("no recognized subscription data")
            status, headers, body = request(ctl, "PUT", "/providers/proxies/clear")
            message = body["message"]
            detail = "convert v2ray subscribe error: format invalid"
            assert status == 503 and message.endswith(detail), body
            cases["invalid subscription"] = status, headers, detail
            cases["retained provider after invalid subscription"] = provider_state(ctl, "clear", names)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    return bool(compare("HTTP and SOCKS", http_and_socks(args.original), http_and_socks(args.build), "Subscription"))


if __name__ == "__main__":
    raise SystemExit(main())
