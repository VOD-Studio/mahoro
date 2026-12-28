#!/usr/bin/env python3
"""Compare framed HTTP forwarding, connection reuse and destination selection."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.client
import http.server
from pathlib import Path
import runpy
import select
import socket
import ssl
import time


proxy = runpy.run_path(str(Path(__file__).with_name("http-inbound-parity.py")))
provider = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = proxy["LOOPBACK"]
daemon, free_ports, serving, credentials = (
    proxy[name] for name in ("daemon", "free_ports", "serving", "credentials")
)


def chunks(reader):
    result = bytearray()
    while True:
        size = int(reader.readline().strip().split(b";")[0], 16)
        if size == 0:
            while (line := reader.readline()) != b"\r\n":
                assert line, "missing chunk trailers terminator"
            return bytes(result)
        result.extend(reader.read(size))
        assert reader.read(2) == b"\r\n"


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle_message(self, prefix=b""):
        route = self.path.encode()
        body = self.server.tag + route + prefix
        if self.path == "/upgrade":
            self.send_response_only(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", "fixture")
            self.end_headers()
            self.close_connection = True
            while data := self.rfile.read1(4096):
                self.wfile.write(self.server.tag + data)
            return
        self.send_response_only(302 if self.path == "/redirect" else 200)
        if self.path == "/redirect":
            self.send_header("Location", "/next")
        if self.path == "/chunks":
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Origin-Port", str(self.client_address[1]))
        self.send_header("X-Had-Hop", str(self.headers.get("X-Hop") is not None))
        self.send_header("X-Had-Proxy-Authorization", str(self.headers.get("Proxy-Authorization") is not None))
        self.send_header("Connection", "X-Internal")
        self.send_header("X-Internal", "origin hop data")
        self.end_headers()
        if self.command == "HEAD":
            return
        if self.path == "/chunks":
            halves = [body[:2], body[2:]]
            for chunk in halves:
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.wfile.write(body)

    def do_GET(self):
        self.handle_message()

    def do_HEAD(self):
        self.handle_message()

    def do_POST(self):
        if self.headers.get("Transfer-Encoding") == "chunked":
            data = chunks(self.rfile)
        else:
            data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.handle_message(b":" + data)

    def log_message(self, *args):
        pass


def response(reader, *, head_only=False):
    status_line = reader.readline()
    assert status_line.startswith(b"HTTP/"), status_line
    status = int(status_line.split()[1])
    headers = http.client.parse_headers(reader)
    if head_only or status == 101:
        body = b""
    elif headers.get("Transfer-Encoding") == "chunked":
        body = chunks(reader)
    else:
        body = reader.read(int(headers.get("Content-Length", 0)))
    return status, headers, body


def message(target, path, user="alice", *, method="GET", extra="", body=b"", scheme="http"):
    return (
        f"{method} {scheme}://{target}{path} HTTP/1.1\r\n"
        f"Host: {target}\r\nProxy-Connection: keep-alive\r\n"
        f"Proxy-Authorization: {credentials(user, 'local')}\r\n{extra}\r\n"
    ).encode() + body


def exercise(binary, origins, ca, env=None):
    ctl, mixed, port, unreachable = free_ports(4)
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
authentication: ["alice:local", "bob:local"]
proxies:
  - {{name: AliceOut, type: direct}}
  - {{name: BobOut, type: direct}}
rules:
  - IN-USER,alice,AliceOut
  - IN-USER,bob,BobOut
  - MATCH,DIRECT
listeners:
  - {{name: Forward, type: http, listen: {LOOPBACK}, port: {port}}}
"""
    targets = [f"{LOOPBACK}:{origin.server_address[1]}" for origin in origins]
    primary, secondary, secure = targets
    env = {"SSL_CERT_FILE": str(ca), **(env or {})}
    with daemon(binary, config, ctl, mixed, env=env):
        with socket.create_connection((LOOPBACK, port), timeout=3) as stream, stream.makefile("rb") as reader:
            stream.sendall(message(primary, "/first", extra="Connection: X-Hop\r\nX-Hop: local\r\n"))
            status, headers, data = response(reader)
            first_origin_port = headers["X-Origin-Port"]
            assert (status, data) == (200, b"A/first"), (status, headers, data)
            assert headers["X-Had-Hop"] == headers["X-Had-Proxy-Authorization"] == "False"
            assert headers["X-Internal"] is None

            stream.sendall(message(secondary, "/second") + message(primary, "/same"))
            assert response(reader)[::2] == (200, b"B/second")
            status, headers, data = response(reader)
            assert (status, data) == (200, b"A/same")
            assert headers["X-Origin-Port"] == first_origin_port

            stream.sendall(message(primary, "/user", user="bob"))
            status, headers, data = response(reader)
            assert (status, data) == (200, b"A/user")
            assert headers["X-Origin-Port"] != first_origin_port
            snapshot = proxy["request"](ctl, "GET", "/connections")[2]
            assert any(
                item["chains"] == ["BobOut"] and item["metadata"]["inboundUser"] == "bob"
                for item in snapshot["connections"]
            ), snapshot

            stream.sendall(message(
                primary, "/fixed", method="POST", extra="Content-Length: 5\r\n", body=b"first",
            ) + message(
                secondary, "/stream", method="POST", extra="Transfer-Encoding: chunked\r\n",
                body=b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
            ))
            assert response(reader)[::2] == (200, b"A/fixed:first")
            assert response(reader)[::2] == (200, b"B/stream:abcde")

            stream.sendall(message(secondary, "/chunks") + message(primary, "/head", method="HEAD"))
            assert response(reader)[::2] == (200, b"B/chunks")
            status, headers, data = response(reader, head_only=True)
            assert (status, headers["Content-Length"], data) == (200, "6", b"")
            stream.sendall(message(secondary, "/redirect") + message(secure, "/secure", scheme="https"))
            status, headers, data = response(reader)
            assert (status, headers["Location"], data) == (302, "/next", b"B/redirect")
            assert response(reader)[::2] == (200, b"T/secure")

            stream.sendall(message(f"{LOOPBACK}:{unreachable}", "/unavailable"))
            stream.settimeout(7)
            assert response(reader)[::2] == (502, b"")
            stream.settimeout(3)
            stream.sendall(message(primary, "/after"))
            assert response(reader)[::2] == (200, b"A/after")

        with socket.create_connection((LOOPBACK, port), timeout=3) as stream, stream.makefile("rb") as reader:
            stream.sendall(message(primary, "/upgrade", extra="Connection: Upgrade\r\nUpgrade: fixture\r\n"))
            status, headers, _ = response(reader)
            assert (status, headers["Upgrade"]) == (101, "fixture")
            stream.sendall(b"upgrade payload")
            assert reader.read(len(b"Aupgrade payload")) == b"Aupgrade payload"

    print(f"{binary}: persistent HTTP routing, pooled connections, bodies, HTTPS origins and Upgrade passed")


def idle_origins(binary, expiry):
    """One downstream, 101 origins. Keep the remote write halves open after FIN."""
    ctl, mixed = free_ports(2)
    config = f"""
mixed-port: {mixed}
log-level: silent
find-process-mode: off
authentication: ["alice:local", "bob:local"]
rules: ["MATCH,DIRECT"]
"""
    with ExitStack() as stack:
        stack.enter_context(daemon(binary, config, ctl, mixed))
        client = stack.enter_context(socket.create_connection((LOOPBACK, mixed), timeout=4))
        reader = stack.enter_context(client.makefile("rb"))
        origins = [stack.enter_context(socket.create_server((LOOPBACK, 0))) for _ in range(101)]
        reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

        def begin(index, peer=None, user="alice"):
            listener = origins[index]
            target = f"{LOOPBACK}:{listener.getsockname()[1]}"
            client.sendall(message(target, f"/{index}", user))
            if peer is None:
                listener.settimeout(4)
                peer = stack.enter_context(listener.accept()[0])
                peer.settimeout(4)
            with peer.makefile("rb") as incoming:
                assert incoming.readline() == f"GET /{index} HTTP/1.1\r\n".encode()
                http.client.parse_headers(incoming)
            return peer

        def exchange(index, peer=None, user="alice"):
            peer = begin(index, peer, user)
            peer.sendall(reply)
            assert response(reader)[::2] == (200, b"ok")
            return peer

        first = time.monotonic()
        peers = [exchange(i) for i in range(100)]
        exchange(0, peers[0])  # promote the oldest before crossing the bound
        peers.append(exchange(100))
        assert peers.pop(1).recv(1) == b"", "least-recently used origin not retired"
        assert not select.select(peers, [], [], 0)[0], "an unrelated origin was evicted"
        if expiry:
            # A partial response is active, not idle. Its body and its next
            # request must both survive the other origins' real deadlines.
            active = begin(0, peers[0])
            active.sendall(reply[:-1])
            for peer in peers[1:]:
                peer.settimeout(max(0.1, first + 96 - time.monotonic()))
                assert peer.recv(1) == b""
                assert 89 <= time.monotonic() - first < 96
            active.sendall(reply[-1:])
            assert response(reader)[::2] == (200, b"ok")
        exchange(0, peers[0])
        other = exchange(0, user="bob")
        for peer in peers:
            peer.settimeout(4)
            assert peer.recv(1) == b"", "previous identity retained an upstream"
        exchange(0, other, "bob")
    print(f"{binary}: HTTP global idle bound, LRU, identity change and reuse passed (real expiry={expiry})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--idle-expiry", action="store_true", help="wait for the actual 90-second idle timeout")
    args = parser.parse_args()
    with ExitStack() as stack:
        ca, key = stack.enter_context(provider["loopback_certificate"]())
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(ca, key)
        origins = [http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin) for _ in range(3)]
        origins[-1].socket = context.wrap_socket(origins[-1].socket, server_side=True)
        for origin, tag in zip(origins, (b"A", b"B", b"T"), strict=True):
            origin.tag = tag
            stack.enter_context(serving(origin))
        for binary in (args.original, args.build):
            exercise(binary, origins, ca)
    with ThreadPoolExecutor(2) as pool:
        for job in [pool.submit(idle_origins, binary, args.idle_expiry) for binary in (args.original, args.build)]:
            job.result()


if __name__ == "__main__":
    main()
