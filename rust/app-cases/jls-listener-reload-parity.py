#!/usr/bin/env python3
"""Compare ordinary TLS fallback and authenticated Trojan during JLS listener replacement."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile
import threading


CASES = Path(__file__).resolve().parent
jls = runpy.run_path(str(CASES / "trojan-jls-parity.py"))
LOOPBACK, INNER, OUTER = (jls[name] for name in ("LOOPBACK", "INNER", "OUTER"))
daemon, free_ports, proxy_client, read, request, serving = (
    jls[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving")
)
tls = jls["snell"]["tls"]
handshake_server = tls["handshake_server"]
certificate = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
RawEcho = jls["restls"]["restls"]["RawEcho"]


class TrackedCover(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.context.wrap_socket(self.request, server_side=True) as stream:
            while data := stream.recv(8192):
                stream.sendall(data)
            self.server.peer_closed.set()


def exchange(stream, payload):
    stream.sendall(payload)
    assert read(stream, len(payload)) == payload, payload


def reload(ctl, config):
    result = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
    assert result[0] == 204, result


def verify(binary, original, target):
    ctl, mixed, client_ctl, client_mixed, port = free_ports(5)
    rotated = OUTER | {"password": "rotated-local-jls-password"}
    with tempfile.TemporaryDirectory(prefix="mahoro-jls-reload-") as home, ExitStack() as stack:
        directory = Path(home)
        cert, key = stack.enter_context(certificate("localhost"))
        cover = handshake_server(stack, (cert, key), handler=TrackedCover)
        cover.peer_closed = threading.Event()
        cover_context = ssl.create_default_context(cafile=str(cert))
        cover_context.set_alpn_protocols(["http/1.1"])
        layer = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}", "sni": "localhost",
                 "alpn": ["http/1.1"], "proxy": "DIRECT", "users": [OUTER]}
        listener = {"name": "JLS", "type": "trojan", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "inside", "password": INNER}], "jls-config": layer}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "rules": [f"DST-PORT,{target},DIRECT", "MATCH,REJECT"]}
        node = {"type": "trojan", "server": LOOPBACK, "port": port, "password": INNER,
                "sni": "localhost", "alpn": ["http/1.1"]}
        client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
                  "proxies": [node | {"name": name, "jls-opts": user}
                              for name, user in (("Before", OUTER), ("After", rotated))],
                  "proxy-groups": [{"name": "Select", "type": "select", "proxies": ["Before", "After"]}],
                  "rules": ["MATCH,Select"]}
        fallback = directory / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env=env))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed, env=env))
        reload(ctl, config)
        reload(client_ctl, client)

        raw = stack.enter_context(socket.create_connection((LOOPBACK, port), timeout=5))
        ordinary = stack.enter_context(cover_context.wrap_socket(raw, server_hostname="localhost"))
        exchange(ordinary, b"trusted TLS before listener replacement")
        assert not cover.peer_closed.is_set()
        authenticated = stack.enter_context(proxy_client(client_mixed, target, "socks5"))
        exchange(authenticated, b"authenticated before listener replacement")

        replacement = listener | {"jls-config": layer | {"users": [rotated]}}
        reload(ctl, config | {"listeners": [replacement]})
        ordinary.settimeout(2)
        try:
            assert ordinary.recv(1) == b"", "unexpected bytes on the idle cover stream"
        except TimeoutError:
            closed = False
            assert not cover.peer_closed.is_set()
            exchange(ordinary, b"old cover stream still active after replacement")
        else:
            closed = True
            assert cover.peer_closed.wait(2), "cover server did not observe EOF"

        exchange(authenticated, b"existing authenticated stream after replacement")
        assert request(client_ctl, "PUT", "/proxies/Select", {"name": "After"})[0] == 204
        with proxy_client(client_mixed, target, "socks5") as stream:
            exchange(stream, b"new authenticated stream using the rotated JLS credential")
        with socket.create_connection((LOOPBACK, port), timeout=5) as raw:
            with cover_context.wrap_socket(raw, server_hostname="localhost") as stream:
                exchange(stream, b"new trusted TLS stream after listener replacement")
        assert not fallback.exists() or not fallback.read_bytes(), fallback

    cover_state = "closed at both ends" if closed else "still echoed"
    print(f"{Path(binary).name}: old TLS cover {cover_state}, new TLS cover and both authenticated flows echoed",
          flush=True)
    return closed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(path).resolve()) for path in (args.original, args.build, args.front_door) if path]
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), RawEcho)) as target:
        results = [verify(binary, original, target) for binary in binaries]
    assert all(results), f"{sum(results)}/{len(results)} old cover streams closed on listener replacement"


if __name__ == "__main__":
    main()
