#!/usr/bin/env python3
"""Compare ShadowTLS v2 and v3 TCP stream lifetimes on listener replacement."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile
import threading


shared = runpy.run_path(str(Path(__file__).with_name("jls-listener-reload-parity.py")))
LOOPBACK, RawEcho, certificate, handshake_server = (
    shared[name] for name in ("LOOPBACK", "RawEcho", "certificate", "handshake_server")
)
daemon, free_ports, proxy_client, exchange, reload, request, serving = (
    shared[name] for name in ("daemon", "free_ports", "proxy_client", "exchange", "reload", "request", "serving")
)
VERSIONS = (2, 3)
MARKER = b"trusted ordinary TLS before replacement"
INNER = "shadowtls-reload-trojan-password"


class TrackedCover(socketserver.BaseRequestHandler):
    def handle(self):
        prefix = bytearray()
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as stream:
                while data := stream.recv(8192):
                    prefix.extend(data[:len(MARKER) - len(prefix)])
                    stream.sendall(data)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            # Authenticated ShadowTLS also opens a TLS handshake to the cover.
            # Only the ordinary TLS client sends the marker through the cover.
            if prefix == MARKER:
                raise
            return
        if prefix == MARKER:
            self.server.peer_eof.set()


def cover_state(stream, cover):
    stream.settimeout(2)
    try:
        assert stream.recv(1) == b"", "unexpected bytes on an idle cover stream"
    except TimeoutError:
        assert not cover.peer_eof.is_set()
        exchange(stream, b"the same TLS cover stream still echoes")
        return "retained"
    assert cover.peer_eof.wait(2), "ordinary TLS cover peer did not receive EOF"
    return "closed"


def verify(binary, original, target):
    ctl, mixed, client_ctl, client_mixed, *ports = free_ports(6)
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-reload-") as home, ExitStack() as stack:
        cert, key = stack.enter_context(certificate("localhost"))
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        covers, current, replacements, nodes = {}, [], [], []
        for version, port in zip(VERSIONS, ports, strict=True):
            cover = handshake_server(stack, (cert, key), handler=TrackedCover)
            tls_version = ssl.TLSVersion.TLSv1_2 if version == 2 else ssl.TLSVersion.TLSv1_3
            cover.context.minimum_version = cover.context.maximum_version = tls_version
            cover.peer_eof = threading.Event()
            covers[version] = cover
            layer = {"enable": True, "version": version,
                     "handshake": {"dest": f"{LOOPBACK}:{cover.server_address[1]}", "proxy": "DIRECT"}}
            listener = {"name": f"ShadowTLS{version}", "type": "trojan", "listen": LOOPBACK, "port": port,
                        "users": [{"username": "inside", "password": INNER}]}
            for phase, listeners in (("before", current), ("after", replacements)):
                password = f"shadowtls-reload-v{version}-{phase}"
                credentials = ({"password": password} if version == 2
                               else {"users": [{"name": "outer", "password": password}], "strict-mode": True})
                listeners.append(listener | {"shadow-tls": layer | credentials})
                nodes.append({"name": f"v{version}-{phase}", "type": "trojan", "server": LOOPBACK,
                              "port": port, "sni": "localhost", "password": INNER, "fingerprint": pin,
                              "shadow-tls-opts": {"version": version, "password": password}})
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": current,
                  "rules": [f"DST-PORT,{target},DIRECT", "MATCH,REJECT"]}
        client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
                  "proxy-groups": [{"name": "Select", "type": "select", "proxies": [n["name"] for n in nodes]}],
                  "rules": ["MATCH,Select"]}
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env=env))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed, env=env))
        reload(ctl, config)
        reload(client_ctl, client)

        def connect(version, phase):
            assert request(client_ctl, "PUT", "/proxies/Select", {"name": f"v{version}-{phase}"})[0] == 204
            return proxy_client(client_mixed, target, "socks5")

        context = ssl.create_default_context(cafile=str(cert))
        ordinary, authenticated = {}, {}
        for version, port in zip(VERSIONS, ports, strict=True):
            raw = stack.enter_context(socket.create_connection((LOOPBACK, port), timeout=5))
            ordinary[version] = stack.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
            exchange(ordinary[version], MARKER)
            for marker in (b"second write", b"third write", b"ordinary cover in transparent relay"):
                exchange(ordinary[version], marker)
            authenticated[version] = stack.enter_context(connect(version, "before"))
            exchange(authenticated[version], b"authenticated before replacement")
            assert not covers[version].peer_eof.is_set()

        reload(ctl, config | {"listeners": replacements})
        states = {}
        for version, port in reversed(list(zip(VERSIONS, ports, strict=True))):
            states[version] = cover_state(ordinary[version], covers[version])
            exchange(authenticated[version], b"existing authenticated stream after replacement")
            with connect(version, "after") as stream:
                exchange(stream, b"new authenticated stream using the rotated credential")
            with socket.create_connection((LOOPBACK, port), timeout=5) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as stream:
                    exchange(stream, b"new ordinary TLS after replacement")
            print(f"{Path(binary).name}: v{version} old cover {states[version]}, "
                  "existing and new authenticated flows and new ordinary TLS echoed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
        return states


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
    expected = {2: "retained", 3: "closed"}
    assert all(result == expected for result in results), dict(zip(binaries, results, strict=True))


if __name__ == "__main__":
    main()
