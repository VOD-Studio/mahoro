#!/usr/bin/env python3
"""Compare the process-wide random browser profile across TLS carriers and reloads."""

import argparse
from collections import Counter
from contextlib import ExitStack, suppress
import json
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import struct
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
fingerprints = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
LOOPBACK, daemon, free_ports, request, serving = (
    controller[name] for name in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
RANDOM_FINGERPRINTS, vector16 = fingerprints["RANDOM_FINGERPRINTS"], fingerprints["vector16"]
UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PASSWORD = "random-browser-profile"
CARRIERS = ("Trojan", "VMessWebSocket", "ShadowTLSv3", "Reality")


def read(conn, size):
    data = bytearray()
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise EOFError(f"expected {size} bytes, got {len(data)}")
        data.extend(chunk)
    return bytes(data)


class Capture(socketserver.BaseRequestHandler):
    """Records the preset behind each ClientHello, then drops the carrier."""

    def handle(self):
        self.request.settimeout(5)
        with suppress(EOFError, ConnectionResetError, TimeoutError):
            header = read(self.request, 5)
            assert header[0] == 22, header.hex()
            message = read(self.request, int.from_bytes(header[3:5]))
            assert message[0] == 1, message[:4].hex()
            offset = 39 + message[38]
            size = int.from_bytes(message[offset:offset + 2])
            suites = vector16(message[offset + 2:offset + 2 + size])
            self.server.hellos.put(RANDOM_FINGERPRINTS.get(suites[:5], suites[:5]))


def proxies(captures, public_key):
    common = {"server": LOOPBACK, "client-fingerprint": "random", "udp": False}
    trojan, websocket, shadow, reality = (capture.server_address[1] for capture in captures)
    return [
        common | {"name": "Trojan", "type": "trojan", "port": trojan, "password": PASSWORD,
                  "sni": "localhost", "skip-cert-verify": True},
        common | {"name": "VMessWebSocket", "type": "vmess", "port": websocket, "uuid": UUID,
                  "alterId": 0, "cipher": "auto", "tls": True, "servername": "localhost",
                  "skip-cert-verify": True, "network": "ws", "ws-opts": {"path": "/random"}},
        common | {"name": "ShadowTLSv3", "type": "ss", "port": shadow, "cipher": "aes-128-gcm",
                  "password": PASSWORD, "plugin": "shadow-tls",
                  "plugin-opts": {"host": "localhost", "password": PASSWORD, "version": 3}},
        common | {"name": "Reality", "type": "vless", "port": reality, "uuid": UUID, "tls": True,
                  "servername": "localhost", "network": "tcp",
                  "reality-opts": {"public-key": public_key, "short-id": "0123"}},
    ]


def connect_through(mixed, port, capture, timeout=5):
    """Opens a SOCKS5 tunnel routed to one carrier and returns that carrier's preset."""
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as conn:
        conn.sendall(b"\x05\x01\x00")
        assert read(conn, 2) == b"\x05\x00"
        conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", port))
        # Carriers that wait for the first payload still dial after the reply.
        with suppress(EOFError, ConnectionResetError, BrokenPipeError, TimeoutError):
            read(conn, 10)
            conn.sendall(b"random browser profile")
        return capture.hellos.get(timeout=timeout)


def first_hello(mixed, port, capture):
    # Mihomo serves its controller before the tunnel starts accepting proxied connections.
    for _ in range(20):
        with suppress(queue.Empty):
            return connect_through(mixed, port, capture, timeout=0.5)
    raise AssertionError("the tunnel never dialed a carrier")


def exercise(binary, public_key):
    with tempfile.TemporaryDirectory(prefix="mahoro-random-fingerprint-") as home, ExitStack() as stack:
        captures = []
        for _ in CARRIERS:
            capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), Capture)
            capture.daemon_threads = True
            capture.hellos = queue.Queue()
            stack.enter_context(serving(capture))
            captures.append(capture)
        ctl, mixed, *targets = free_ports(2 + len(CARRIERS))
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "silent", "find-process-mode": "off",
            "proxies": proxies(captures, public_key),
            "rules": [f"DST-PORT,{port},{name}" for name, port in zip(CARRIERS, targets, strict=True)]
            + ["MATCH,REJECT"],
        }
        body = json.dumps(settings)
        fallback = Path(home, "fallback.log")
        stack.enter_context(daemon(binary, body, ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        observed = [("start", CARRIERS[0], first_hello(mixed, targets[0], captures[0]))]
        for phase in ("start", "reload"):
            if phase == "reload":
                assert request(ctl, "PUT", "/configs?force=true", {"payload": body})[0] == 204
            for name, port, capture in zip(CARRIERS, targets, captures, strict=True):
                for attempt in range(2):
                    try:
                        observed.append((phase, name, connect_through(mixed, port, capture)))
                    except queue.Empty:
                        raise AssertionError(f"{binary}: no ClientHello from {name} "
                                             f"({phase} {attempt}); seen {observed}") from None
        # A failed dial may be retried; every late ClientHello must agree as well.
        for name, capture in zip(CARRIERS, captures, strict=True):
            with suppress(queue.Empty):
                while True:
                    observed.append(("retry", name, capture.hellos.get(timeout=0.2)))
        presets = {preset for _, _, preset in observed}
        assert len(presets) == 1, (binary, observed)
        preset, = presets
        assert preset in RANDOM_FINGERPRINTS.values(), (binary, preset)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        return preset


def reality_public_key(original):
    output = subprocess.run([original, "generate", "reality-keypair"], check=True,
                            capture_output=True, text=True).stdout
    return next(line.split(":", 1)[1].strip() for line in output.splitlines()
                if line.startswith("PublicKey:"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, help="pinned mihomo binary")
    parser.add_argument("--runs", type=int, default=12, help="daemon processes per binary")
    parser.add_argument("binaries", nargs="*", help="standalone Mahoro and Front Door binaries")
    args = parser.parse_args()
    public_key = reality_public_key(args.original)
    for binary in (args.original, *args.binaries):
        choices = Counter(exercise(binary, public_key) for _ in range(args.runs))
        # One preset per process, but the choice itself is drawn when each process starts.
        assert len(choices) > 1, (binary, choices)
        summary = ", ".join(f"{name} {count}" for name, count in choices.most_common())
        print(f"{binary}: {args.runs}/{args.runs} processes kept one preset across "
              f"{len(CARRIERS)} carriers and a forced reload ({summary})", flush=True)


if __name__ == "__main__":
    main()
