#!/usr/bin/env python3
"""Exercise on-demand proxy-group health checks through real daemon dials."""

import argparse
from contextlib import ExitStack
import http.client
from pathlib import Path
from queue import Empty, Queue
import runpy
import socket
import socketserver
import struct
import tempfile
import time
from urllib.parse import urlencode


ctl = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = ctl["LOOPBACK"]


class HealthRelay(ctl["SocksRelay"]):
    def handle(self):
        if not self.read_greeting():
            return
        version, command, reserved, address_type = self.rfile.read(4)
        assert version == 5 and command in (1, 3) and reserved == 0
        addr_size = self.rfile.read(1)[0] if address_type == 3 else {1: 4, 4: 16}[address_type]
        self.rfile.read(addr_size)
        port, = struct.unpack("!H", self.rfile.read(2))
        if port == self.server.unreachable:
            return
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        if command == 3:
            self.rfile.read()
            return
        line = self.rfile.readline()
        if line.startswith(b"HEAD "):
            _, path, _ = line.split()
            http.client.parse_headers(self.rfile)
            time.sleep(0.008)
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            if path != b"/test":
                self.server.probes.put(path.decode())


class ResetVless(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.request.close()
        self.server.resets.put(True)


def verify(binary, env=None):
    with ExitStack() as stack:
        forbidden = stack.enter_context(socket.socket())
        forbidden.bind((LOOPBACK, 0))
        dead = forbidden.getsockname()[1]
        control, mixed, unreachable, deferred_target, udp_target = ctl["free_ports"](5)
        healthy = socketserver.ThreadingTCPServer((LOOPBACK, 0), HealthRelay)
        healthy.probes = Queue()
        healthy.unreachable = unreachable
        healthy_port = stack.enter_context(ctl["serving"](healthy))
        static = socketserver.ThreadingTCPServer((LOOPBACK, 0), HealthRelay)
        static.probes = Queue()
        static.unreachable = unreachable
        static_port = stack.enter_context(ctl["serving"](static))
        vless = socketserver.ThreadingTCPServer((LOOPBACK, 0), ResetVless)
        vless.resets = Queue()
        vless_port = stack.enter_context(ctl["serving"](vless))

        def delay(group, port=unreachable, success=False):
            query = urlencode({"url": f"http://{LOOPBACK}:{port}/test", "timeout": 800})
            status, _, body = ctl["request"](control, "GET", f"/proxies/{group}/delay?{query}")
            assert status in ((200,) if success else (503, 504)), (group, status, body)

        def probe(path, timeout=3):
            assert healthy.probes.get(timeout=timeout) == path

        def no_probe():
            try:
                path = healthy.probes.get(timeout=0.13)
            except Empty:
                return
            raise AssertionError(f"unexpected health check for {path}")

        def socks(name, port, udp=False):
            return f"{{name: {name}, type: socks5, server: {LOOPBACK}, port: {port}, udp: {str(udp).lower()}}}"

        config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxies:
  - {socks("terminates", static_port)}
  - {socks("alive", healthy_port)}
proxy-providers:
  refusal:
    type: inline
    health-check: {{enable: false, url: "http://{LOOPBACK}/refusal"}}
    payload: [{socks("refused", dead)}, {socks("refusal-observer", healthy_port)}]
  threshold:
    type: inline
    health-check: {{enable: false, url: "http://{LOOPBACK}/threshold"}}
    payload: [{socks("threshold-node", healthy_port)}]
  selector:
    type: inline
    health-check: {{enable: false, url: "http://{LOOPBACK}/selector"}}
    payload: [{socks("selected-refused", dead)}, {socks("selector-observer", healthy_port)}]
  deferred:
    type: inline
    health-check: {{enable: false, url: "http://{LOOPBACK}/deferred"}}
    payload:
      - {{name: reset, type: vless, server: {LOOPBACK}, port: {vless_port}, uuid: 3F4A37D9-CA75-4E23-BCCD-862E9753F0BB}}
      - {socks("deferred-observer", healthy_port)}
  udp:
    type: inline
    health-check: {{enable: false, url: "http://{LOOPBACK}/udp"}}
    payload: [{socks("udp-refused", dead, True)}, {socks("udp-observer", healthy_port, True)}]
proxy-groups:
  - {{name: Refusal, type: fallback, use: [refusal], max-failed-times: 100}}
  - {{name: Threshold, type: load-balance, use: [threshold], timeout: 450, max-failed-times: 3}}
  - {{name: Selector, type: select, use: [selector]}}
  - {{name: Static, type: fallback, proxies: [terminates, alive], url: "http://{LOOPBACK}/static"}}
  - {{name: Deferred, type: fallback, use: [deferred], timeout: 5000, max-failed-times: 2}}
  - {{name: Datagram, type: url-test, use: [udp], max-failed-times: 100}}
rules:
  - "DST-PORT,{deferred_target},Deferred"
  - "DST-PORT,{udp_target},Datagram"
  - "MATCH,REJECT"
"""
        with ctl["daemon"](binary, config, control, mixed, env=env):
            probe("/static")
            assert static.probes.get(timeout=3) == "/static"
            static_checked = time.monotonic()
            delay("Selector")
            no_probe()

            delay("Refusal")
            probe("/refusal")
            ctl["wait_until"](
                lambda: ctl["request"](control, "GET", "/proxies/Refusal")[2]["now"],
                lambda name: name == "refusal-observer",
                "Fallback did not switch to the healthy member",
            )
            delay("Refusal", 80, success=True)

            delay("Threshold")
            delay("Threshold")
            no_probe()
            time.sleep(0.5)
            delay("Threshold")  # This failure discards the expired window.
            delay("Threshold")
            delay("Threshold")
            no_probe()
            delay("Threshold")
            probe("/threshold")

            static.shutdown()
            static.server_close()
            time.sleep(max(0, 1.1 - (time.monotonic() - static_checked)))
            delay("Static")
            probe("/static")
            ctl["wait_until"](
                lambda: ctl["request"](control, "GET", "/proxies/Static")[2]["now"],
                lambda name: name == "alive",
                "The static group did not switch to the healthy member",
            )
            delay("Static", 80, success=True)

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                packet = b"\0\0\0\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", udp_target)
                client.sendto(packet + b"data", (LOOPBACK, mixed))
                probe("/udp")

            with ExitStack() as tunnels:
                clients = []
                for _ in range(3):
                    clients.append(tunnels.enter_context(
                        ctl["proxy_client"](mixed, deferred_target, "socks5")
                    ))
                    assert vless.resets.get(timeout=3)
                for client in clients:
                    client.sendall(b"ping")
                probe("/deferred")
    print(f"{binary}: refused and threshold checks, UDP and deferred errors, static and dynamic providers passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    verify(args.original)
    verify(args.build)
    if args.front_door:
        with tempfile.TemporaryDirectory(prefix="mahoro-dial-health-") as directory:
            fallback = Path(directory, "fallback.jsonl")
            verify(args.front_door, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
