#!/usr/bin/env python3
"""Verify real TCP Fast Open SYN data, server-first TCP, and provider overrides."""

import argparse
from contextlib import ExitStack
from pathlib import Path
from queue import Queue
import runpy
import socket
import socketserver
import tempfile


sockets = runpy.run_path(str(Path(__file__).with_name("inbound-socket-parity.py")))
chained = runpy.run_path(str(Path(__file__).with_name("dialer-proxy-parity.py")))
ctl = sockets["ctl"]
LOOPBACK = ctl["LOOPBACK"]
PAYLOAD = bytes(range(256)) * 16


def syn_data(stream):
    info = stream.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)
    return bool(info[5] & sockets["TCPI_OPT_SYN_DATA"])


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        if self.server.greets:
            self.wfile.write(b"greeting")
        data = self.rfile.read(len(PAYLOAD))
        assert data == PAYLOAD
        self.server.observed.put(syn_data(self.request))
        self.wfile.write(data)
        assert self.rfile.read(4) == b"done"
        self.wfile.write(b"done")


class Socks(chained["SocksRelay"]):
    def read_greeting(self):
        if greeted := super().read_greeting():
            self.server.observed.put(syn_data(self.request))
        return greeted


class Gateway(chained["Gateway"]):
    def handle(self):
        self.server.observed.put(syn_data(self.request))
        super().handle()


class Server(socketserver.ThreadingTCPServer):
    def __init__(self, handler, fast_open=True, greets=False):
        super().__init__((LOOPBACK, 0), handler, bind_and_activate=False)
        self.observed = Queue()
        self.greets = greets
        try:
            if fast_open:
                self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN, 16)
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise


def verify(binary, servers, sysctl, env=None):
    echo, greeter, plain, relay, gateway = servers
    early_data = sysctl == 519
    control, mixed, target, virtual_relay = ctl["free_ports"](4)
    gateway.destination = f"{LOOPBACK}:{virtual_relay}"
    gateway.forward = relay.server_address[1]
    config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxies:
  - {{name: direct-fast, type: direct, tfo: 1}}
  - {{name: socks-fast, type: socks5, server: {LOOPBACK}, port: {relay.server_address[1]}, tfo: true}}
  - {{name: gateway-fast, type: http, server: {LOOPBACK}, port: {gateway.server_address[1]}, tfo: true}}
  - {{name: gateway-plain, type: http, server: {LOOPBACK}, port: {gateway.server_address[1]}}}
  - {{name: inner-fast, type: socks5, server: {LOOPBACK}, port: {virtual_relay}, dialer-proxy: gateway-plain, tfo: true}}
  - {{name: inner-plain, type: socks5, server: {LOOPBACK}, port: {virtual_relay}, dialer-proxy: gateway-fast}}
proxy-providers:
  nodes:
    type: inline
    override: {{tfo: true}}
    payload:
      - {{name: dynamic, type: socks5, server: {LOOPBACK}, port: {relay.server_address[1]}}}
proxy-groups:
  - name: Pick
    type: select
    proxies: [DIRECT, direct-fast, socks-fast, inner-fast, inner-plain]
    use: [nodes]
rules: ["MATCH,Pick"]
"""

    def request(method, path, body=None):
        return ctl["request"](control, method, path, body)

    def exchange(name, peer=None):
        assert request("PUT", "/proxies/Pick", {"name": name})[0] == 204
        destination = peer.server_address[1] if peer else target
        with ctl["proxy_client"](mixed, destination, "socks5") as stream, stream.makefile("rb") as data:
            if peer is None:
                stream.sendall(b"ping")
                assert data.read(4) == b"pong", name
                return
            if peer.greets:
                assert data.read(8) == b"greeting", name
            stream.sendall(PAYLOAD)
            assert data.read(len(PAYLOAD)) == PAYLOAD, name
            stream.sendall(b"done")
            assert data.read(4) == b"done", name

    def expect(server, name, value):
        assert server.observed.get(timeout=3) is value, (binary, name, value)

    with ctl["daemon"](binary, config, control, mixed, env=env):
        for name, fast_open in (("DIRECT", False), ("direct-fast", True), ("socks-fast", True),
                                ("inner-fast", True), ("inner-plain", False)):
            status, _, body = request("GET", f"/proxies/{name}")
            assert status == 200 and body["tfo"] is fast_open, (status, body)
        exchange("DIRECT", echo)
        expect(echo, "DIRECT", False)
        if sysctl == 0:
            assert request("PUT", "/proxies/Pick", {"name": "direct-fast"})[0] == 204
            with ctl["proxy_client"](mixed, echo.server_address[1], "socks5") as stream:
                stream.settimeout(8)
                try:
                    stream.sendall(PAYLOAD)
                    assert stream.recv(1) == b""
                except ConnectionResetError:
                    pass
            assert echo.observed.empty()
            print(f"{binary}: explicit Fast Open fails when the kernel option is disabled")
            return
        for name, peer, expected in (
            ("direct-fast", echo, early_data),
            ("direct-fast", greeter, False),
            ("direct-fast", plain, False),
        ):
            exchange(name, peer)
            expect(peer, name, expected)
        for name, expected in (("socks-fast", early_data), ("inner-fast", False), ("inner-plain", False)):
            exchange(name)
            expect(relay, name, expected)
            if name.startswith("inner-"):
                expect(gateway, name, name == "inner-plain" and early_data)
        for override in (True, False):
            if not override:
                payload = config.replace("override: {tfo: true}", "override: {tfo: false}")
                status, _, body = request("PUT", "/configs", {"payload": payload})
                assert status == 204, (status, body)
            status, _, body = request("GET", "/providers/proxies/nodes")
            assert status == 200 and body["proxies"][0]["tfo"] is override, (status, body)
            exchange("dynamic")
            expect(relay, "dynamic", override and early_data)
    mode = "SYN data" if early_data else "TCP fallback without a server Fast Open cookie"
    print(f"{binary}: {mode}, server-first TCP, chaining and live provider overrides passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    sysctl = int(Path("/proc/sys/net/ipv4/tcp_fastopen").read_text())
    assert sysctl in (0, 1, 519), "run in an isolated network namespace with tcp_fastopen=0, 1 or 519"
    with ExitStack() as stack:
        servers = (
            Server(Peer),
            Server(Peer, greets=True),
            Server(Peer, fast_open=False),
            Server(Socks),
            Server(Gateway),
        )
        for server in servers:
            stack.enter_context(ctl["serving"](server))
        verify(args.original, servers, sysctl)
        verify(args.build, servers, sysctl)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-tfo-"))
            fallback = Path(directory, "fallback.jsonl")
            verify(args.front_door, servers, sysctl, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
