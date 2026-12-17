#!/usr/bin/env python3
"""Compare per-proxy MPTCP negotiation, chained transports and TCP fallback with mihomo."""

import argparse
from contextlib import ExitStack
import errno
from pathlib import Path
from queue import Queue
import runpy
import socket
import socketserver
import struct
import tempfile
from threading import Event


sockets = runpy.run_path(str(Path(__file__).with_name("inbound-socket-parity.py")))
chained = runpy.run_path(str(Path(__file__).with_name("dialer-proxy-parity.py")))
udp = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
ctl = sockets["ctl"]
LOOPBACK = ctl["LOOPBACK"]
IPPROTO_MPTCP, SOL_MPTCP, MPTCP_INFO, MPTCP_INFO_FLAG_FALLBACK = (
    sockets[name] for name in ("IPPROTO_MPTCP", "SOL_MPTCP", "MPTCP_INFO", "MPTCP_INFO_FLAG_FALLBACK")
)


def negotiated_mptcp(stream):
    try:
        info = stream.getsockopt(SOL_MPTCP, MPTCP_INFO, 16)
    except OSError as error:
        if error.errno not in (errno.EOPNOTSUPP, errno.ENOPROTOOPT):
            raise
        return False
    flags, = struct.unpack_from("=I", info, 8)
    return not flags & MPTCP_INFO_FLAG_FALLBACK


class ObservedSocks(chained["SocksRelay"]):
    def read_greeting(self):
        greeted = super().read_greeting()
        if greeted:
            self.server.observed.put(negotiated_mptcp(self.request))
        return greeted


class ObservedGateway(chained["Gateway"]):
    def handle(self):
        self.server.observed.put(negotiated_mptcp(self.request))
        super().handle()


class ObservedUdpControl(udp["RelayControl"]):
    def handle(self):
        self.server.observed.put(negotiated_mptcp(self.request))
        super().handle()


class RelayServer(socketserver.ThreadingTCPServer):
    def __init__(self, handler, mptcp_available):
        super().__init__((LOOPBACK, 0), handler, bind_and_activate=False)
        self.observed = Queue()
        try:
            if mptcp_available:
                self.socket.close()
                self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM, IPPROTO_MPTCP)
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise


def verify(binary, servers, available, env=None):
    relay, tcp_only, gateway, udp_control = servers
    control, mixed, target, virtual_relay = ctl["free_ports"](4)
    relay_port = relay.server_address[1]
    tcp_port = tcp_only.server_address[1]
    gateway_port = gateway.server_address[1]
    udp_control_port = udp_control.server_address[1]
    gateway.destination = f"{LOOPBACK}:{virtual_relay}"
    gateway.forward = relay_port
    config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxies:
  - {{name: native, type: socks5, server: {LOOPBACK}, port: {relay_port}, mptcp: 1}}
  - {{name: plain, type: socks5, server: {LOOPBACK}, port: {relay_port}}}
  - {{name: tcp-only-peer, type: socks5, server: {LOOPBACK}, port: {tcp_port}, mptcp: true}}
  - {{name: mp-gateway, type: http, server: {LOOPBACK}, port: {gateway_port}, mptcp: true}}
  - {{name: plain-gateway, type: http, server: {LOOPBACK}, port: {gateway_port}}}
  - {{name: through-mp, type: socks5, server: {LOOPBACK}, port: {virtual_relay}, dialer-proxy: mp-gateway}}
  - {{name: through-tcp, type: socks5, server: {LOOPBACK}, port: {virtual_relay}, mptcp: true, dialer-proxy: plain-gateway}}
  - {{name: udp-control, type: socks5, server: {LOOPBACK}, port: {udp_control_port}, username: user, password: pass, udp: true, mptcp: true}}
proxy-providers:
  nodes:
    type: inline
    override: {{mptcp: true}}
    payload:
      - {{name: dynamic, type: socks5, server: {LOOPBACK}, port: {relay_port}}}
proxy-groups:
  - name: Pick
    type: select
    proxies: [native, plain, tcp-only-peer, through-mp, through-tcp, udp-control]
    use: [nodes]
rules: ["MATCH,Pick"]
"""

    def request(method, path, payload=None):
        return ctl["request"](control, method, path, payload)

    def exchange(name):
        assert request("PUT", "/proxies/Pick", {"name": name})[0] == 204
        with ctl["proxy_client"](mixed, target, "http") as stream:
            stream.sendall(b"ping")
            with stream.makefile("rb") as data:
                assert data.read(4) == b"pong", name

    with ctl["daemon"](binary, config, control, mixed, env=env):
        for name, enabled in (
            ("native", True), ("plain", False), ("tcp-only-peer", True),
            ("through-mp", False), ("through-tcp", True), ("mp-gateway", True),
        ):
            status, _, body = request("GET", f"/proxies/{name}")
            assert status == 200 and body["mptcp"] is enabled, (status, body)
        for name, peer, expected in (
            ("native", relay, available),
            ("plain", relay, False),
            ("tcp-only-peer", tcp_only, False),
            ("dynamic", relay, available),
            ("through-mp", relay, False),
            ("through-tcp", relay, False),
        ):
            exchange(name)
            assert peer.observed.get(timeout=3) is expected, (binary, name, expected)
            if name.startswith("through-"):
                assert gateway.observed.get(timeout=3) is (name == "through-mp" and available), name

        assert request("PUT", "/proxies/Pick", {"name": "udp-control"})[0] == 204
        with ExitStack() as stack:
            client = udp["start_client"](stack)
            udp["exchange"](client, mixed, udp["target"](LOOPBACK, target), b"datagram")
            assert udp_control.observed.get(timeout=3) is available

        for enabled in (True, False):
            if not enabled:
                payload = config.replace("override: {mptcp: true}", "override: {mptcp: false}")
                status, _, body = request("PUT", "/configs", {"payload": payload})
                assert status == 204, (status, body)
            status, _, body = request("GET", "/providers/proxies/nodes")
            assert status == 200 and body["proxies"][0]["mptcp"] is enabled, (status, body)
            exchange("dynamic")
            assert relay.observed.get(timeout=3) is (enabled and available)

    mode = "negotiated MPTCP" if available else "kernel-disabled TCP fallback"
    print(f"{binary}: {mode}, provider overrides, dialer-proxy and SOCKS5 UDP control passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--mptcp-fallback", action="store_true",
                        help="require a network namespace with MPTCP disabled")
    args = parser.parse_args()
    available = sockets["supports_mptcp"]()
    assert available != args.mptcp_fallback, "choose negotiation or kernel-disabled fallback"
    with ExitStack() as stack:
        udp_peer = socketserver.UDPServer((LOOPBACK, 0), udp["RelayEcho"])
        udp_peer.received = []
        control = RelayServer(ObservedUdpControl, available)
        control.relay_port = udp_peer.server_address[1]
        control.retire_control = Event()
        stack.enter_context(ctl["serving"](udp_peer))
        servers = (
            RelayServer(ObservedSocks, available),
            RelayServer(ObservedSocks, False),
            RelayServer(ObservedGateway, available),
            control,
        )
        for server in servers:
            stack.enter_context(ctl["serving"](server))
        stack.callback(control.retire_control.set)
        verify(args.original, servers, available)
        verify(args.build, servers, available)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-mptcp-"))
            fallback = Path(directory, "fallback.jsonl")
            verify(args.front_door, servers, available, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
