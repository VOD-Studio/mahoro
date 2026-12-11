#!/usr/bin/env python3
"""Check Hosts aliases and multi-address selection on real proxy connections."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


def helpers(name):
    return runpy.run_path(str(Path(__file__).with_name(f"{name}-parity.py")))


controller = helpers("controller")
dns = helpers("dns-listener")
socks = helpers("socks-udp")
LOOPBACK = controller["LOOPBACK"]
ADDRESSES = ("127.0.0.1", "127.0.0.2")
HOST = "hosts-route.test"
ALIAS = "hosts-alias.test"


class TcpTarget(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.recv(1):
            self.request.sendall(socket.inet_aton(self.server.server_address[0]))


class UdpTarget(socketserver.BaseRequestHandler):
    def handle(self):
        _, listener = self.request
        listener.sendto(socket.inet_aton(self.server.server_address[0]), self.client_address)


def tcp_destination(mixed, ctl, port):
    with socket.create_connection((LOOPBACK, mixed), timeout=2) as client:
        endpoint = f"{ALIAS}:{port}"
        client.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
        with client.makefile("rb") as response:
            status = response.readline()
            assert status.split()[1:2] == [b"200"], status
            for line in response:
                if line == b"\r\n":
                    break
            client.sendall(b"x")
            address = socket.inet_ntoa(response.read(4))
            code, _, snapshot = controller["request"](ctl, "GET", "/connections")
            assert code == 200, snapshot
            source_port = str(client.getsockname()[1])
            metadata, = [
                connection["metadata"] for connection in snapshot["connections"]
                if connection["metadata"]["sourcePort"] == source_port
            ]
            assert metadata["host"] == HOST, metadata
            assert metadata["dnsMode"] == "hosts", metadata
            assert metadata["destinationIP"] == address, metadata
            return address


def udp_destination(mixed, port):
    with ExitStack() as stack:
        control = stack.enter_context(socket.create_connection((LOOPBACK, mixed), timeout=2))
        control.sendall(b"\x05\x01\x00")
        assert socks["read"](control, 2) == b"\x05\x00"
        control.sendall(b"\x05\x03\x00" + socks["target"]("0.0.0.0", 0))
        assert socks["read"](control, 10) == b"\x05\x00\x00" + socks["target"](LOOPBACK, mixed)
        client = socks["start_client"](stack)
        header = b"\x00\x00\x00"
        client.sendto(header + socks["target"](ALIAS, port) + b"x", (LOOPBACK, mixed))
        reply, peer = client.recvfrom(65535)
        assert peer == (LOOPBACK, mixed), peer
        assert reply.startswith(header), reply.hex()
        return socket.inet_ntoa(reply[-4:])


def assert_rotation(connect):
    observed = set()
    for _ in range(32):
        address = connect()
        assert address in ADDRESSES, address
        observed.add(address)
        if observed == set(ADDRESSES):
            return
    raise AssertionError(f"repeated connections selected only {observed}")


def verify(binary, tcp_port, udp_port, upstream):
    ctl, mixed, dns_port = controller["free_ports"](3)
    config = f"""
mixed-port: {mixed}
log-level: warning
ipv6: false
hosts:
  {HOST}: [{", ".join(ADDRESSES)}]
  {ALIAS}: {HOST}
dns:
  enable: true
  listen: {LOOPBACK}:{dns_port}
  enhanced-mode: redir-host
  use-hosts: true
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
rules:
  - DOMAIN,{ALIAS},REJECT
  - DOMAIN,{HOST},DIRECT
  - MATCH,REJECT
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-hosts-routing-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with controller["daemon"](binary, config, ctl, mixed, env=env):
            query = dns["question"](HOST)
            _, answers, _ = dns["decode"](dns["wait_for_dns"](dns_port, query), query)
            assert [socket.inet_ntoa(data) for kind, _, _, data in answers if kind == 1] == list(ADDRESSES), answers
            # DNS can answer before the daemon starts routing inbound connections.
            deadline = time.monotonic() + 5
            while True:
                try:
                    assert tcp_destination(mixed, ctl, tcp_port) in ADDRESSES
                    break
                except (AssertionError, OSError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            assert_rotation(lambda: tcp_destination(mixed, ctl, tcp_port))
            assert_rotation(lambda: udp_destination(mixed, udp_port))
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: Hosts alias routing, TCP and UDP address selection, and DNS answer order passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        serving = controller["serving"]
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpTarget)))
        stack.enter_context(serving(socketserver.ThreadingTCPServer((ADDRESSES[1], tcp_port), TcpTarget)))
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), UdpTarget)))
        stack.enter_context(serving(socketserver.UDPServer((ADDRESSES[1], udp_port), UdpTarget)))
        upstream = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), dns["Upstream"])))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), tcp_port, udp_port, upstream)


if __name__ == "__main__":
    main()
