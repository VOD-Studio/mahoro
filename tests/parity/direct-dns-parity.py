#!/usr/bin/env python3
"""Check DNS selection and cache isolation for direct TCP and UDP outbounds."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import time


redir = runpy.run_path(str(Path(__file__).with_name("redir-host-parity.py")))
dns, socks = redir["dns"], redir["socks"]
LOOPBACK, DIRECT, POLICY = "127.0.0.1", "127.0.0.2", "127.0.0.3"
daemon, request, free_ports, serving = (socks[name] for name in ("daemon", "request", "free_ports", "serving"))
target, read = socks["target"], socks["read"]


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        end = dns["name_end"](packet, 12)
        kind, _ = struct.unpack_from("!2H", packet, end)
        answer = b""
        if kind == 1:
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(self.server.answer)
        header = packet[:2] + struct.pack("!5H", 0x8180, 1, bool(answer), 0, 0)
        sock.sendto(header + packet[12:end + 4] + answer, self.client_address)


class TcpPeer(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.sendall(socket.inet_aton(stream.getsockname()[0]))


class UdpPeer(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        source_port = struct.pack("!H", self.client_address[1])
        address = socket.inet_aton(sock.getsockname()[0])
        sock.sendto(source_port + address + data, self.client_address)


def expect_tcp(mixed, host, port, peer):
    with socket.create_connection((LOOPBACK, mixed), timeout=3) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + target(host, port))
        assert read(stream, 3) == b"\x05\x00\x00"
        redir["read_address"](stream)
        actual = socket.inet_ntoa(read(stream, 4))
        assert actual == peer, (host, peer, actual)


def wait_for_tcp(mixed, port):
    deadline = time.monotonic() + 5
    while True:
        try:
            expect_tcp(mixed, LOOPBACK, port, LOOPBACK)
            return
        except (OSError, AssertionError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.025)


def expect_udp(client, mixed, host, port, peer, reported=None):
    payload = b"direct DNS"
    client.sendto(b"\0\0\0" + target(host, port) + payload, (LOOPBACK, mixed))
    reply, source = client.recvfrom(65535)
    assert source == (LOOPBACK, mixed), source
    header = b"\0\0\0" + target(reported or peer, port)
    assert reply.startswith(header), reply.hex()
    source_port, address = struct.unpack_from("!H4s", reply, len(header))
    assert socket.inet_ntoa(address) == peer, (host, peer, reply.hex())
    assert reply[len(header) + 6:] == payload, reply.hex()
    return source_port


def exercise(binary, upstreams, port):
    ctl, mixed, listen = free_ports(3)
    main, direct, policy = upstreams
    main.answer, direct.answer, policy.answer = LOOPBACK, DIRECT, POLICY
    config = f"""
mixed-port: {mixed}
mode: rule
ipv6: false
log-level: warning
proxy-groups:
  - {{name: Pick, type: select, proxies: [DIRECT]}}
rules:
  - DOMAIN, builtin.test, DIRECT
  - MATCH,Pick
hosts:
  hosts.test: {LOOPBACK}
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  use-system-hosts: false
  enhanced-mode: fake-ip
  nameserver: [{LOOPBACK}:{main.server_address[1]}]
  nameserver-policy:
    '+.policy.test': {LOOPBACK}:{policy.server_address[1]}
"""
    dedicated = config + f"  direct-nameserver: [{LOOPBACK}:{direct.server_address[1]}]\n"
    with daemon(binary, dedicated, ctl, mixed) as home:
        wait_for_tcp(mixed, port)
        for name, backend in (
            ("builtin.test", DIRECT), ("plain.test", DIRECT), ("first.policy.test", DIRECT),
            ("hosts.test", LOOPBACK), (LOOPBACK, LOOPBACK),
        ):
            expect_tcp(mixed, name, port, backend)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            source = expect_udp(client, mixed, "udp.policy.test", port, DIRECT)
            assert expect_udp(client, mixed, "other.test", port, DIRECT) == source
            fake = redir["query"](listen, "udp-lease.test")
            assert fake.startswith("198.18."), fake
            assert expect_udp(client, mixed, fake, port, DIRECT, reported=fake) == source
            stats = socks["connection"](ctl, client)
            assert stats["chains"] == ["DIRECT", "Pick"], stats

        result = request(ctl, "GET", "/dns/query?name=plain.test&type=A")
        assert result[0] == 200 and result[2]["Answer"][0]["data"] == LOOPBACK, result
        direct.answer = POLICY
        expect_tcp(mixed, "plain.test", port, DIRECT)
        expect_tcp(mixed, "uncached.test", port, POLICY)
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        expect_tcp(mixed, "plain.test", port, POLICY)
        direct.answer = DIRECT

        following = dedicated + "  direct-nameserver-follow-policy: true\n"
        assert request(ctl, "PUT", "/configs", {"payload": following})[0] == 204
        expect_tcp(mixed, "first.policy.test", port, POLICY)
        expect_tcp(mixed, "plain.test", port, DIRECT)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            expect_udp(client, mixed, "udp.policy.test", port, POLICY)

        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        expect_tcp(mixed, "plain.test", port, LOOPBACK)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            client.settimeout(3)
            expect_udp(client, mixed, "udp.policy.test", port, POLICY)

        invalid = config + "  direct-nameserver: [rcode://unknown]\n"
        status, _, result = request(ctl, "PUT", "/configs", {"payload": invalid})
        assert status == 400 and "unsupported RCode type: unknown" in result["message"], (status, result)
        validate = runpy.run_path(str(Path(__file__).with_name("dns-policy-parity.py")))["check_config"]
        validate(binary, home, dedicated)
        validate(binary, home, invalid, "unsupported RCode type: unknown")
    print(f"{binary}: direct resolver TCP, UDP, policy inheritance, cache and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        peers = socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpPeer)
        port = stack.enter_context(serving(peers))
        for address in (LOOPBACK, DIRECT, POLICY):
            if address != LOOPBACK:
                stack.enter_context(serving(socketserver.ThreadingTCPServer((address, port), TcpPeer)))
            stack.enter_context(serving(socketserver.UDPServer((address, port), UdpPeer)))
        upstreams = [socketserver.UDPServer((LOOPBACK, 0), Upstream) for _ in range(3)]
        for upstream in upstreams:
            stack.enter_context(serving(upstream))
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), upstreams, port)


if __name__ == "__main__":
    main()
