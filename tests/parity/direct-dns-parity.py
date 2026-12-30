#!/usr/bin/env python3
"""Check DNS selection and cache isolation for direct TCP and UDP outbounds."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
from threading import Event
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
        if hasattr(self.server, "queries"):
            self.server.queries.append((packet[13:13 + packet[12]].decode().lower(), kind))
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


def check_rule_resolution(binary, main, direct, port):
    ctl, mixed, listen = free_ports(3)
    main.answer, direct.answer = LOOPBACK, DIRECT
    for split in (False, True):
        config = f"""
mixed-port: {mixed}
ipv6: false
rules: ['IP-CIDR,192.0.2.0/24,REJECT', 'MATCH,DIRECT']
hosts: {{pinned.test: {LOOPBACK}}}
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  use-system-hosts: false
  enhanced-mode: fake-ip
  nameserver: [{LOOPBACK}:{main.server_address[1]}]
"""
        if split:
            config += f"  direct-nameserver: [{LOOPBACK}:{direct.server_address[1]}]\n"
        with daemon(binary, config, ctl, mixed), ExitStack() as sockets:
            wait_for_tcp(mixed, port)
            main.queries.clear()
            direct.queries.clear()
            fake = redir["query"](listen, "retained.test")
            assert fake.startswith("198.18."), fake
            client = socks["start_client"](sockets)
            peer = DIRECT if split else LOOPBACK
            source = expect_udp(client, mixed, fake, port, peer, reported=fake)
            assert expect_udp(client, mixed, fake, port, peer, reported=fake) == source
            expect_udp(socks["start_client"](sockets), mixed, LOOPBACK, port, LOOPBACK)
            expect_udp(socks["start_client"](sockets), mixed, "pinned.test", port, LOOPBACK)
            assert main.queries == [("retained", 1)], main.queries
            assert direct.queries == ([("retained", 1)] if split else []), direct.queries
    print(f"{binary}: DIRECT after a resolving rule, retained Fake-IP and literal destinations passed")


def check_gost_resolution(binary, main, direct):
    gost = runpy.run_path(str(Path(__file__).with_name("gost-relay-parity.py")))
    ctl, mixed = free_ports(2)
    main.answer, direct.answer = LOOPBACK, DIRECT
    main.queries.clear()
    direct.queries.clear()
    with ExitStack() as stack:
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), gost["Relay"])
        relay.tls = relay.ws_path = relay.mux = None
        relay.status = 0
        relay.partial_ready = Event()
        relay.requests = []
        port = stack.enter_context(serving(relay))
        config = f"""
mixed-port: {mixed}
ipv6: false
proxies: [{{name: Relay, type: gost-relay, server: {LOOPBACK}, port: {port}, udp: true}}]
rules: ['MATCH,Relay']
dns:
  enable: true
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{main.server_address[1]}]
  direct-nameserver: [{LOOPBACK}:{direct.server_address[1]}]
"""
        stack.enter_context(daemon(binary, config, ctl, mixed))
        client = socks["start_client"](stack)
        client.connect((LOOPBACK, mixed))
        send, receive = gost["dns"]["udp_send"], gost["dns"]["udp_recv"]
        send(client, target("first.test", 53), b"first")
        assert relay.partial_ready.wait(3)
        send(client, target(DIRECT, 53), b"not the fixed endpoint")
        send(client, target("second.test", 53), b"second")
        for payload in (b"first", b"second"):
            assert receive(client, target(LOOPBACK, 53)) == payload
        assert main.queries == [("first", 1), ("second", 1)], main.queries
        assert not direct.queries, direct.queries
        assert relay.requests == [(129, [(2, target(LOOPBACK, 53)), (4, b"\0\1")])], relay.requests
    print(f"{binary}: GOST fixed endpoint uses main DNS for both names")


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
            upstream.queries = []
            stack.enter_context(serving(upstream))
        for binary in (args.original, args.build):
            if binary:
                program = str(Path(binary).resolve())
                exercise(program, upstreams, port)
                check_rule_resolution(program, *upstreams[:2], port)
                check_gost_resolution(program, *upstreams[:2])


if __name__ == "__main__":
    main()
