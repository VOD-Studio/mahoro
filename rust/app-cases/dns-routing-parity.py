#!/usr/bin/env python3
"""Replay DNS upstream routing through the configured SOCKS5 outbound."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct


direct = runpy.run_path(str(Path(__file__).with_name("direct-dns-parity.py")))
dns = direct["dns"]
daemon, free_ports, request, serving, target, read, LOOPBACK = (
    direct[name] for name in ("daemon", "free_ports", "request", "serving", "target", "read", "LOOPBACK")
)
ROUTED, DIRECT = "192.0.2.20", "192.0.2.21"


def response(packet, address):
    end = dns["name_end"](packet, 12)
    kind, _ = struct.unpack_from("!2H", packet, end)
    answer = b""
    if kind == 1:
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    header = packet[:2] + struct.pack("!5H", 0x8180, 1, bool(answer), 0, 0)
    return header + packet[12:end + 4] + answer


class UdpDns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        sock.sendto(response(packet, self.server.answer), self.client_address)


class SocksRoute(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(4)
        version, methods = read(stream, 2)
        assert version == 5 and 0 in read(stream, methods)
        stream.sendall(b"\x05\x00")
        version, command, reserved = read(stream, 3)
        assert version == 5 and reserved == 0
        destination = direct["redir"]["read_address"](stream)
        stream.sendall(b"\x05\x00\x00" + target(LOOPBACK, self.server.server_address[1]))
        if command == 1:
            assert destination == target(LOOPBACK, self.server.dns_tcp_port), destination
            length, = struct.unpack("!H", read(stream, 2))
            reply = response(read(stream, length), ROUTED)
            self.server.queries["tcp", self.server.dns_tcp_port] += 1
            stream.sendall(struct.pack("!H", len(reply)) + reply)
        else:
            assert command == 3
            stream.recv(1)


class SocksDatagram(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        assert packet[:4] == b"\0\0\0\x01", packet.hex()
        port, = struct.unpack_from("!H", packet, 8)
        self.server.queries["udp", port] += 1
        sock.sendto(packet[:10] + response(packet[10:], ROUTED), self.client_address)


def exercise(binary, upstreams, relay, queries):
    ctl, mixed, listen, tcp = free_ports(4)
    upstream, fallback, bootstrap = (server.server_address[1] for server in upstreams)
    relay.dns_tcp_port = tcp
    queries.clear()
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
proxies:
  - {{name: relay, type: socks5, server: gateway.test, port: {relay.server_address[1]}, udp: true}}
rules:
  - 'DOMAIN,dns-upstream.test,relay'
  - 'DST-PORT,{fallback},relay'
  - 'DST-PORT,{tcp},relay'
  - 'MATCH,REJECT'
dns:
  enable: true
  enhanced-mode: redir-host
  listen: {LOOPBACK}:{listen}
  respect-rules: true
  nameserver: ['udp://dns-upstream.test:{upstream}']
  fallback: [{LOOPBACK}:{fallback}]
  fallback-lazy-query: true
  fallback-filter:
    geoip: false
    domain: ['+.fallback.test']
  default-nameserver: [{LOOPBACK}:{bootstrap}]
  proxy-server-nameserver: [{LOOPBACK}:{bootstrap}]
  nameserver-policy:
    '+.tcp.test': tcp://{LOOPBACK}:{tcp}
    '+.override.test': 'udp://{LOOPBACK}:{upstream}#DIRECT'
"""
    with daemon(binary, config, ctl, mixed):
        for host, expected in (
            ("main.test", ROUTED), ("a.fallback.test", ROUTED), ("a.tcp.test", ROUTED),
            ("a.override.test", DIRECT),
        ):
            actual = direct["redir"]["query"](listen, host)
            assert actual == expected, (host, expected, actual)
        assert queries == {("udp", upstream): 1, ("udp", fallback): 1, ("tcp", tcp): 1}, queries

        tagged = config.replace("respect-rules: true", "respect-rules: false").replace(
            f"udp://dns-upstream.test:{upstream}", f"udp://{LOOPBACK}:{upstream}#relay",
        )
        assert request(ctl, "PUT", "/configs", {"payload": tagged})[0] == 204
        status, _, body = request(ctl, "GET", "/dns/query?name=tagged.test&type=A")
        assert status == 200 and body["Answer"][0]["data"] == ROUTED, (status, body)
        assert queries["udp", upstream] == 2, queries

        plain = tagged.replace("#relay", "")
        assert request(ctl, "PUT", "/configs", {"payload": plain})[0] == 204
        assert direct["redir"]["query"](listen, "local-path.test") == DIRECT
        assert queries["udp", upstream] == 2, queries
    print(f"{binary}: DNS rules, fallback, TCP policy and explicit outbound routing passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRoute)
        port = stack.enter_context(serving(relay))
        udp_relay = socketserver.UDPServer((LOOPBACK, port), SocksDatagram)
        stack.enter_context(serving(udp_relay))
        relay.queries = udp_relay.queries = Counter()
        upstreams = [socketserver.UDPServer((LOOPBACK, 0), UdpDns) for _ in range(3)]
        for upstream, answer in zip(upstreams, (DIRECT, DIRECT, LOOPBACK), strict=True):
            upstream.answer = answer
            stack.enter_context(serving(upstream))
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), upstreams, relay, relay.queries)


if __name__ == "__main__":
    main()
