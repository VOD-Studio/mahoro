#!/usr/bin/env python3
"""Replay upstream UDP truncation and the resulting TCP DNS retry."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import struct


routing = runpy.run_path(str(Path(__file__).with_name("dns-routing-parity.py")))
daemon, free_ports, request, serving, read, LOOPBACK = (
    routing[name] for name in ("daemon", "free_ports", "request", "serving", "read", "LOOPBACK")
)
PARTIAL = "192.0.2.31"
COMPLETE = "192.0.2.32"


class UdpDns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        self.server.queries["udp"] += 1
        first_label = packet[13:13 + packet[12]]
        reply = bytearray(routing["response"](packet, PARTIAL))
        if first_label != b"small":
            reply[2] |= 2
        if first_label == b"incomplete":
            reply.pop()
        sock.sendto(reply, self.client_address)


class TcpDns(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        length, = struct.unpack("!H", read(stream, 2))
        answer = routing["response"](read(stream, length), self.server.answer)
        self.server.queries["tcp"] += 1
        stream.sendall(struct.pack("!H", len(answer)) + answer)


def expect_answer(ctl, name, address):
    status, _, body = request(ctl, "GET", f"/dns/query?name={name}&type=A")
    assert status == 200 and body["TC"] is False, (name, status, body)
    assert [record["data"] for record in body["Answer"]] == [address], (name, body)


def exercise(binary, endpoints, relay):
    ctl, mixed = free_ports(2)
    main, bootstrap, broken = endpoints
    relay.dns_tcp_port = main.server_address[1]
    for counter in (main.queries, bootstrap.queries, broken.queries, relay.queries):
        counter.clear()
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
proxies:
  - {{name: relay, type: socks5, server: {LOOPBACK}, port: {relay.server_address[1]}}}
rules:
  - 'NETWORK,UDP,DIRECT'
  - 'DST-PORT,{main.server_address[1]},relay'
  - 'MATCH,DIRECT'
dns:
  enable: true
  nameserver: [{LOOPBACK}:{main.server_address[1]}]
  default-nameserver: [{LOOPBACK}:{bootstrap.server_address[1]}]
  proxy-server-nameserver: [{LOOPBACK}:{bootstrap.server_address[1]}]
  nameserver-policy:
    '+.boot.test': udp://dns-upstream.test:{main.server_address[1]}
    '+.broken.test': udp://{LOOPBACK}:{broken.server_address[1]}
"""
    with daemon(binary, config, ctl, mixed):
        expect_answer(ctl, "small.test", PARTIAL)
        assert main.queries == {"udp": 1}, main.queries
        for name in ("full.test", "incomplete.test"):
            expect_answer(ctl, name, COMPLETE)
            expect_answer(ctl, name, COMPLETE)
        assert main.queries == {"udp": 3, "tcp": 2}, main.queries
        expect_answer(ctl, "via.boot.test", COMPLETE)
        assert bootstrap.queries == {"udp": 1, "tcp": 1}, bootstrap.queries

        status, _, body = request(ctl, "GET", "/dns/query?name=no-tcp.broken.test&type=A")
        assert status == 500 and "Answer" not in body, (status, body)
        assert broken.queries["udp"] >= 1, broken.queries

        routed = config + "  respect-rules: true\n"
        assert request(ctl, "PUT", "/configs", {"payload": routed})[0] == 204
        before = main.queries.copy()
        for _ in range(2):
            expect_answer(ctl, "routed.test", routing["ROUTED"])
        assert main.queries == before + Counter({"udp": 1}), main.queries
        assert relay.queries == {("tcp", main.server_address[1]): 1}, relay.queries
    print(f"{binary}: upstream DNS TCP retry, cache, bootstrap and failed retry passed")


def paired_upstream(stack, answer):
    tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpDns)
    port = stack.enter_context(serving(tcp))
    udp = socketserver.UDPServer((LOOPBACK, port), UdpDns)
    tcp.answer = answer
    tcp.queries = udp.queries = Counter()
    stack.enter_context(serving(udp))
    return udp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), routing["SocksRoute"])
        relay.queries = Counter()
        stack.enter_context(serving(relay))
        main = paired_upstream(stack, COMPLETE)
        bootstrap = paired_upstream(stack, LOOPBACK)
        broken = socketserver.UDPServer((LOOPBACK, 0), UdpDns)
        broken.queries = Counter()
        stack.enter_context(serving(broken))
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), (main, bootstrap, broken), relay)


if __name__ == "__main__":
    main()
