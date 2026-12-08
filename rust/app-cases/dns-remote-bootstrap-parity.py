#!/usr/bin/env python3
"""Check which endpoint resolves a named TCP DNS upstream when a proxy is selected."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import struct


retry = runpy.run_path(str(Path(__file__).with_name("dns-truncated-upstream-parity.py")))
routing = retry["routing"]
expect_answer = retry["expect_answer"]
daemon, free_ports, request, serving, read, target, LOOPBACK = (
    routing[name] for name in ("daemon", "free_ports", "request", "serving", "read", "target", "LOOPBACK")
)
ROUTED, DIRECT = routing["ROUTED"], routing["DIRECT"]


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        label = wire[13:13 + wire[12]]
        self.server.lookups[label] += 1
        if label == b"local":
            reply = routing["response"](wire, LOOPBACK)
        else:
            end = routing["dns"]["name_end"](wire, 12)
            reply = wire[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + wire[12:end + 4]
        sock.sendto(reply, self.client_address)


class Remote(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(3)
        assert read(stream, 3) == b"\x05\x01\x00"
        stream.sendall(b"\x05\x00")
        assert read(stream, 3) == b"\x05\x01\x00"
        requested = routing["direct"]["redir"]["read_address"](stream)
        assert requested == target("remote.example.invalid", self.server.dns_port), requested
        stream.sendall(b"\x05\x00\x00" + target(LOOPBACK, 0))
        length, = struct.unpack("!H", read(stream, 2))
        answer = routing["response"](read(stream, length), ROUTED)
        self.server.queries += 1
        stream.sendall(struct.pack("!H", len(answer)) + answer)


def exercise(binary, bootstrap, tcp, relay):
    ctl, mixed = free_ports(2)
    bootstrap.lookups.clear()
    tcp.queries.clear()
    relay.queries = 0
    base = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
proxies:
  - {{name: relay, type: socks5, server: {LOOPBACK}, port: {relay.server_address[1]}}}
proxy-groups:
  - {{name: Pick, type: select, proxies: [relay, DIRECT]}}
rules:
  - 'MATCH,REJECT'
dns:
  enable: true
  default-nameserver: [{LOOPBACK}:{bootstrap.server_address[1]}]
"""
    port = tcp.server_address[1]
    remote = base + f"  nameserver: ['tcp://remote.example.invalid:{port}#Pick']\n"
    with daemon(binary, remote, ctl, mixed):
        expect_answer(ctl, "through-proxy.test", ROUTED)
        assert bootstrap.lookups == {} and tcp.queries == {} and relay.queries == 1, bootstrap.lookups

        # A direct leaf selected by the same group needs the bootstrap resolver.
        local = remote.replace("remote.example.invalid", "local.test")
        assert request(ctl, "PUT", "/configs", {"payload": local})[0] == 204
        assert request(ctl, "PUT", "/proxies/Pick", {"name": "DIRECT"})[0] == 204
        expect_answer(ctl, "through-direct.test", DIRECT)
        assert bootstrap.lookups == {b"local": 1} and tcp.queries == {"tcp": 1}, bootstrap.lookups

        plain = local.replace("#Pick", "")
        assert request(ctl, "PUT", "/configs", {"payload": plain})[0] == 204
        expect_answer(ctl, "untagged.test", DIRECT)
        assert bootstrap.lookups == {b"local": 2} and tcp.queries == {"tcp": 2}, bootstrap.lookups
    print(f"{binary}: remote DNS hostname and direct group bootstrap parity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        bootstrap = socketserver.UDPServer((LOOPBACK, 0), Bootstrap)
        bootstrap.lookups = Counter()
        stack.enter_context(serving(bootstrap))
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), retry["TcpDns"])
        tcp.answer, tcp.queries = DIRECT, Counter()
        port = stack.enter_context(serving(tcp))
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), Remote)
        relay.dns_port = port
        stack.enter_context(serving(relay))
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), bootstrap, tcp, relay)


if __name__ == "__main__":
    main()
