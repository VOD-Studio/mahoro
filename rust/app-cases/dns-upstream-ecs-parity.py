#!/usr/bin/env python3
"""Compare the EDNS Client Subnet options sent to loopback DNS upstreams."""

import argparse
from collections import Counter
from contextlib import ExitStack
import ipaddress
from pathlib import Path
import runpy
import socket
import socketserver
import struct


retry = runpy.run_path(str(Path(__file__).with_name("dns-truncated-upstream-parity.py")))
dns = retry["routing"]["dns"]
daemon, free_ports, request, serving, LOOPBACK = (
    dns[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
ANSWER = "192.0.2.99"
V4, V6, HOST = "198.51.100.222/25", "2001:db8:11:12:cafe::1/73", "2001:db8::cafe"
CLIENT = "192.0.2.0/24"
NSID = (3, b"")


def subnet(value):
    network = ipaddress.ip_network(value, strict=False)
    family = 1 if network.version == 4 else 2
    address = network.network_address.packed[: (network.prefixlen + 7) // 8]
    return (8, struct.pack("!HBB", family, network.prefixlen, 0) + address)


def with_options(query, options):
    payload = b"".join(struct.pack("!HH", code, len(data)) + data for code, data in options)
    return query[:10] + b"\x00\x01" + query[12:] + (
        b"\x00" + struct.pack("!HHIH", 41, 1232, 0x8000, len(payload)) + payload
    )


def read_opt(wire, offset):
    if wire[10:12] == b"\x00\x00":
        return None
    assert wire[10:12] == b"\x00\x01" and wire[offset] == 0, wire.hex()
    kind, payload_size, ttl, length = struct.unpack_from("!HHIH", wire, offset + 1)
    assert kind == 41 and offset + 11 + length == len(wire), wire.hex()
    offset += 11
    options = []
    while offset < len(wire):
        code, length = struct.unpack_from("!HH", wire, offset)
        offset += 4
        options.append((code, wire[offset:offset + length]))
        offset += length
    return payload_size, ttl, options


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        end = dns["name_end"](wire, 12)
        label = wire[13:13 + wire[12]].decode()
        self.server.received[label] = read_opt(wire, end + 4)
        answer = LOOPBACK if label == "peer" else ANSWER
        sock.sendto(retry["routing"]["response"](wire, answer), self.client_address)


def check_dns(listen, name, options=None):
    query = dns["question"](name)
    if options is not None:
        query = with_options(query, options)
    _, answers, _ = dns["decode"](dns["udp_query"](listen, query), query)
    assert [socket.inet_ntoa(data) for kind, _, _, data in answers if kind == 1] == [ANSWER], answers


def check_new_opt(opt, expected):
    payload_size, ttl, options = opt
    assert max(payload_size, 512) == 512 and ttl == 0 and options == [expected], opt


def exercise(binary, upstream, tcp, received):
    ctl, mixed, listen = free_ports(3)
    received.clear()
    ns = f"udp://{LOOPBACK}:{upstream}"
    main = f"'{ns}#ecs={V4}'"
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  nameserver: [{main}]
  default-nameserver: ['{ns}#ecs=203.0.113.10']
  nameserver-policy:
    '+.override.test': ['{ns}#ecs={V6}&ecs-override=true']
    '+.bare.test': ['{ns}#ecs={HOST}']
    '+.invalid.test': ['{ns}#ecs=invalid&ecs-override=true']
    '+.bootstrap.test': ['tcp://peer.test:{tcp}']
    '+.rcode.test': ['rcode://refused#ecs={V4}']
"""
    with daemon(binary, config, ctl, mixed):
        check_dns(listen, "added.test")
        check_new_opt(received["added"], subnet(V4))
        check_dns(listen, "preserved.test", [subnet(CLIENT), NSID])
        assert received["preserved"] == (1232, 0x8000, [subnet(CLIENT), NSID]), received
        check_dns(listen, "replacement.override.test", [subnet(CLIENT), NSID])
        assert received["replacement"] == (1232, 0x8000, [subnet(V6), NSID]), received
        check_dns(listen, "unrelated.override.test", [NSID])
        assert received["unrelated"] == (1232, 0x8000, [NSID, subnet(V6)]), received
        check_dns(listen, "full.bare.test")
        check_new_opt(received["full"], subnet(HOST))
        check_dns(listen, "bad.invalid.test", [subnet(CLIENT)])
        assert received["bad"] == (1232, 0x8000, [subnet(CLIENT)]), received
        check_dns(listen, "no-opt.invalid.test")
        assert received["no-opt"] is None, received

        retry["expect_answer"](ctl, "resolved.bootstrap.test", ANSWER)
        check_new_opt(received["peer"], subnet("203.0.113.10"))

        status, _, body = request(ctl, "GET", "/dns/query?name=wrapped.rcode.test&type=A")
        assert status == 500 and "Answer" not in body, (status, body)

        result = request(ctl, "PUT", "/configs", {"payload": config.replace(main, ns)})
        assert result[0] == 204, result
        check_dns(listen, "added.test")
        assert received["added"] is None, received
    print(f"{binary}: DNS upstream ECS insertion, preservation, override and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        server = socketserver.UDPServer((LOOPBACK, 0), Upstream)
        server.received = {}
        port = stack.enter_context(serving(server))
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), retry["TcpDns"])
        tcp.answer, tcp.queries = ANSWER, Counter()
        tcp_port = stack.enter_context(serving(tcp))
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), port, tcp_port, server.received)


if __name__ == "__main__":
    main()
