#!/usr/bin/env python3
"""Check per-upstream DNS record-type filtering against mihomo."""

import argparse
from collections import Counter
from pathlib import Path
import runpy
import socket
import socketserver
import struct


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
daemon, free_ports, request, serving, LOOPBACK, name_end, question, tcp_query, udp_query = (
    dns[name] for name in (
        "daemon", "free_ports", "request", "serving", "LOOPBACK", "name_end", "question", "tcp_query", "udp_query",
    )
)
BINARY_ALPN = b"\x00\x01\x00" + struct.pack("!HH", 1, 5) + b"\x02h2\x01\xff"
RECORD_DATA = {
    1: socket.inet_pton(socket.AF_INET, "192.0.2.98"),
    16: b"\x04test",
    18: b"\x00\x01\x03afs\x04test\x00",
    28: socket.inet_pton(socket.AF_INET6, "2001:db8::98"),
    64: BINARY_ALPN,
    65: BINARY_ALPN,
    65280: b"\x01\x02",
}


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        end = name_end(wire, 12)
        kind, _ = struct.unpack_from("!2H", wire, end)
        first_label = wire[13:13 + wire[12]]
        self.server.queries[first_label, kind] += 1
        if first_label == b"binary" or kind == 28:
            types = (kind,)
        else:
            types = (kind, 28, 65)
        section = b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(RECORD_DATA[kind])) + RECORD_DATA[kind]
            for kind in types
        )
        response = wire[:2] + struct.pack("!5H", 0x8180, 1, *([len(types)] * 3))
        sock.sendto(response + wire[12:end + 4] + section * 3, self.client_address)


def lookup(port, name, kind, *, tcp=None):
    query = question(name, kind)
    reply = udp_query(port, query) if tcp is None else tcp_query(tcp, query)
    assert reply[:2] == query[:2], reply.hex()
    flags, questions, *counts = struct.unpack_from("!5H", reply, 2)
    assert flags & 0x8000 and questions == 1 and flags & 0xf == 0, reply.hex()
    offset = name_end(reply, 12) + 4
    sections = []
    for count in counts:
        records = []
        for _ in range(count):
            offset = name_end(reply, offset)
            kind, _, _, length = struct.unpack_from("!HHIH", reply, offset)
            offset += 10
            if kind in (64, 65):
                assert reply[offset:offset + length] == BINARY_ALPN, (name, reply.hex())
            offset += length
            records.append(kind)
        sections.append(records)
    assert offset == len(reply), reply.hex()
    return flags, sections


def exercise(binary, upstream, queries):
    ctl, mixed, listen = free_ports(3)
    queries.clear()
    main = f"udp://{LOOPBACK}:{upstream}"
    params = (
        "%64isable-ipv6=true&disable-qtype-65=true&disable-qtype-18=true"
        "&disable-qtype-16=true&disable-qtype-16=false&disable-qtype-65280=true"
    )
    config = f"""
mixed-port: {mixed}
ipv6: true
log-level: warning
dns:
  enable: true
  ipv6: true
  listen: {LOOPBACK}:{listen}
  nameserver: ['{main}#{params}']
  default-nameserver: ['{main}#disable-ipv4=true&disable-ipv6=true']
  nameserver-policy:
    '+.v4-blocked.test': ['{main}#DIRECT&disable-ipv4=true']
    '+.rcode.test': ['rcode://refused#disable-ipv4=true']
    '+.boot.test': ['tcp://upstream.test:{upstream}']
"""
    with daemon(binary, config, ctl, mixed):
        for name, kind, expected in (
            ("blocks-v6.test", 28, []), ("blocks-https.test", 65, []), ("blocks-afsdb.test", 18, []),
            ("v4-blocked.test", 1, []), ("rcode.test", 1, []),
            ("kept.test", 1, [1]), ("kept-txt.test", 16, [16]), ("unknown.test", 65280, [65280]),
        ):
            flags, sections = lookup(listen, name, kind)
            assert sections == [expected] * 3, (name, sections)
            if not expected:
                assert flags & 0x0480 == 0x0480, (name, hex(flags))
        assert queries == {(b"kept", 1): 1, (b"kept-txt", 16): 1, (b"unknown", 65280): 1}, queries

        for name in ("rcode.test", "boot.test"):
            kind = "TXT" if name == "rcode.test" else "A"
            status, _, body = request(ctl, "GET", f"/dns/query?name={name}&type={kind}")
            assert status == 500 and "Answer" not in body, (name, status, body)
        assert all(label != b"upstream" for label, _ in queries), queries

        plain = config.replace(f"{main}#{params}", main)
        assert request(ctl, "PUT", "/configs", {"payload": plain})[0] == 204
        assert lookup(listen, "blocks-v6.test", 28)[1] == [[28]] * 3
        assert queries[b"blocks-v6", 28] == 1, queries

        for kind, query_type in ((64, "SVCB"), (65, "HTTPS")):
            assert lookup(listen, "binary.test", kind)[1] == [[kind]] * 3
            with socket.create_connection((LOOPBACK, listen), timeout=2) as client:
                assert lookup(listen, "binary.test", kind, tcp=client)[1] == [[kind]] * 3
            status, _, body = request(ctl, "GET", f"/dns/query?name=binary.test&type={query_type}")
            assert status == 200, (query_type, status, body)
            for section in ("Answer", "Authority", "Additional"):
                assert body[section][0]["data"] == r'1 . alpn="h2,\255"', body
            assert queries[b"binary", kind] == 1, queries
    print(f"{binary}: per-upstream DNS filtering, reload and cached binary ALPN over UDP, TCP and REST passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    server = socketserver.UDPServer((LOOPBACK, 0), Upstream)
    server.queries = Counter()
    with serving(server) as port:
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), port, server.queries)


if __name__ == "__main__":
    main()
