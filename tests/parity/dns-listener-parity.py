#!/usr/bin/env python3
"""Check DNS wire replies and listener lifecycle against the pinned mihomo."""

import argparse
import ipaddress
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import time


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon = controller["daemon"]
free_ports = controller["free_ports"]
request = controller["request"]
serving = controller["serving"]
LOOPBACK = controller["LOOPBACK"]


def read(stream, size):
    result = bytearray()
    while len(result) < size:
        chunk = stream.recv(size - len(result))
        assert chunk, "truncated DNS frame"
        result.extend(chunk)
    return bytes(result)


def name_end(wire, offset):
    while wire[offset]:
        if wire[offset] & 0xC0 == 0xC0:
            return offset + 2
        offset += wire[offset] + 1
    return offset + 1


def question(name, kind=1, *, edns=0, identifier=0x6789):
    header = struct.pack("!6H", identifier, 0x100, 1, 0, 0, bool(edns))
    name = b"".join(bytes((len(label),)) + label for label in name.encode().split(b"."))
    data = header + name + b"\0" + struct.pack("!2H", kind, 1)
    if edns:
        data += b"\0" + struct.pack("!HHIH", 41, edns, 0x8000, 0)
    return data


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, server = self.request
        end = name_end(wire, 12)
        qtype, _ = struct.unpack_from("!2H", wire, end)
        body = wire[12:end + 4]
        rcode = 0
        if b"\x07missing" in body:
            rcode, values = 3, []
        elif qtype == 16:
            values = [bytes((160,)) + bytes((letter,)) * 160 for letter in b"abcdef"]
        elif qtype == 28:
            values = [socket.inet_pton(socket.AF_INET6, "2001:db8::8")]
        else:
            values = [socket.inet_aton(LOOPBACK)]
        header = wire[:2] + struct.pack("!5H", 0x8180 | rcode, 1, len(values), 0, 0)
        answers = b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(value)) + value
            for value in values
        )
        server.sendto(header + body + answers, self.client_address)


def decode(wire, query):
    assert wire[:2] == query[:2], wire.hex()
    flags, questions, answers, authorities, additionals = struct.unpack_from("!5H", wire, 2)
    assert flags & 0x8000 and questions == 1, wire.hex()
    offset = name_end(wire, 12) + 4
    assert wire[12:offset].lower() == query[12:offset].lower(), wire.hex()
    records = []
    for _ in range(answers + authorities + additionals):
        offset = name_end(wire, offset)
        kind, klass, ttl, size = struct.unpack_from("!HHIH", wire, offset)
        offset += 10
        records.append((kind, klass, ttl, wire[offset:offset + size]))
        offset += size
    assert offset == len(wire), wire.hex()
    return flags, records[:answers], records[answers + authorities:]


def udp_query(port, wire):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((LOOPBACK, port))
        client.send(wire)
        return client.recv(65535)


def tcp_query(client, wire):
    length = struct.pack("!H", len(wire))
    client.sendall(length[:1])
    client.sendall(length[1:] + wire)
    return read(client, struct.unpack("!H", read(client, 2))[0])


def wait_for_dns(port, wire):
    for _ in range(100):
        try:
            return udp_query(port, wire)
        except ConnectionRefusedError:
            time.sleep(0.02)
    raise AssertionError(f"DNS port {port} never opened")


def assert_retired(port):
    deadline = time.monotonic() + 3
    while True:
        try:
            socket.create_connection((LOOPBACK, port), timeout=0.1).close()
        except ConnectionRefusedError:
            break
        assert time.monotonic() < deadline, f"DNS TCP port {port} stayed open"
        time.sleep(0.02)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind((LOOPBACK, port))


def verify(binary, upstream):
    ctl, mixed, listen, replacement = free_ports(4)
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
hosts:
  local.test: 192.0.2.14
  alias.test: local.test
  remote-alias.test: upstream.test
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  use-system-hosts: false
  enhanced-mode: redir-host
  nameserver: [{LOOPBACK}:{upstream}]
  default-nameserver: [{LOOPBACK}:{upstream}]
"""
    local = question("local.test")
    a = question("upstream.test")
    aaaa = question("upstream.test", 28)
    missing = question("missing.test")
    txt = question("upstream.test", 16)
    txt_edns = question("upstream.test", 16, edns=1232)
    alias = question("alias.test")
    remote_alias = question("remote-alias.test")
    with daemon(binary, config, ctl, mixed):
        flags, answers, _ = decode(wait_for_dns(listen, local), local)
        assert flags == 0x8580 and answers == [(1, 1, 10, socket.inet_aton("192.0.2.14"))]
        flags, answers, _ = decode(udp_query(listen, alias), alias)
        assert flags == 0x8580 and answers == [(1, 1, 10, socket.inet_aton("192.0.2.14"))]
        flags, answers, _ = decode(udp_query(listen, remote_alias), remote_alias)
        assert flags == 0x8580 and [row[0] for row in answers] == [5, 1], answers
        assert answers[1][-1] == socket.inet_aton(LOOPBACK), answers
        flags, answers, _ = decode(udp_query(listen, a), a)
        assert flags == 0x8580 and len(answers) == 1 and answers[0][-1] == socket.inet_aton(LOOPBACK)
        assert decode(udp_query(listen, missing), missing)[:2] == (0x8583, [])
        assert decode(udp_query(listen, aaaa), aaaa)[:2] == (0x8580, [])

        short = udp_query(listen, txt)
        flags, answers, _ = decode(short, txt)
        assert flags & 0x200 and len(short) <= 512 and 0 < len(answers) < 6
        flags, answers, opts = decode(udp_query(listen, txt_edns), txt_edns)
        assert flags == 0x8580 and len(answers) == 6
        assert opts == [(41, 1232, 0x8000, b"")], opts

        with socket.create_connection((LOOPBACK, listen), timeout=2) as client:
            flags, answers, _ = decode(tcp_query(client, txt), txt)
            assert flags == 0x8580 and len(answers) == 6

            fake = config.replace("redir-host", "fake-ip").replace("ipv6: false", "ipv6: true")
            fake += "  ipv6: true\n  fake-ip-ttl: 47\n  fake-ip-range6: fd00:198:18::1/96\n"
            assert request(ctl, "PUT", "/configs", {"payload": fake})[0] == 204
            flags, answers, _ = decode(tcp_query(client, a), a)
            assert flags == 0x8580 and len(answers) == 1 and answers[0][:3] == (1, 1, 47)
            fake_ip = ipaddress.IPv4Address(answers[0][-1])
            assert fake_ip in ipaddress.ip_network("198.18.0.0/16"), fake_ip
            fake_v4 = answers
            assert decode(udp_query(listen, a), a)[1] == answers
            flags, answers, _ = decode(udp_query(listen, aaaa), aaaa)
            assert flags == 0x8580 and len(answers) == 1 and answers[0][:3] == (28, 1, 47)
            assert ipaddress.IPv6Address(answers[0][-1]) in ipaddress.ip_network("fd00:198:18::/96")
            https = question("upstream.test", 65)
            assert decode(udp_query(listen, https), https)[:2] == (0x8580, [])

            requests = [
                (question("local.test", identifier=41), [(1, 1, 10, socket.inet_aton("192.0.2.14"))]),
                (question("upstream.test", identifier=42), fake_v4),
                (question("upstream.test", 16, identifier=43), None),
            ]
            client.sendall(b"".join(len(wire).to_bytes(2, "big") + wire for wire, _ in requests))
            for wire, expected in requests:
                size = int.from_bytes(read(client, 2), "big")
                _, answers, _ = decode(read(client, size), wire)
                if expected is None:
                    assert len(answers) == 6 and all(row[0] == 16 for row in answers), answers
                else:
                    assert answers == expected, answers

            # A null list clears the built-in exceptions. A nonpositive
            # signed TTL must reach the wire as one second, not wrap around.
            for ttl in (-1, 0):
                legacy = fake.replace("fake-ip-ttl: 47", f"fake-ip-ttl: {ttl}")
                legacy = legacy.replace("enable: true", "enable: yes") + "  fake-ip-filter: null\n"
                assert request(ctl, "PUT", "/configs", {"payload": legacy})[0] == 204
                query = question("dns.msftncsi.com")
                _, answers, _ = decode(tcp_query(client, query), query)
                assert len(answers) == 1 and answers[0][:3] == (1, 1, 1), answers
                assert ipaddress.IPv4Address(answers[0][-1]) in ipaddress.ip_network("198.18.0.0/16")

            # Empty suppresses the default IPv4 range. Retain the IPv6 lease
            # and keep the old TCP stream attached to the new configuration.
            only_v6 = fake + '  fake-ip-range: ""\n'
            assert request(ctl, "PUT", "/configs", {"payload": only_v6})[0] == 204
            assert decode(tcp_query(client, a), a)[:2] == (0x8580, [])
            assert decode(udp_query(listen, a), a)[:2] == (0x8580, [])
            _, answers, _ = decode(udp_query(listen, aaaa), aaaa)
            assert len(answers) == 1 and answers[0][:3] == (28, 1, 47)
            assert ipaddress.IPv6Address(answers[0][-1]) in ipaddress.ip_network("fd00:198:18::/96")
            too_small = only_v6.replace("::1/96", "::1/126")
            status, _, body = request(ctl, "PUT", "/configs", {"payload": too_small})
            assert (status, body) == (400, {"message": "ipnet don't have valid ip"}), (status, body)
            assert decode(tcp_query(client, aaaa), aaaa)[1] == answers

        moved = config.replace(f"listen: {LOOPBACK}:{listen}", f"listen: :{replacement}")
        assert request(ctl, "PUT", "/configs", {"payload": moved})[0] == 204
        assert_retired(listen)
        assert decode(wait_for_dns(replacement, a), a)[1][0][-1] == socket.inet_aton(LOOPBACK)
        assert request(ctl, "PUT", "/configs", {"payload": moved.replace(
            "enable: true", "enable: false",
        )})[0] == 204
        assert_retired(replacement)
    print(f"{binary}: DNS listener UDP, TCP, EDNS, FakeIP and reload parity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with serving(socketserver.UDPServer((LOOPBACK, 0), Upstream)) as upstream:
        for binary in (args.original, args.build):
            if binary:
                verify(str(Path(binary).resolve()), upstream)


if __name__ == "__main__":
    main()
