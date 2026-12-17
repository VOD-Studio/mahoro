#!/usr/bin/env python3
"""Compare layer-3 detection and upstream DNS metadata through proxy groups."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile


fixtures = runpy.run_path(str(Path(__file__).with_name("dns-remote-bootstrap-parity.py")))
dns = fixtures["routing"]["dns"]
daemon, free_ports, request, serving, read, target, LOOPBACK, ROUTED, DIRECT = (
    fixtures[name] for name in (
        "daemon", "free_ports", "request", "serving", "read", "target", "LOOPBACK", "ROUTED", "DIRECT"
    )
)
SECOND_LOOPBACK = "127.0.0.2"
SECOND_ANSWER = "192.0.2.29"
HASH_PROBES = 32


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        end = dns["name_end"](wire, 12)
        label = wire[13:13 + wire[12]]
        kind, dns_class = struct.unpack_from("!2H", wire, end)
        self.server.lookups[label] += 1
        addresses = {
            b"multi": [LOOPBACK, SECOND_LOOPBACK],
            b"interface": ["127.0.0.3", LOOPBACK],
        }.get(label, [LOOPBACK])
        if kind != 1:
            addresses = []
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, len(addresses), 0, 0)
        reply = bytearray(header + wire[12:end + 4])
        for addr in addresses:
            reply += b"\xc0\x0c" + struct.pack("!HHIH", kind, dns_class, 60, 4) + socket.inet_aton(addr)
        sock.sendto(reply, self.client_address)


class Remote(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(3)
        assert read(stream, 3) == b"\x05\x01\x00"
        stream.sendall(b"\x05\x00")
        assert read(stream, 3) == b"\x05\x01\x00"
        address = fixtures["routing"]["direct"]["redir"]["read_address"](stream)
        self.server.requested.append(address)
        stream.sendall(b"\x05\x00\x00" + target(LOOPBACK, 0))
        length, = struct.unpack("!H", read(stream, 2))
        reply = fixtures["routing"]["response"](read(stream, length), ROUTED)
        stream.sendall(struct.pack("!H", len(reply)) + reply)


def exercise(binary, bootstrap, tcp, relay, env=None):
    control, mixed = free_ports(2)
    bootstrap.lookups.clear()
    relay.requested.clear()
    port = tcp.server_address[1]
    local = f"{{name: local, type: direct, mptcp: true}}"
    remote = f"{{name: remote, type: socks5, server: {LOOPBACK}, port: {relay.server_address[1]}}}"
    reversed_remote = remote.replace("name: remote", "name: reversed-remote")
    reversed_local = local.replace("name: local", "name: reversed-local")
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
find-process-mode: off
proxy-providers:
  nodes:
    type: inline
    payload: [{local}, {remote}]
  reversed:
    type: inline
    payload: [{reversed_remote}, {reversed_local}]
proxy-groups:
  - {{name: Chosen, type: select, use: [nodes]}}
  - {{name: Fast, type: url-test, filter: "^local$", use: [nodes]}}
  - {{name: Fallback, type: fallback, filter: "^local$", use: [nodes]}}
  - {{name: Outer, type: select, proxies: [Fast, Fallback, Chosen]}}
  - {{name: Empty, type: select, filter: "^no-node$", use: [nodes]}}
  - {{name: Round, type: load-balance, strategy: round-robin, use: [nodes]}}
  - {{name: Left, type: load-balance, use: [nodes]}}
  - {{name: Right, type: load-balance, use: [reversed]}}
rules: ["MATCH,REJECT"]
dns:
  enable: true
  default-nameserver: [{LOOPBACK}:{bootstrap.server_address[1]}]
  nameserver: ['tcp://nested.test:{port}#Outer']
  nameserver-policy:
    '+.rotate.test': 'tcp://rotate-upstream.test:{port}#Round'
    '+.multi.test': 'tcp://multi.test:{port}#Fast'
    '+.empty.test': 'tcp://nested.test:{port}#Empty'
    '+.interface.test': 'tcp://interface.test:{port}#lo'
"""
    for i in range(HASH_PROBES):
        config += f"    'left-{i}.test': 'tcp://hash-{i}.test:{port}#Left'\n"
        config += f"    'right-{i}.test': 'tcp://hash-{i}.test:{port}#Right'\n"

    def query(name):
        code, _, body = request(control, "GET", f"/dns/query?name={name}&type=A")
        assert code == 200 and body["Answer"], (name, code, body)
        return body["Answer"][0]["data"]

    def select(group, name):
        code, _, body = request(control, "PUT", f"/proxies/{group}", {"name": name})
        assert code == 204, (group, name, code, body)

    with daemon(binary, config, control, mixed, env=env):
        assert query("via-fast.test") == DIRECT
        select("Outer", "Fallback")
        assert query("via-fallback.test") == DIRECT
        select("Outer", "Chosen")
        assert query("via-select.test") == DIRECT
        assert query("via-fallback.empty.test") == DIRECT
        assert bootstrap.lookups == {b"nested": 1}, bootstrap.lookups
        assert relay.requested == []
        select("Chosen", "remote")
        assert query("remote-via-select.test") == ROUTED
        assert relay.requested == [target("nested.test", port)]
        assert bootstrap.lookups == {b"nested": 1}, bootstrap.lookups

        assert [query(f"step{i}.rotate.test") for i in range(3)] == [DIRECT, ROUTED, DIRECT]
        assert relay.requested[-1] == target("rotate-upstream.test", port)
        assert bootstrap.lookups[b"rotate-upstream"] == 1

        results = {query(f"probe{i}.multi.test") for i in range(24)}
        assert results == {DIRECT, SECOND_ANSWER}, results
        assert bootstrap.lookups[b"multi"] == 1
        assert query("via-interface.interface.test") == DIRECT
        assert bootstrap.lookups[b"interface"] == 1

        # The groups reverse member order and use the same process hash seed.
        # One sees a direct node for each hostname. The rewritten IP can then
        # route to the SOCKS node, which must receive an IP rather than a domain.
        literal_count = 0
        for i in range(HASH_PROBES):
            start = len(relay.requested)
            replies = [query(f"{side}-{i}.test") for side in ("left", "right")]
            destinations = relay.requested[start:]
            hostname = target(f"hash-{i}.test", port)
            literal = target(LOOPBACK, port)
            assert bootstrap.lookups[f"hash-{i}".encode()] == 1, (i, bootstrap.lookups)
            assert destinations.count(hostname) == 1 and all(
                addr in (hostname, literal) for addr in destinations
            ), (i, replies, destinations)
            assert replies.count(ROUTED) == len(destinations), (i, replies, destinations)
            literal_count += destinations.count(literal)
        assert literal_count > 0, "no consistent-hash lookup reselected SOCKS after bootstrap"
    print(f"{binary}: nested L3 routing, round-robin lookup, bootstrap addresses and IP re-selection passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        bootstrap = socketserver.UDPServer((LOOPBACK, 0), Bootstrap)
        bootstrap.lookups = Counter()
        stack.enter_context(serving(bootstrap))
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), fixtures["retry"]["TcpDns"])
        tcp.answer, tcp.queries = DIRECT, Counter()
        port = stack.enter_context(serving(tcp))
        alternate = socketserver.ThreadingTCPServer((SECOND_LOOPBACK, port), fixtures["retry"]["TcpDns"])
        alternate.answer, alternate.queries = SECOND_ANSWER, Counter()
        stack.enter_context(serving(alternate))
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), Remote)
        relay.requested = []
        stack.enter_context(serving(relay))
        exercise(args.original, bootstrap, tcp, relay)
        exercise(args.build, bootstrap, tcp, relay)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-dns-l3-"))
            fallback = Path(directory, "fallback.jsonl")
            exercise(args.front_door, bootstrap, tcp, relay, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
