#!/usr/bin/env python3
"""Compare named direct outbounds, dedicated DNS and per-node address families with mihomo."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile


direct = runpy.run_path(str(Path(__file__).with_name("direct-dns-parity.py")))
socks = direct["socks"]
target, read = direct["target"], direct["read"]
daemon, free_ports, request, serving = (
    direct[name] for name in ("daemon", "free_ports", "request", "serving")
)
LOOPBACK = "127.0.0.1"
V4 = "127.0.0.2"
V6 = "::1"


class AddressDns(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        end = direct["dns"]["name_end"](query, 12) + 4
        kind, _ = struct.unpack_from("!HH", query, end - 4)
        labels = []
        offset = 12
        while size := query[offset]:
            labels.append(query[offset + 1:offset + 1 + size].decode("ascii"))
            offset += size + 1
        name = ".".join(labels)
        self.server.queries.append((name, kind))
        answer = b""
        if kind == 1:
            answer = socket.inet_pton(socket.AF_INET, V4)
        elif kind == 28 and name != "fallback.test":
            answer = socket.inet_pton(socket.AF_INET6, V6)
        records = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(answer)) + answer if answer else b""
        header = query[:2] + struct.pack("!5H", 0x8180, 1, bool(records), 0, 0)
        sock.sendto(header + query[12:end] + records, self.client_address)


class TaggedTcp(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.server.tag)


class TcpV6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


class UdpV6(socketserver.UDPServer):
    address_family = socket.AF_INET6


def expect_tcp(mixed, host, port, marker):
    with socket.create_connection((LOOPBACK, mixed), timeout=3) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + target(host, port))
        if marker is None:
            try:
                reply = stream.recv(3, socket.MSG_WAITALL)
                if reply == b"\x05\x00\x00":
                    direct["redir"]["read_address"](stream)
                    assert stream.recv(1) == b"", (host, reply)
                else:
                    assert not reply or reply[0] == 5 and reply[1] != 0, reply
            except ConnectionResetError:
                pass
        else:
            assert read(stream, 3) == b"\x05\x00\x00", host
            direct["redir"]["read_address"](stream)
            assert read(stream, 1) == marker, host


def only_records(upstream, host, record_type):
    found = [kind for name, kind in upstream.queries if name.rstrip(".") == host]
    assert found and set(found) == {record_type}, (host, found)


def verify(binary, port, upstream, env=None):
    ctl, mixed = free_ports(2)
    upstream.queries.clear()
    config = f"""
mixed-port: {mixed}
mode: rule
ipv6: true
log-level: warning
find-process-mode: off
dns:
  enable: true
  ipv6: true
  nameserver: ["rcode://name_error"]
  direct-nameserver: ["{LOOPBACK}:{upstream.server_address[1]}"]
hosts:
  v4-hosts.test: "{V4}"
  v6-hosts.test: "{V6}"
proxies:
  - {{name: only4, type: direct, ip-version: ipv4}}
  - {{name: only6, type: direct, ip-version: IPV6, dialer-proxy: ignored, udp: false}}
  - {{name: prefer4, type: direct, ip-version: ipv4-prefer}}
  - {{name: prefer6, type: direct, ip-version: ipv6-prefer, interface-name: unavailable-interface}}
proxy-providers:
  configured:
    type: inline
    override: {{ip-version: ipv6}}
    payload:
      - {{name: from-provider, type: direct, ip-version: ipv4}}
proxy-groups:
  - {{name: Pick, type: select, proxies: [only4, only6, prefer4, prefer6], use: [configured]}}
rules: ["MATCH,Pick"]
"""

    def select(name):
        assert request(ctl, "PUT", "/proxies/Pick", {"name": name})[0] == 204

    with daemon(binary, config, ctl, mixed, env=env):
        for node, addr in (("only4", V4), ("only6", V6), ("prefer4", V4), ("prefer6", V6)):
            status, _, info = request(ctl, "GET", f"/proxies/{node}")
            assert status == 200 and info["type"] == "Direct" and info["udp"], info
            assert info["dialer-proxy"] == "", info
            select(node)
            marker = b"4" if addr == V4 else b"6"
            expect_tcp(mixed, f"{node}.test", port, marker)
            expect_tcp(mixed, f"v{4 if addr == V4 else 6}-hosts.test", port, marker)
            if node in ("only4", "only6"):
                only_records(upstream, f"{node}.test", 1 if addr == V4 else 28)
                expect_tcp(mixed, V6 if addr == V4 else V4, port, None)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(3)
                first = f"{node}-udp.test"
                second = f"{node}-next.test"
                origin = target(addr, port)
                source = socks["exchange"](client, mixed, target(first, port), b"one", origin)
                assert socks["exchange"](client, mixed, target(second, port), b"two", origin) == source
                if node in ("only4", "only6"):
                    for host in (first, second):
                        only_records(upstream, host, 1 if addr == V4 else 28)
        expect_tcp(mixed, "fallback.test", port, b"4")
        select("from-provider")
        expect_tcp(mixed, "provider.test", port, b"6")
        only_records(upstream, "provider.test", 28)
        status, _, info = request(ctl, "GET", "/providers/proxies/configured")
        assert status == 200 and info["proxies"][0]["type"] == "Direct", info

        changed = config.replace("override: {ip-version: ipv6}", "override: {ip-version: ipv4}")
        assert request(ctl, "PUT", "/configs", {"payload": changed})[0] == 204
        select("from-provider")
        expect_tcp(mixed, "reloaded.test", port, b"4")
        only_records(upstream, "reloaded.test", 1)
    print(f"{binary}: named direct TCP/UDP DNS, address families, provider override and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp4 = socketserver.ThreadingTCPServer((V4, 0), TaggedTcp)
        tcp4.tag = b"4"
        port = stack.enter_context(serving(tcp4))
        tcp6 = TcpV6((V6, port), TaggedTcp)
        tcp6.tag = b"6"
        stack.enter_context(serving(tcp6))
        stack.enter_context(serving(socketserver.UDPServer((V4, port), socks["Echo"])))
        stack.enter_context(serving(UdpV6((V6, port), socks["Echo"])))
        upstream = socketserver.UDPServer((LOOPBACK, 0), AddressDns)
        upstream.queries = []
        stack.enter_context(serving(upstream))
        verify(args.original, port, upstream)
        verify(args.build, port, upstream)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-named-direct-"))
            fallback = Path(directory, "fallback.jsonl")
            verify(args.front_door, port, upstream, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
