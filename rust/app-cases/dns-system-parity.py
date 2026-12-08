#!/usr/bin/env python3
"""Compare system DNS clients using an isolated Linux resolver configuration."""

import argparse
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


routing = runpy.run_path(str(Path(__file__).with_name("dns-routing-parity.py")))
dns = routing["dns"]
daemon, free_ports, request, serving, read, LOOPBACK = (
    routing[name] for name in ("daemon", "free_ports", "request", "serving", "read", "LOOPBACK")
)
FIRST, SECOND = "127.0.0.2", "127.0.0.3"
A_FIRST, A_SECOND, A_TARGET = "192.0.2.50", "192.0.2.51", "192.0.2.52"
SYSTEM_DEFAULTS = ("114.114.114.114", "8.8.8.8")


def answer(server, wire, transport):
    end = dns["name_end"](wire, 12)
    qtype, _ = struct.unpack_from("!2H", wire, end)
    label = wire[13:13 + wire[12]].decode()
    server.queries[label, transport] += 1
    if label == "nxdomain":
        header = wire[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0)
        return header + wire[12:end + 4]
    if label == "bootstrap-peer":
        return routing["response"](wire, LOOPBACK)
    if label == "trunc" and transport == "udp":
        header = wire[:2] + struct.pack("!5H", 0x8380, 1, 0, 0, 0)
        return header + wire[12:end + 4]
    if qtype == 16:
        data = b"\x06system"
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        rr = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(data)) + data
        return header + wire[12:end + 4] + rr
    return routing["response"](wire, server.ip_answer)


class UdpDns(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        sock.sendto(answer(self.server, wire, "udp"), self.client_address)


class TcpDns(socketserver.BaseRequestHandler):
    def handle(self):
        size, = struct.unpack("!H", read(self.request, 2))
        reply = answer(self.server, read(self.request, size), "tcp")
        self.request.sendall(struct.pack("!H", len(reply)) + reply)


def expect_ip(ctl, name, address):
    status, _, body = request(ctl, "GET", f"/dns/query?name={name}&type=A")
    assert status == 200 and body["Answer"][0]["data"] == address, (status, body)


def system_config(fixture, addresses):
    fixture.write_text("# isolated system DNS\nnameserver invalid.local\n" + "".join(
        f"nameserver {address}\n" for address in addresses
    ))


def exercise(binary, fixture, first, second, peer):
    ctl, mixed, listen = free_ports(3)
    for upstream in (first, second, peer):
        upstream.queries.clear()
    system_config(fixture, [FIRST, FIRST])
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
dns:
  enable: true
  enhanced-mode: redir-host
  listen: {LOOPBACK}:{listen}
  nameserver: [system]
  default-nameserver: [system]
  nameserver-policy:
    '+.bootstrap.test': udp://bootstrap-peer.example.invalid:{peer.server_address[1]}
    '+.alias.test': system://
    '+.dhcp-alias.test': dhcp://system
"""
    with daemon(binary, config, ctl, mixed):
        for name in ("primary.test", "chosen.alias.test", "chosen.dhcp-alias.test"):
            expect_ip(ctl, name, A_FIRST)
        expect_ip(ctl, "trunc.test", A_FIRST)
        expect_ip(ctl, "trunc.test", A_FIRST)
        assert first.queries["trunc", "udp"] == first.queries["trunc", "tcp"] == 1, first.queries

        txt = dns["question"]("txt.test", 16)
        flags, records, _ = dns["decode"](dns["wait_for_dns"](listen, txt), txt)
        assert flags & 15 == 0 and records[0][-1] == b"\x06system", (flags, records)
        status, _, body = request(ctl, "GET", "/dns/query?name=nxdomain.test&type=A")
        assert status == 200 and body["Status"] == 3 and "Answer" not in body, body
        expect_ip(ctl, "configured.bootstrap.test", A_TARGET)
        assert first.queries["bootstrap-peer", "udp"] == 1, first.queries

        system_config(fixture, [SECOND])
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        expect_ip(ctl, "cached-system-address.test", A_FIRST)
        assert not second.queries, second.queries
        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        expect_ip(ctl, "after-reload.test", A_SECOND)

        system_config(fixture, [])
        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        status, _, body = request(ctl, "GET", "/dns/query?name=missing-system-address.test&type=A")
        assert status == 500 and "Answer" not in body, (status, body)
    print(f"{binary}: system DNS aliases, A/TXT/NXDOMAIN, TCP retry, bootstrap and reload passed")


def disabled_dns(binary, fixture, local, system_defaults, destination):
    for server in (local, *system_defaults):
        server.queries.clear()
    for use_discovered in (True, False):
        system_config(fixture, [local.server_address[0]] if use_discovered else [])
        ctl, mixed = free_ports(2)
        config = f"""
mixed-port: {mixed}
mode: direct
ipv6: false
log-level: warning
dns:
  enable: false
  nameserver: [rcode://name_error]
  nameserver-policy:
    '+.outbound.test': rcode://refused
"""
        with daemon(binary, config, ctl, mixed):
            direct = routing["direct"]
            direct["expect_tcp"](mixed, "through.outbound.test", destination, LOOPBACK)
            response = request(ctl, "GET", "/dns/query?name=through.outbound.test&type=A")
            assert response[0] == 500 and response[2]["message"] == "DNS section is disabled", response
            if use_discovered:
                system_config(fixture, [])
                assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
                direct["expect_tcp"](mixed, "after.disabled-reload.test", destination, LOOPBACK)
        if use_discovered:
            assert local.queries == {("through", "udp"): 1, ("after", "udp"): 1}, local.queries
            assert not any(server.queries for server in system_defaults)
        else:
            assert any(server.queries["through", "udp"] for server in system_defaults)
    print(f"{binary}: system outbound resolution and default servers with DNS disabled passed")


def namespaces():
    return [str(Path(f"/proc/self/ns/{kind}").readlink()) for kind in ("mnt", "net")]


def isolated(args):
    if any(current == parent for current, parent in zip(namespaces(), args.isolated, strict=True)):
        raise RuntimeError("the DNS fixture requires private mount and network namespaces")
    with ExitStack() as stack:
        home = stack.enter_context(TemporaryDirectory(prefix="mahoro-system-dns-"))
        fixture = Path(home, "resolv.conf")
        fixture.touch()
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(["mount", "--bind", str(fixture), "/etc/resolv.conf"], check=True)
        tcp = socketserver.ThreadingTCPServer((FIRST, 53), TcpDns)
        first = socketserver.UDPServer((FIRST, 53), UdpDns)
        second = socketserver.UDPServer((SECOND, 53), UdpDns)
        peer = socketserver.UDPServer((LOOPBACK, 0), UdpDns)
        first.queries = tcp.queries = Counter()
        second.queries, peer.queries = Counter(), Counter()
        first.ip_answer = tcp.ip_answer = A_FIRST
        second.ip_answer, peer.ip_answer = A_SECOND, A_TARGET
        for server in (first, second, peer, tcp):
            stack.enter_context(serving(server))
        local = socketserver.UDPServer(("127.0.0.4", 53), UdpDns)
        system_defaults = []
        for address in SYSTEM_DEFAULTS:
            subprocess.run(["ip", "addr", "add", f"{address}/32", "dev", "lo"], check=True)
            system_defaults.append(socketserver.UDPServer((address, 53), UdpDns))
        for server in (local, *system_defaults):
            server.ip_answer, server.queries = LOOPBACK, Counter()
            stack.enter_context(serving(server))
        destination = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), routing["direct"]["TcpPeer"],
        )))
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                exercise(binary, fixture, first, second, peer)
                disabled_dns(binary, fixture, local, system_defaults, destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--isolated", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated:
        isolated(args)
        return
    subprocess.run([
        "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
        sys.executable, __file__, "--original", args.original, "--build", args.build,
        "--isolated", *namespaces(),
    ], check=True)


if __name__ == "__main__":
    main()
