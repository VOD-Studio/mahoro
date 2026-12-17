#!/usr/bin/env python3
"""Check the named DNS outbound against the pinned Mihomo daemon."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
from tempfile import TemporaryDirectory


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = dns["LOOPBACK"]
read, target = (socks[key] for key in ("read", "target"))
decode, question, tcp_query = (dns[key] for key in ("decode", "question", "tcp_query"))


def connect_socks(port, command, address):
    stream = socket.create_connection((LOOPBACK, port), timeout=4)
    try:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(bytes((5, command, 0)) + address)
        assert read(stream, 4) == b"\x05\x00\x00\x01"
        peer = (socket.inet_ntoa(read(stream, 4)), struct.unpack("!H", read(stream, 2))[0])
        return stream, peer
    except BaseException:
        stream.close()
        raise


def udp_send(client, address, wire):
    client.send(b"\0\0\0" + address + wire)


def udp_recv(client, address):
    reply = client.recv(4096)
    header = b"\0\0\0" + address
    assert reply.startswith(header), reply.hex()
    return reply[len(header):]


def expect_ipv4(reply, query, ip):
    flags, records, _ = decode(reply, query)
    assert flags & 0xF == 0 and len(records) == 1, (flags, records)
    assert records[0][:2] == (1, 1) and records[0][3] == socket.inet_aton(ip), records


def expect_no_udp(client):
    client.settimeout(0.2)
    try:
        assert not client.recv(4096), "unexpected DNS reply"
    except TimeoutError:
        pass
    finally:
        client.settimeout(4)


def exercise(binary, upstream, fallback=None, tcp_limit=16384):
    ctl, mixed, original_destination, provider_destination = dns["free_ports"](4)
    # Nothing is listening at the SOCKS destinations. They are only routing metadata.
    ip_target = target("192.0.2.53", original_destination)
    unreachable_target = target("dns-destination.invalid", original_destination)
    virtual_target = target("127.0.0.2", original_destination)
    provider_target = target(LOOPBACK, provider_destination)
    config = f"""
mixed-port: {mixed}
log-level: warning
ipv6: false
hosts:
  local.test: 192.0.2.18
dns:
  enable: true
  enhanced-mode: redir-host
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
proxies:
  - name: dns-relay
    type: dns
    udp: false
    tfo: true
    mptcp: true
    interface-name: 123
    routing-mark: "42"
    dialer-proxy: DIRECT
    udp-over-tcp: true
    disable-udp: true
proxy-providers:
  inline-dns:
    type: inline
    payload:
      - {{name: supplied-dns, type: dns}}
proxy-groups:
  - {{name: DNS-route, type: select, proxies: [dns-relay]}}
  - {{name: DNS-no-udp, type: select, proxies: [dns-relay], disable-udp: true}}
  - {{name: provider-route, type: select, use: [inline-dns]}}
rules:
  - DST-PORT,{original_destination},DNS-route
  - DST-PORT,{provider_destination},provider-route
  - MATCH,REJECT
"""
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if fallback else None
    with dns["daemon"](binary, config, ctl, mixed, env=env), ExitStack() as stack:
        api = dns["request"]
        status, _, node = api(ctl, "GET", "/proxies/dns-relay")
        assert status == 200
        expected = {
            "type": "Dns", "udp": True, "tfo": True, "mptcp": True, "xudp": False,
            "uot": False, "interface": "123", "routing-mark": 42, "dialer-proxy": "",
        }
        assert {key: node[key] for key in expected} == expected, node
        status, _, group = api(ctl, "GET", "/proxies/DNS-no-udp")
        assert status == 200 and group["udp"] is False, group
        tcp, _ = connect_socks(mixed, 1, unreachable_target)
        stack.enter_context(tcp)
        control, relay = connect_socks(mixed, 3, target("0.0.0.0", 0))
        stack.enter_context(control)
        client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        client.settimeout(4)
        client.connect((LOOPBACK, relay[1]))

        local = question("local.test", identifier=1)
        remote = question("upstream.test", identifier=2)
        expect_ipv4(tcp_query(tcp, local), local, "192.0.2.18")
        expect_ipv4(tcp_query(tcp, remote), remote, LOOPBACK)
        expect_ipv4(tcp_query(tcp, remote.ljust(tcp_limit, b"\0")), remote, LOOPBACK)

        provider_tcp, _ = connect_socks(mixed, 1, provider_target)
        with provider_tcp:
            expect_ipv4(tcp_query(provider_tcp, remote), remote, LOOPBACK)
        provider_control, provider_relay = connect_socks(mixed, 3, target("0.0.0.0", 0))
        with provider_control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as provider_udp:
            provider_udp.settimeout(4)
            provider_udp.connect((LOOPBACK, provider_relay[1]))
            udp_send(provider_udp, provider_target, remote)
            expect_ipv4(udp_recv(provider_udp, provider_target), remote, LOOPBACK)

        udp_send(client, ip_target, local)
        udp_send(client, ip_target, remote.ljust(2048, b"\0"))
        replies = [udp_recv(client, ip_target) for _ in range(2)]
        replies = {int.from_bytes(reply[:2], "big"): reply for reply in replies}
        expect_ipv4(replies[1], local, "192.0.2.18")
        expect_ipv4(replies[2], remote, LOOPBACK)
        udp_send(client, unreachable_target, remote)
        expect_ipv4(udp_recv(client, virtual_target), remote, LOOPBACK)

        text = question("large.test", 16, identifier=3)
        flags, records, _ = decode(tcp_query(tcp, text), text)
        assert flags & 0x200 == 0 and len(records) == 6, (flags, len(records))
        udp_send(client, ip_target, text)
        short = udp_recv(client, ip_target)
        flags, records, _ = decode(short, text)
        assert flags & 0x200 and 0 < len(records) < 6 and len(short) <= 512
        edns = question("large.test", 16, edns=1232, identifier=4)
        udp_send(client, ip_target, edns)
        flags, records, _ = decode(udp_recv(client, ip_target), edns)
        assert flags & 0x200 == 0 and len(records) == 6, (flags, len(records))

        # Oversized and malformed UDP writes are ignored, and the association stays usable.
        udp_send(client, ip_target, remote + bytes(2049 - len(remote)))
        udp_send(client, ip_target, b"broken")
        expect_no_udp(client)
        udp_send(client, ip_target, remote)
        expect_ipv4(udp_recv(client, ip_target), remote, LOOPBACK)

        missing = question("missing.test", identifier=5)
        flags, records, _ = decode(tcp_query(tcp, missing), missing)
        assert flags & 0xF == 3 and not records

        invalid = config.replace("192.0.2.18", "192.0.2.99").replace(
            f"nameserver: [{LOOPBACK}:{upstream}]", "nameserver: []",
        )
        assert api(ctl, "PUT", "/configs?force=true", {"payload": invalid})[0] == 400
        expect_ipv4(tcp_query(tcp, local), local, "192.0.2.18")
        udp_send(client, ip_target, local)
        expect_ipv4(udp_recv(client, ip_target), local, "192.0.2.18")

        # Reload applies even to the existing TCP stream and UDP session.
        for address, enabled in (("192.0.2.19", True), ("192.0.2.20", False), ("192.0.2.21", True)):
            updated = config.replace("192.0.2.18", address)
            if not enabled:
                updated = updated.replace("enable: true", "enable: false")
            assert api(ctl, "PUT", "/configs?force=true", {"payload": updated})[0] == 204
            udp_send(client, ip_target, local)
            tcp_reply = tcp_query(tcp, local)
            udp_reply = udp_recv(client, ip_target)
            if enabled:
                for reply in (tcp_reply, udp_reply):
                    expect_ipv4(reply, local, address)
            else:
                for reply in (tcp_reply, udp_reply):
                    flags, records, _ = decode(reply, local)
                    assert flags & 0xF == 2 and not records, (flags, records)

        tcp.sendall(b"\x00\x06broken")
        assert tcp.recv(1) == b"", "malformed DNS frame did not close the TCP stream"
        oversized, _ = connect_socks(mixed, 1, unreachable_target)
        with oversized:
            oversized.sendall(struct.pack("!H", tcp_limit + 1))
            assert oversized.recv(1) == b"", "oversized DNS frame did not close the TCP stream"
    print(f"{binary}: DNS outbound configuration, forwarding, datagram limits and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", nargs="?", const="rust/app/target/debug/mihomo")
    parser.add_argument("--tcp-limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()

    with TemporaryDirectory() as temporary, socketserver.UDPServer((LOOPBACK, 0), dns["Upstream"]) as server:
        with dns["serving"](server) as upstream:
            for binary in (args.original, args.build):
                if binary:
                    exercise(str(Path(binary).resolve()), upstream, tcp_limit=args.tcp_limit)
            if args.front_door:
                fallback = Path(temporary, "fallback.jsonl")
                exercise(str(Path(args.front_door).resolve()), upstream, fallback, args.tcp_limit)
                assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


if __name__ == "__main__":
    main()
