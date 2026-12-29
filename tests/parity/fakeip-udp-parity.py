#!/usr/bin/env python3
"""Check SOCKS5 UDP routing and source restoration for DNS-issued FakeIP leases."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ipaddress
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile
import threading


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = socks["LOOPBACK"]
connection = socks["connection"]
exchange = socks["exchange"]
target = socks["target"]


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, server = self.request
        end = dns["name_end"](wire, 12)
        qtype, _ = struct.unpack_from("!2H", wire, end)
        v6 = wire[13:18].lower() == b"echo6"
        answer = b""
        if v6 and qtype == 28:
            answer = socket.inet_pton(socket.AF_INET6, "::1")
        elif not v6 and qtype == 1:
            answer = socket.inet_aton(LOOPBACK)
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, bool(answer), 0, 0)
        if answer:
            answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(answer)) + answer
        server.sendto(header + wire[12:end + 4] + answer, self.client_address)


def lease(listen, host, kind):
    query = dns["question"](host, kind)
    flags, records, _ = dns["decode"](dns["wait_for_dns"](listen, query), query)
    assert flags == 0x8580 and len(records) == 1 and records[0][0] == kind, records
    return str(ipaddress.ip_address(records[0][-1]))


def listener_config(upstream, plain, mixed, listen):
    return f"""
socks-port: {plain}
mixed-port: {mixed}
ipv6: true
mode: rule
log-level: warning
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-range6: fd00:198:18::1/96
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
  default-nameserver: [{LOOPBACK}:{upstream}]
"""


def config_for(upstream, plain, mixed, listen):
    return listener_config(upstream, plain, mixed, listen) + """rules:
  - DOMAIN,echo.test,DIRECT
  - DOMAIN,echo6.test,DIRECT
  - DOMAIN,echo6-new.test,DIRECT
  - MATCH,REJECT
"""


def verify_boundaries(binary, upstream):
    # Record the SOCKS5 envelopes locally; never send to a broadcast address.
    ctl, plain, mixed, listen = socks["free_ports"](4)
    with ExitStack() as stack:
        relay = socks["start_client"](stack)
        proxy = socketserver.ThreadingTCPServer((LOOPBACK, 0), socks["RelayControl"])
        proxy.relay_port = relay.getsockname()[1]
        proxy.retire_control = threading.Event()
        port = stack.enter_context(socks["serving"](proxy))
        stack.callback(proxy.retire_control.set)
        config = listener_config(upstream, plain, mixed, listen) + f"""proxies:
{socks["socks_node"]("record", port)}rules:
  - MATCH,record
"""
        stack.enter_context(socks["daemon"](binary, config, ctl, mixed))
        v4 = lease(listen, "echo.test", 1)
        v6 = lease(listen, "echo6.test", 28)
        cases = [
            ("198.18.0.1", "198.18.0.1"),
            ("198.18.255.255", "198.18.255.255"),
            (v4, LOOPBACK),
            ("198.18.0.5", None),
            ("198.19.0.1", "198.19.0.1"),
            ("fd00:198:18::1", "fd00:198:18::1"),
            ("fd00:198:18::ffff:ffff", "fd00:198:18::ffff:ffff"),
            (v6, "::1"),
            ("fd00:198:18::5", None),
            ("fd00:198:19::1", "fd00:198:19::1"),
        ]
        active = socks["start_client"](stack)
        header = b"\0\0\0"
        warmup = header + target("192.0.2.1", 4321) + b"warmup"
        active.sendto(warmup, (LOOPBACK, plain))
        packet, source = relay.recvfrom(65535)
        assert packet == warmup, packet
        missing = []
        for address, expected in cases:
            fresh = socks["start_client"](stack)
            for client, phase in [(fresh, "initial"), (active, "subsequent")]:
                payload = f"{phase} {address}".encode()
                request = header + target(address, 4321) + payload
                client.sendto(request, (LOOPBACK, plain))
                relay.settimeout(0.25 if expected is None else 0.4)
                try:
                    packet, peer = relay.recvfrom(65535)
                except TimeoutError:
                    if expected is not None:
                        missing.append((phase, address))
                    elif client is fresh:
                        connection(ctl, fresh, wanted=False)
                    continue
                assert expected is not None, (phase, address, packet)
                assert packet == header + target(expected, 4321) + payload, (phase, address, packet)
                if client is active:
                    assert peer == source, (phase, address, peer)
        assert not missing, (binary, "missing UDP targets", missing)
    print(f"{binary}: initial and subsequent IPv4/IPv6 FakeIP pool boundary parity passed")


def verify(binary, upstream, echo, echo6):
    ctl, plain, mixed, listen = socks["free_ports"](4)
    config = config_for(upstream, plain, mixed, listen)
    with socks["daemon"](binary, config, ctl, mixed), ExitStack() as stack:
        fake_ip = lease(listen, "echo.test", 1)
        client = socks["start_client"](stack, 0.25)
        dst = target(fake_ip, echo)
        source = exchange(client, plain, dst, b"first fake-ip")
        entry = connection(ctl, client)
        assert (entry["rule"], entry["rulePayload"], entry["chains"]) == (
            "Domain", "echo.test", ["DIRECT"],
        ), entry
        metadata = entry["metadata"]
        assert metadata["host"] == "echo.test" and metadata["dnsMode"] == "fake-ip", metadata

        if echo6 is not None:
            ip6 = lease(listen, "echo6.test", 28)
            assert exchange(client, plain, target(ip6, echo6), b"fake-ip6") == source
            assert connection(ctl, client)["id"] == entry["id"]

        delayed = socks["start_client"](stack)
        delayed_dst = target(fake_ip, delayed.getsockname()[1])
        client.sendto(b"\0\0\0" + delayed_dst + b"delayed", (LOOPBACK, plain))
        data, relay = delayed.recvfrom(65535)
        assert data == b"delayed" and relay == (LOOPBACK, source)
        unknown = target("198.18.240.12", echo)
        socks["no_reply"](client, mixed, b"\0\0\0" + unknown + b"unallocated")
        delayed.sendto(data, relay)
        assert client.recvfrom(65535) == (b"\0\0\0" + delayed_dst + data, (LOOPBACK, plain))

        assert socks["request"](ctl, "POST", "/cache/fakeip/flush")[0] == 204
        socks["no_reply"](client, mixed, b"\0\0\0" + dst + b"flushed")
        assert connection(ctl, client)["id"] == entry["id"]
        fresh = socks["start_client"](stack, 0.25)
        socks["no_reply"](fresh, mixed, b"\0\0\0" + dst + b"no session")
        connection(ctl, fresh, wanted=False)
    print(f"{binary}: DNS-issued FakeIP UDP routing, writeback and invalid-lease parity passed")


def verify_reload(binary, upstream, echo, echo6):
    ctl, plain, mixed, listen = socks["free_ports"](4)
    config = config_for(upstream, plain, mixed, listen)
    request = socks["request"]
    with socks["daemon"](binary, config, ctl, mixed), ExitStack() as stack:
        first = lease(listen, "reserved.test", 1)
        fake_ip = lease(listen, "echo.test", 1)
        assert fake_ip != first
        client = socks["start_client"](stack, 0.5)
        dst = target(fake_ip, echo)
        source = exchange(client, plain, dst, b"before reload")
        entry = connection(ctl, client)
        fake6 = lease(listen, "echo6.test", 28)

        changed = config.replace("enhanced-mode: fake-ip", "enhanced-mode: fake-ip\n  fake-ip-ttl: 22")
        assert request(ctl, "PUT", "/configs", {"payload": changed})[0] == 204
        assert exchange(client, mixed, dst, b"existing lease") == source
        assert connection(ctl, client)["id"] == entry["id"]
        # A separate client verifies the reverse lease before any DNS query can populate it.
        new_client = socks["start_client"](stack, 0.5)
        exchange(new_client, mixed, dst, b"new session, old lease")
        assert connection(ctl, new_client)["metadata"]["host"] == "echo.test"
        assert lease(listen, "echo.test", 1) == fake_ip
        assert lease(listen, "reserved.test", 1) == first
        assert lease(listen, "echo6.test", 28) == fake6
        next_ip = lease(listen, "new.test", 1)
        assert int(ipaddress.ip_address(next_ip)) == int(ipaddress.ip_address(fake_ip)) + 1
        if echo6 is not None:
            new6 = lease(listen, "echo6-new.test", 28)
            assert new6 != fake6
            assert exchange(client, mixed, target(new6, echo6), b"new lease, old session") == source

        # mihomo carries old host leases across a range change and allocates new ones in the new range.
        changed = changed.replace("198.18.0.1/16", "198.19.0.1/16")
        assert request(ctl, "PUT", "/configs", {"payload": changed})[0] == 204
        assert exchange(client, mixed, dst, b"existing session, new range") == source
        assert lease(listen, "echo.test", 1) == fake_ip
        assert lease(listen, "changed.test", 1) == "198.19.0.4"
    print(f"{binary}: FakeIP reload lease, allocation cursor and active UDP parity passed")


def verify_persistence(binary, upstream, echo, echo6):
    ctl, plain, mixed, listen = socks["free_ports"](4)
    config = config_for(upstream, plain, mixed, listen)
    stored = config + "profile:\n  store-fake-ip: true\n"
    daemon = socks["daemon"]
    with tempfile.TemporaryDirectory(prefix="mahoro-fakeip-restart-") as home:
        with daemon(binary, stored, ctl, mixed, home=home):
            assert lease(listen, "reserved.test", 1) == "198.18.0.4"
            assert lease(listen, "echo.test", 1) == "198.18.0.5"
            assert lease(listen, "reserved.test", 28) == "fd00:198:18::4"
            assert lease(listen, "echo6.test", 28) == "fd00:198:18::5"

        with daemon(binary, config, ctl, mixed, home=home):
            assert lease(listen, "memory-only.test", 1) == "198.18.0.4"

        with daemon(binary, stored, ctl, mixed, home=home), ExitStack() as stack:
            client = socks["start_client"](stack)
            # The TCP/UDP tunnel can reverse trusted leases without first repeating a DNS query.
            source = exchange(client, plain, target("198.18.0.5", echo), b"restored IPv4")
            if echo6 is not None:
                assert exchange(client, mixed, target("fd00:198:18::5", echo6), b"restored IPv6") == source
            assert lease(listen, "new.test", 1) == "198.18.0.6"
            assert lease(listen, "new.test", 28) == "fd00:198:18::6"
            assert lease(listen, "echo.test", 1) == "198.18.0.5"
            assert lease(listen, "echo6.test", 28) == "fd00:198:18::5"
            assert socks["request"](ctl, "POST", "/cache/fakeip/flush")[0] == 204

        with daemon(binary, stored, ctl, mixed, home=home), ExitStack() as stack:
            client = socks["start_client"](stack, 0.25)
            socks["no_reply"](
                client, mixed, b"\0\0\0" + target("198.18.0.5", echo) + b"flushed before restart",
            )
            connection(ctl, client, wanted=False)
            assert lease(listen, "reset.test", 1) == "198.18.0.4"
            assert lease(listen, "reset.test", 28) == "fd00:198:18::4"
            with ThreadPoolExecutor(max_workers=8) as queries:
                leases = list(queries.map(
                    lambda index: lease(listen, f"parallel-{index}.test", 1), range(8),
                ))
            assert sorted(map(ipaddress.ip_address, leases)) == [
                ipaddress.ip_address(f"198.18.0.{index}") for index in range(5, 13)
            ]

        moved = stored.replace("198.18.0.1/16", "198.19.0.1/29")
        with daemon(binary, moved, ctl, mixed, home=home):
            assert [lease(listen, f"wrapped-{index}.test", 1) for index in range(4)] == [
                "198.19.0.4", "198.19.0.5", "198.19.0.6", "198.19.0.4",
            ]
            assert lease(listen, "wrapped-0.test", 1) == "198.19.0.5"
    print(f"{binary}: persistent IPv4/IPv6 FakeIP leases, restart, and flush parity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        serving = socks["serving"]
        upstream = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Upstream)))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        try:
            echo6 = stack.enter_context(serving(socks["EchoV6"](("::1", 0), socks["Echo"])))
        except OSError:
            echo6 = None
        for binary in (args.original, args.build):
            if binary:
                verify_boundaries(str(Path(binary).resolve()), upstream)
                verify(str(Path(binary).resolve()), upstream, echo, echo6)
                verify_reload(str(Path(binary).resolve()), upstream, echo, echo6)
                verify_persistence(str(Path(binary).resolve()), upstream, echo, echo6)


if __name__ == "__main__":
    main()
