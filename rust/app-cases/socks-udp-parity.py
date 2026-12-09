#!/usr/bin/env python3
"""Compare SOCKS5 UDP wire behavior, routing and live statistics with mihomo."""

import argparse
from contextlib import ExitStack, contextmanager
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import threading
import time


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon = controller["daemon"]
free_ports = controller["free_ports"]
request = controller["request"]
serving = controller["serving"]
LOOPBACK = controller["LOOPBACK"]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(struct.pack("!H", self.client_address[1]) + data, self.client_address)


class EchoV6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class RelayControl(socketserver.BaseRequestHandler):
    def handle(self):
        control = self.request
        control.settimeout(3)
        version, count = read(control, 2)
        assert version == 5 and 2 in read(control, count)
        control.sendall(b"\x05\x02")
        version, size = read(control, 2)
        user = read(control, size)
        password = read(control, read(control, 1)[0])
        if (version, user, password) != (1, b"user", b"pass"):
            control.sendall(b"\x01\x01")
            return
        control.sendall(b"\x01\x00")
        command = read(control, 3)
        if command == b"\x05\x01\x00":  # Compatible provider health probe.
            atype = read(control, 1)[0]
            size = {1: 4, 4: 16}.get(atype)
            if size is None:
                assert atype == 3
                size = read(control, 1)[0]
            read(control, size + 2)
            control.sendall(b"\x05\x00\x00" + target("0.0.0.0", 0))
            with control.makefile("rb") as reader:
                if reader.readline():
                    while reader.readline() not in (b"", b"\r\n"):
                        pass
                    control.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            return
        assert command == b"\x05\x03\x00"
        assert read(control, 7) == target("0.0.0.0", 0)
        control.sendall(b"\x05\x00\x00" + target("0.0.0.0", self.server.relay_port))
        self.server.retire_control.wait(5)


class RelayEcho(socketserver.BaseRequestHandler):
    def handle(self):
        packet, server = self.request
        assert packet[:8] == b"\0\0\0" + target(LOOPBACK, 0)[:5], packet.hex()
        self.server.received.append((self.client_address, packet))
        reply = packet[:10] + struct.pack("!H", self.client_address[1]) + packet[10:]
        server.sendto(reply, self.client_address)


def read(stream, size):
    result = bytearray()
    while len(result) < size:
        part = stream.recv(size - len(result))
        assert part, f"unexpected EOF after {result!r}"
        result.extend(part)
    return bytes(result)


def target(address, port):
    try:
        ip = socket.inet_pton(socket.AF_INET, address)
        return b"\x01" + ip + struct.pack("!H", port)
    except OSError:
        pass
    try:
        ip = socket.inet_pton(socket.AF_INET6, address)
        return b"\x04" + ip + struct.pack("!H", port)
    except OSError:
        host = address.encode()
        return bytes((3, len(host))) + host + struct.pack("!H", port)


def exchange(client, listener, dst, payload, origin=None, *, listen=LOOPBACK):
    client.sendto(b"\0\0\0" + dst + payload, (listen, listener))
    reply, peer = client.recvfrom(65535)
    assert peer[:2] == (listen, listener), peer
    header = b"\0\0\0" + (origin or dst)
    assert reply.startswith(header), reply.hex()
    data = reply[len(header):]
    assert data[2:] == payload, data
    return struct.unpack("!H", data[:2])[0]


def connection(ctl, client, wanted=True):
    source_port = str(client.getsockname()[1])
    for _ in range(100):
        status, _, body = request(ctl, "GET", "/connections")
        assert status == 200
        connections = [
            entry for entry in (body["connections"] or [])
            if entry["metadata"]["sourcePort"] == source_port
            and entry["metadata"]["network"] == "udp"
        ]
        assert len(connections) <= 1, connections
        if bool(connections) == wanted:
            return connections[0] if wanted else None
        time.sleep(0.02)
    raise AssertionError(f"UDP tracker for {source_port} should {'exist' if wanted else 'be absent'}")


def no_reply(client, listener, data):
    client.sendto(data, (LOOPBACK, listener))
    try:
        value, _ = client.recvfrom(65535)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected datagram {value.hex()}")


def check_associate(stack, listener):
    control = stack.enter_context(socket.create_connection((LOOPBACK, listener), timeout=2))
    control.sendall(b"\x05\x01\x02")
    assert read(control, 2) == b"\x05\x02"
    control.sendall(b"\x01\x04user\x04pass")
    assert read(control, 2) == b"\x01\x00"
    control.sendall(b"\x05\x03\x00" + target("0.0.0.0", 0))
    assert read(control, 10) == b"\x05\x00\x00" + target(LOOPBACK, listener)
    control.settimeout(0.12)
    try:
        unexpected = control.recv(1)
    except TimeoutError:
        return
    raise AssertionError(f"association control stream should be open, got {unexpected!r}")


def start_client(stack, seconds=2, *, listen=LOOPBACK):
    family = socket.AF_INET6 if ":" in listen else socket.AF_INET
    client = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
    client.bind((listen, 0))
    client.settimeout(seconds)
    return client


def exercise_listener(ctl, listener, primary, alternate, ipv6):
    with ExitStack() as stack:
        check_associate(stack, listener)
        client = start_client(stack)
        first, second = target(LOOPBACK, primary), target(LOOPBACK, alternate)
        source = exchange(client, listener, first, b"one")
        assert exchange(client, listener, second, b"two") == source
        assert exchange(client, listener, first, b"") == source
        entry = connection(ctl, client)
        meta = entry["metadata"]
        assert [meta[key] for key in (
            "network", "type", "sourceIP", "destinationIP", "destinationPort",
            "inboundIP", "inboundPort", "inboundName", "inboundUser",
            "remoteDestination",
        )] == ["udp", "Socks5", LOOPBACK, LOOPBACK, str(primary),
               LOOPBACK, str(listener), "DEFAULT-SOCKS", "", ""], meta
        assert (entry["upload"], entry["download"]) == (6, 12), entry
        assert (entry["chains"], entry["providerChains"], entry["rule"], entry["rulePayload"]) == (
            ["DIRECT"], [""], "Network", "udp",
        ), entry
        assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
        connection(ctl, client, wanted=False)
        time.sleep(0.05)
        exchange(client, listener, first, b"reopen")
        assert connection(ctl, client)["id"] != entry["id"]

        domain = start_client(stack)
        exchange(domain, listener, target("udp.test", primary), b"hosts", origin=first)
        assert connection(ctl, domain)["metadata"]["host"] == "udp.test"

        if ipv6 is not None:
            dual = start_client(stack)
            # Both address families use one unconnected outbound socket.
            v6_port = exchange(dual, listener, target("::1", ipv6), b"ipv6")
            assert exchange(dual, listener, first, b"ipv4") == v6_port

        malformed = start_client(stack, 0.15)
        no_reply(malformed, listener, b"\x01\0\0" + first + b"reserved")
        no_reply(malformed, listener, b"\0\0\x01" + first + b"fragment")
        no_reply(malformed, listener, b"\0\0\0\x04\0")
        connection(ctl, malformed, wanted=False)

        blocked = start_client(stack, 0.15)
        no_reply(blocked, listener, b"\0\0\0" + target("blocked.test", primary) + b"reject")


def verify(binary, primary, alternate, ipv6):
    ctl, socks, mixed, replacement = free_ports(4)
    config = f"""
socks-port: {socks}
mixed-port: {mixed}
mode: rule
ipv6: true
log-level: warning
authentication: [user:pass]
hosts:
  udp.test: {LOOPBACK}
  blocked.test: {LOOPBACK}
proxies:
  - name: tcp-only
    type: http
    server: {LOOPBACK}
    port: {primary}
rules:
  - DOMAIN,blocked.test,REJECT
  - NETWORK,udp,tcp-only
  - NETWORK,udp,DIRECT
  - MATCH,REJECT
"""
    with daemon(binary, config, ctl, mixed):
        exercise_listener(ctl, socks, primary, alternate, ipv6)
        exercise_listener(ctl, mixed, primary, alternate, ipv6)
        assert request(ctl, "PATCH", "/configs", {"socks-port": replacement})[0] == 204
        with ExitStack() as stack:
            check_associate(stack, replacement)
            client = start_client(stack, 0.15)
            dst = target(LOOPBACK, primary)
            no_reply(client, socks, b"\0\0\0" + dst + b"retired")
            client.settimeout(2)
            exchange(client, replacement, dst, b"replacement")
            assert connection(ctl, client)["metadata"]["inboundPort"] == str(replacement)
    print(f"{binary}: SOCKS5 UDP parity assertions passed")


def verify_shared_session(binary, primary, alternate):
    ctl, socks, mixed, replacement = free_ports(4)
    config = f"""
socks-port: {socks}
mixed-port: {mixed}
mode: rule
log-level: warning
rules:
  - IN-PORT,{mixed},REJECT
  - IN-PORT,{replacement},REJECT
  - MATCH,DIRECT
"""
    with daemon(binary, config, ctl, mixed), ExitStack() as stack:
        client = start_client(stack)
        first, second = target(LOOPBACK, primary), target(LOOPBACK, alternate)
        source = exchange(client, socks, first, b"first")
        entry = connection(ctl, client)
        assert entry["metadata"]["inboundPort"] == str(socks)
        delayed = start_client(stack)
        delayed_target = target(*delayed.getsockname())
        client.sendto(b"\0\0\0" + delayed_target + b"pending", (LOOPBACK, socks))
        data, relay = delayed.recvfrom(65535)
        assert data == b"pending" and relay == (LOOPBACK, source)
        assert exchange(client, mixed, second, b"mixed") == source
        delayed.sendto(struct.pack("!H", source) + data, relay)
        assert client.recvfrom(65535) == (
            b"\0\0\0" + delayed_target + struct.pack("!H", source) + data,
            (LOOPBACK, mixed),
        )
        assert exchange(client, socks, first, b"socks") == source

        retiring = start_client(stack)
        retiring.sendto(b"\0\0\0" + delayed_target + b"retiring", (LOOPBACK, socks))
        data, relay = delayed.recvfrom(65535)
        assert data == b"retiring"
        connection(ctl, retiring)
        assert request(ctl, "PATCH", "/configs", {"socks-port": replacement})[0] == 204
        delayed.sendto(data, relay)
        connection(ctl, retiring, wanted=False)
        assert exchange(client, replacement, second, b"replacement") == source
        assert request(ctl, "PUT", "/configs", {"payload": config.replace(
            "  - MATCH,DIRECT", "  - MATCH,REJECT",
        )})[0] == 204
        assert exchange(client, mixed, first, b"reload") == source

        latest = connection(ctl, client)
        assert latest["id"] == entry["id"] and latest["metadata"] == entry["metadata"]
        assert latest["chains"] == ["DIRECT"]
        assert (latest["upload"], latest["download"]) == (39, 51), latest
        assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
        connection(ctl, client, wanted=False)
        time.sleep(0.05)
        client.settimeout(0.2)
        no_reply(client, mixed, b"\0\0\0" + first + b"reject-after-close")
    print(f"{binary}: SOCKS5 UDP shared session parity assertions passed")


@contextmanager
def socks_relay():
    relay = socketserver.UDPServer((LOOPBACK, 0), RelayEcho)
    relay.received = []
    upstream = socketserver.ThreadingTCPServer((LOOPBACK, 0), RelayControl)
    upstream.retire_control = threading.Event()
    upstream.relay_port = relay.server_address[1]
    with serving(relay), serving(upstream):
        try:
            yield relay, upstream
        finally:
            upstream.retire_control.set()


def socks_node(name, port):
    return f"""  - name: {name}
    type: socks5
    server: {LOOPBACK}
    port: {port}
    username: user
    password: pass
    udp: true
"""


def verify_outbound(binary, primary, alternate):
    ctl, mixed = free_ports(2)
    with socks_relay() as (relay, upstream):
        record_outbound(binary, ctl, mixed, primary, alternate, relay, upstream)
    print(f"{binary}: SOCKS5 outbound UDP parity assertions passed")


def record_outbound(binary, ctl, mixed, primary, alternate, relay, upstream):
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
{socks_node("named-udp", upstream.server_address[1])}rules:
  - MATCH,named-udp
"""
    with daemon(binary, config, ctl, mixed), ExitStack() as stack:
        client = start_client(stack)
        first, second = target(LOOPBACK, primary), target(LOOPBACK, alternate)
        source = exchange(client, mixed, first, b"first")
        assert exchange(client, mixed, second, b"second") == source
        assert [packet for _, packet in relay.received] == [
            b"\0\0\0" + first + b"first",
            b"\0\0\0" + second + b"second",
        ], relay.received
        assert all(peer == (LOOPBACK, source) for peer, _ in relay.received)
        entry = connection(ctl, client)
        assert (entry["chains"], entry["providerChains"], entry["rule"]) == (
            ["named-udp"], [""], "Match",
        ), entry
        assert entry["metadata"]["remoteDestination"] == LOOPBACK, entry
        assert (entry["upload"], entry["download"]) == (11, 15), entry
        upstream.retire_control.set()
        connection(ctl, client, wanted=False)


def verify_groups(binary, primary, alternate):
    ctl, mixed = free_ports(2)
    with socks_relay() as (relay, upstream):
        port = upstream.server_address[1]
        config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
{socks_node("relay-a", port)}{socks_node("relay-b", port)}proxy-groups:
  - name: Disabled
    type: select
    proxies: [relay-a]
    disable-udp: true
  - name: Choose
    type: select
    proxies: [relay-a, relay-b]
  - name: Fast
    type: url-test
    proxies: [Choose]
    url: http://{LOOPBACK}:{primary}/
  - name: Failover
    type: fallback
    proxies: [Fast]
    url: http://{LOOPBACK}:{primary}/
  - name: Balance
    type: load-balance
    strategy: round-robin
    proxies: [relay-a, relay-b]
    url: http://{LOOPBACK}:{primary}/
rules:
  - MATCH,Disabled
  - DST-PORT,{primary},Failover
  - MATCH,Balance
"""
        with daemon(binary, config, ctl, mixed), ExitStack() as stack:
            status, _, body = request(ctl, "GET", "/proxies/Disabled")
            assert status == 200 and body["udp"] is False, body
            client = start_client(stack)
            dst = target(LOOPBACK, primary)
            before = exchange(client, mixed, dst, b"nested")
            entry = connection(ctl, client)
            assert entry["chains"] == ["relay-a", "Choose", "Fast", "Failover"], entry
            assert entry["providerChains"] == ["", "", "", ""], entry
            assert request(ctl, "PUT", "/proxies/Choose", {"name": "relay-b"})[0] == 204
            assert exchange(client, mixed, dst, b"established") == before
            assert connection(ctl, client)["chains"] == entry["chains"]
            new_client = start_client(stack)
            exchange(new_client, mixed, dst, b"newly-selected")
            assert connection(ctl, new_client)["chains"] == ["relay-b", "Choose", "Fast", "Failover"]

            balanced = target(LOOPBACK, alternate)
            for expected in ("relay-a", "relay-b", "relay-a"):
                fresh = start_client(stack)
                exchange(fresh, mixed, balanced, expected.encode())
                entry = connection(ctl, fresh)
                assert entry["chains"] == [expected, "Balance"], entry

            assert request(ctl, "PUT", "/proxies/GLOBAL", {"name": "Choose"})[0] == 204
            assert request(ctl, "PATCH", "/configs", {"mode": "global"})[0] == 204
            global_client = start_client(stack)
            exchange(global_client, mixed, dst, b"global")
            entry = connection(ctl, global_client)
            assert (entry["chains"], entry["rule"]) == (["relay-b", "Choose", "GLOBAL"], ""), entry
            assert len(relay.received) == 7, relay.received
    print(f"{binary}: UDP proxy group parity assertions passed")


def verify_provider(binary, primary):
    ctl, mixed = free_ports(2)
    with socks_relay() as (old_relay, old_upstream), socks_relay() as (new_relay, new_upstream):
        config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxy-providers:
  udp-provider:
    type: file
    path: nodes.yaml
proxy-groups:
  - name: Provided
    type: select
    use: [udp-provider]
rules: ["MATCH,Provided"]
"""
        fixtures = {"nodes.yaml": ("proxies:\n" + socks_node(
            "before", old_upstream.server_address[1],
        )).encode()}
        with daemon(binary, config, ctl, mixed, fixtures) as home, ExitStack() as stack:
            dst = target(LOOPBACK, primary)
            existing = start_client(stack)
            source = exchange(existing, mixed, dst, b"from-file")
            before = connection(ctl, existing)
            assert before["chains"] == ["before", "Provided"], before
            assert before["providerChains"] == ["udp-provider", ""], before

            staged = home / "nodes.new"
            staged.write_text("proxies:\n" + socks_node(
                "after", new_upstream.server_address[1],
            ))
            staged.replace(home / "nodes.yaml")
            for _ in range(100):
                _, _, group = request(ctl, "GET", "/proxies/Provided")
                if group["all"] == ["after"]:
                    break
                time.sleep(0.025)
            else:
                raise AssertionError(f"provider group did not refresh: {group}")

            assert exchange(existing, mixed, dst, b"old-association") == source
            assert connection(ctl, existing)["id"] == before["id"]
            fresh = start_client(stack)
            exchange(fresh, mixed, dst, b"after-refresh")
            after = connection(ctl, fresh)
            assert after["chains"] == ["after", "Provided"], after
            assert after["providerChains"] == ["udp-provider", ""], after
            assert [data[10:] for _, data in old_relay.received] == [b"from-file", b"old-association"]
            assert [data[10:] for _, data in new_relay.received] == [b"after-refresh"]
    print(f"{binary}: UDP provider hot reload parity assertions passed")


def snapshot(controller_port):
    status, _, result = request(controller_port, "GET", "/connections")
    assert status == 200, result
    return result


def verify_dialer_proxy(binary, primary):
    ctl, mixed, near_ctl, near_port, far_ctl, far_port = free_ports(6)
    egress = "mode: direct\nlog-level: warning\n"
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - name: first-hop
    type: socks5
    server: {LOOPBACK}
    port: {near_port}
  - name: outer-udp
    type: socks5
    server: {LOOPBACK}
    port: {far_port}
    udp: true
    dialer-proxy: Upstream
proxy-groups:
  - name: Upstream
    type: select
    proxies: [first-hop]
rules: ["MATCH,outer-udp"]
"""
    with ExitStack() as stack:
        stack.enter_context(daemon(binary, f"mixed-port: {near_port}\n" + egress, near_ctl, near_port))
        stack.enter_context(daemon(binary, f"mixed-port: {far_port}\n" + egress, far_ctl, far_port))
        stack.enter_context(daemon(binary, config, ctl, mixed))
        client = start_client(stack)
        payload = b"two-hops"
        exchange(client, mixed, target(LOOPBACK, primary), payload)
        outer = connection(ctl, client)
        assert outer["chains"] == ["outer-udp"], outer

        state = snapshot(ctl)
        inner = {}
        for entry in state["connections"]:
            metadata = entry["metadata"]
            if metadata["type"] == "Inner":
                inner[metadata["network"]] = entry
                assert metadata["destinationPort"] == str(far_port), entry
                assert entry["chains"] == ["first-hop", "Upstream"], entry
                assert entry["rule"] == "", entry
        assert set(inner) == {"tcp", "udp"}, state
        assert (inner["udp"]["upload"], inner["udp"]["download"]) == (
            len(payload) + 10, len(payload) + 12,
        ), inner
        assert (state["uploadTotal"], state["downloadTotal"]) == (len(payload), len(payload) + 2), state

        hops = [
            (near_ctl, str(far_port), len(payload) + 10),
            (far_ctl, str(primary), len(payload)),
        ]
        for hop_ctl, port, size in hops:
            connections = snapshot(hop_ctl)["connections"]
            assert any(
                row["metadata"]["network"] == "udp"
                and row["metadata"]["destinationPort"] == port
                and row["upload"] == size
                for row in connections
            ), connections
        assert request(ctl, "DELETE", "/connections/" + inner["udp"]["id"])[0] == 204
        connection(ctl, client, wanted=False)
    print(f"{binary}: SOCKS5 UDP dialer-proxy parity assertions passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        primary = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        alternate = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        try:
            ipv6 = stack.enter_context(serving(EchoV6(("::1", 0), Echo)))
        except OSError:
            ipv6 = None
        for binary in (args.original, args.build):
            if binary:
                path = str(Path(binary).resolve())
                verify(path, primary, alternate, ipv6)
                verify_shared_session(path, primary, alternate)
                verify_outbound(path, primary, alternate)
                verify_groups(path, primary, alternate)
                verify_provider(path, primary)
                verify_dialer_proxy(path, primary)


if __name__ == "__main__":
    main()
