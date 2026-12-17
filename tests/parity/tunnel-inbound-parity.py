#!/usr/bin/env python3
"""Compare fixed-target TCP and UDP forwarding through the public daemon entry point."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile
import time


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, read, request, serving = (
    socks[name] for name in ("daemon", "free_ports", "read", "request", "serving")
)
check_config = runpy.run_path(str(Path(__file__).with_name("dns-policy-parity.py")))["check_config"]
LOOPBACK = "127.0.0.1"


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(self.server.tag + data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(
            self.server.tag + struct.pack("!H", self.client_address[1]) + data,
            self.client_address,
        )


def tcp_echo(stream, tag, payload):
    stream.sendall(payload)
    assert read(stream, len(tag) + len(payload)) == tag + payload


def udp_echo(client, port, tag, payload):
    client.sendto(payload, (LOOPBACK, port))
    data, peer = client.recvfrom(65535)
    assert peer == (LOOPBACK, port), peer
    assert data[:len(tag)] == tag and data[len(tag) + 2:] == payload, data
    return struct.unpack("!H", data[len(tag):len(tag) + 2])[0]


def connection(port, client, network, inbound_type="Tunnel"):
    source = str(client.getsockname()[1])
    for _ in range(100):
        status, _, body = request(port, "GET", "/connections")
        assert status == 200, body
        for entry in body["connections"] or []:
            meta = entry["metadata"]
            if meta["type"] == inbound_type and meta["network"] == network and meta["sourcePort"] == source:
                return entry
        time.sleep(0.01)
    raise AssertionError((network, source, body))


def closed(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1):
            raise AssertionError(f"listener {port} still accepts TCP")
    except ConnectionRefusedError:
        pass


def exercise(binary, tcp, udp, env=None):
    ctl, mixed, route, forward, only_udp = free_ports(5)
    with socket.create_server((LOOPBACK, 0)) as blocked:
        conflict = blocked.getsockname()[1]
        tcp1, tcp2 = (peer.server_address[1] for peer in tcp)
        udp1, udp2 = (peer.server_address[1] for peer in udp)
        base = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
authentication: ["user:password"]
lan-disallowed-ips: [127.0.0.1/32]
hosts:
  echo.test: {LOOPBACK}
proxy-groups:
  - {{name: Pick, type: select, proxies: [DIRECT]}}
rules:
  - DOMAIN,echo.test,DIRECT
  - MATCH,REJECT
tunnels:
"""
        def config(tcp_port, udp_port):
            return base + f"""
  - " tcp , {LOOPBACK}:{route}, echo.test.:{tcp1} "
  - "tcp,{LOOPBACK}:{forward},{LOOPBACK}:{tcp_port},Pick"
  - network: [udp]
    address: ":{forward}"
    target: "{LOOPBACK}:{udp_port}"
    proxy: Pick
  - {{network: [udp], address: "{LOOPBACK}:{only_udp}", target: "{LOOPBACK}:{udp1}", proxy: DIRECT}}
  - "tcp,{LOOPBACK}:{conflict},{LOOPBACK}:{tcp1},DIRECT"
"""

        initial = config(tcp1, udp1)
        with daemon(binary, initial, ctl, mixed, env=env) as home, ExitStack() as clients:
            route_client = clients.enter_context(socket.create_connection((LOOPBACK, route), timeout=3))
            tcp_echo(route_client, b"A", b"route")
            routed = connection(ctl, route_client, "tcp")
            assert (routed["rule"], routed["rulePayload"], routed["chains"]) == ("Domain", "echo.test", ["DIRECT"]), routed
            assert routed["metadata"]["host"] == "echo.test", routed

            stream = clients.enter_context(socket.create_connection((LOOPBACK, forward), timeout=3))
            tcp_echo(stream, b"A", b"override")
            forced = connection(ctl, stream, "tcp")
            assert (forced["rule"], forced["chains"]) == ("", ["DIRECT", "Pick"]), forced
            assert forced["metadata"]["inboundPort"] == str(forward), forced
            with socket.create_connection((LOOPBACK, forward), timeout=3) as large:
                # The server prefixes each read with A, regardless of TCP segmentation.
                payload = b"b\x00c\xff" * 33000
                large.sendall(payload)
                large.shutdown(socket.SHUT_WR)
                with large.makefile("rb") as response:
                    received = response.read()
                assert received.startswith(b"A") and received.replace(b"A", b"") == payload

            client = clients.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            client.settimeout(3)
            other = clients.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            other.settimeout(3)
            source = udp_echo(client, forward, b"A", b"one")
            assert udp_echo(client, forward, b"A", b"two") == source
            for size in (63, 65, 1025, 4097, 8190):
                payload = (bytes(range(256)) * 32)[:size]
                assert udp_echo(client, forward, b"A", payload) == source
            other_source = udp_echo(other, forward, b"A", b"another client")
            assert other_source != source
            stats = connection(ctl, client, "udp")
            assert (stats["rule"], stats["chains"]) == ("", ["DIRECT", "Pick"]), stats
            assert stats["metadata"]["inboundPort"] == str(forward), stats
            assert stats["metadata"]["destinationPort"] == str(udp1), stats
            isolated = udp_echo(other, only_udp, b"A", b"UDP-only listener")
            assert isolated == other_source, (isolated, other_source)
            closed(only_udp)

            check_config(binary, home, initial, env=env)
            for entry, message in (
                ("'quic,127.0.0.1:1,127.0.0.1:2'", "invalid tunnel network quic"),
                ("'tcp,missing-port,127.0.0.1:2'", "invalid tunnel target or address missing-port"),
                ("'tcp,127.0.0.1:1'", "invalid tunnel config tcp,127.0.0.1:1"),
                ("{network: [tcp], proxy: unknown}", "tunnel proxy unknown not found"),
            ):
                invalid = base + f"  - {entry}\n"
                check_config(binary, home, invalid, message, env=env)
                bad = request(ctl, "PUT", "/configs", {"payload": invalid})
                assert bad[0] == 400 and bad[2] == {"message": message}, bad
                tcp_echo(stream, b"A", b"after failed reload")

            blocked.close()
            changed = request(ctl, "PUT", "/configs", {"payload": config(tcp2, udp2)})
            assert changed[0] == 204, changed
            tcp_echo(stream, b"A", b"existing connection")
            with socket.create_connection((LOOPBACK, forward), timeout=3) as new:
                tcp_echo(new, b"B", b"new destination")
            with socket.create_connection((LOOPBACK, conflict), timeout=3) as recovered:
                tcp_echo(recovered, b"A", b"retry bind")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as new:
                new.settimeout(3)
                udp_echo(new, forward, b"B", b"new destination")
            assert udp_echo(client, forward, b"B", b"retargeted UDP session") == source
            assert udp_echo(other, only_udp, b"A", b"retained UDP session") == isolated

            removed = request(ctl, "PUT", "/configs", {"payload": base + "  []\n"})
            assert removed[0] == 204, removed
            closed(forward)
            closed(route)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind((LOOPBACK, only_udp))
    print(f"{binary}: tunnel parsing, TCP/UDP routing, controller metadata, reload and bind recovery passed")


def service_ports():
    system = Path("/etc/services")
    if not system.exists():
        return []
    entries = {}
    for line in system.read_text(errors="replace").splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) >= 2:
            name, value, *aliases = fields
            port, _, network = value.partition("/")
            if network in ("tcp", "udp") and port.isdecimal():
                for alias in (name, *aliases):
                    entries[alias, network] = int(port)
    available = {}
    for name in ("http-alt", "sip", "x11", "memcache", "raid-am", "terminaldb", "whosockami"):
        tcp, udp = (entries.get((name, network)) for network in ("tcp", "udp"))
        if tcp is None or udp is None or (tcp == udp) in available:
            continue
        try:
            with socket.create_server((LOOPBACK, tcp)):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    probe.bind((LOOPBACK, udp))
        except OSError:
            continue
        available[tcp == udp] = (name, tcp, udp)
    assert available, "no available TCP and UDP service port from /etc/services"
    return list(available.values())


def exercise_services(binary, service, tcp, udp, env=None):
    name, tcp_port, udp_port = service
    ctl, mixed, control = free_ports(3)
    tcp_target = tcp[0].server_address[1]
    udp_target = udp[0].server_address[1]
    base = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
rules: ["MATCH,DIRECT"]
tunnels:
  - "tcp,{LOOPBACK}:{control},{LOOPBACK}:{tcp_target}"
"""
    config = base + f"""
  - "tcp,localhost:{name.upper()},{LOOPBACK}:{tcp_target}"
  - network: [udp]
    address: "{LOOPBACK}:{name}"
    target: "{LOOPBACK}:{udp_target}"
"""
    with daemon(binary, config, ctl, mixed, env=env) as home:
        check_config(binary, home, config, env=env)
        invalid = config + f"""
listeners:
  - {{name: Named, type: tunnel, listen: {LOOPBACK}, port: {name},
      network: [tcp], target: "{LOOPBACK}:{tcp_target}"}}
"""
        check_config(binary, home, invalid, f"invalid range: {name}", env=env)
        with socket.create_connection((LOOPBACK, tcp_port), timeout=3) as stream:
            tcp_echo(stream, b"A", b"TCP service")
            assert connection(ctl, stream, "tcp")["metadata"]["inboundPort"] == str(tcp_port)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                datagram.settimeout(3)
                udp_echo(datagram, udp_port, b"A", b"UDP service")
                assert connection(ctl, datagram, "udp")["metadata"]["inboundPort"] == str(udp_port)

            removed = request(ctl, "PUT", "/configs", {"payload": base})
            assert removed[0] == 204, removed
            closed(tcp_port)
            tcp_echo(stream, b"A", b"established service connection")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind((LOOPBACK, udp_port))

        changed = config.replace(
            f"localhost:{name.upper()},{LOOPBACK}:{tcp_target}",
            f"localhost:{name},{LOOPBACK}:{tcp[1].server_address[1]}",
        )
        reloaded = request(ctl, "PUT", "/configs", {"payload": changed})
        assert reloaded[0] == 204, reloaded
        with socket.create_connection((LOOPBACK, tcp_port), timeout=3) as stream:
            tcp_echo(stream, b"B", b"reloaded TCP service")
    print(f"{binary}: {name} TCP/{tcp_port} and UDP/{udp_port} service listeners and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = [socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho) for _ in range(2)]
        udp = [socketserver.ThreadingUDPServer((LOOPBACK, 0), UdpEcho) for _ in range(2)]
        for peers in (tcp, udp):
            for peer, tag in zip(peers, (b"A", b"B")):
                peer.tag = tag
                stack.enter_context(serving(peer))
        services = service_ports()
        exercise(args.original, tcp, udp)
        for service in services:
            exercise_services(args.original, service, tcp, udp)
        exercise(args.build, tcp, udp)
        for service in services:
            exercise_services(args.build, service, tcp, udp)
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-tunnel-"))
            fallback = Path(directory, "fallback.jsonl")
            exercise(args.front_door, tcp, udp, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            for service in services:
                exercise_services(
                    args.front_door, service, tcp, udp, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
                )
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
