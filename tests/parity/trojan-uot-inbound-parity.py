#!/usr/bin/env python3
"""Verify the two sing UDP-over-TCP destinations accepted by a Trojan listener."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
from queue import Queue
import runpy
import socket
import socketserver
import struct
import tempfile


CASES = Path(__file__).resolve().parent
smux = runpy.run_path(str(CASES / "trojan-smux-inbound-parity.py"))
sing = runpy.run_path(str(CASES / "trojan-sing-mux-parity.py"))
trojan, ws = smux["trojan"], smux["ws"]
LOOPBACK, daemon, free_ports, read, request, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "request", "serving", "target")
)
LEGACY = "sp.udp-over-tcp.arpa"
V2 = "sp.v2.udp-over-tcp.arpa"
LOCAL_DOMAIN = "uot-fixture.test"
PACKETADDR = "sp.packet-addr.v2fly.arpa"


class Udp6Server(socketserver.UDPServer):
    address_family = socket.AF_INET6


class ObservedUdpEcho(trojan["tunnel"]["UdpEcho"]):
    def handle(self):
        self.server.received.put(self.request[0])
        super().handle()


class Child:
    def __init__(self, session, stream_id):
        self.session = session
        self.stream_id = stream_id

    def sendall(self, payload):
        self.session.send(smux["PSH"], self.stream_id, payload)

    def recv(self, size):
        return self.session.receive_data(self.stream_id, size)


def udp_address(address):
    family = {1: 0, 4: 1, 3: 2}[address[0]]
    return bytes([family]) + address[1:]


def packet(address, payload):
    return address + struct.pack("!H", len(payload)) + payload


def reply(stream, address, tag, payload):
    assert read(stream, len(address)) == address
    length = struct.unpack("!H", read(stream, 2))[0]
    assert length == len(payload) + 3, length
    content = read(stream, length)
    assert content[:1] == tag and content[3:] == payload, content
    return struct.unpack("!H", content[1:3])[0]


def route(ctl, source_port, name, inbound_port, destination_port):
    status, _, snapshot = request(ctl, "GET", "/connections")
    assert status == 200, snapshot
    rows = [row for row in snapshot["connections"]
            if row["metadata"]["sourcePort"] == str(source_port)]
    assert len(rows) == 1, rows
    row = rows[0]
    meta = row["metadata"]
    assert (meta["network"], meta["type"], meta["inboundUser"], meta["inboundName"]) == (
        "udp", "Trojan", "uot", name,
    ), row
    assert (meta["inboundPort"], meta["destinationPort"]) == (str(inbound_port), str(destination_port)), row
    assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row
    return row["id"]


def exercise(binary, udp, second, ipv6, observed):
    ctl, mixed, plain, framed = free_ports(4)
    common = {"type": "trojan", "listen": LOOPBACK, "allow-insecure": True,
              "users": [{"username": "uot", "password": "local"}]}
    listeners = [
        common | {"name": "Raw", "port": plain},
        common | {"name": "WebSocket", "port": framed, "ws-path": "/uot"},
    ]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
ipv6: true
hosts: {{{LOCAL_DOMAIN}: {LOOPBACK}}}
rules: ["IN-USER,uot,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
    first_target = target(LOOPBACK, udp)
    domain_target = target(LOCAL_DOMAIN, second)
    v6_target = target("::1", ipv6)
    first_address, second_address, v6_address = map(udp_address, (first_target, target(LOOPBACK, second), v6_target))
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-uot-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, env=env):
            with trojan["connect"](plain) as stream:
                trojan["handshake"](stream, "local", target(LEGACY, 0))
                stream.sendall(packet(first_address, b"legacy"))
                udp_source = reply(stream, first_address, b"A", b"legacy")
                session = route(ctl, stream.getsockname()[1], "Raw", plain, udp)
                stream.sendall(packet(udp_address(domain_target), b"domain") + packet(first_address, b""))
                # The two destinations can respond in either order.
                first_tag = read(stream, 1)
                assert first_tag == b"\0"
                first_reply = first_tag + read(stream, 6)
                if first_reply == first_address:
                    assert reply(stream, b"", b"A", b"") == udp_source
                    assert reply(stream, second_address, b"B", b"domain") == udp_source
                else:
                    assert first_reply == second_address, first_reply
                    assert reply(stream, b"", b"B", b"domain") == udp_source
                    assert reply(stream, first_address, b"A", b"") == udp_source
                # Force a new route while a frame is split across input reads.
                renewal = packet(first_address, b"renewed")
                stream.sendall(renewal[:8])
                assert request(ctl, "DELETE", f"/connections/{session}")[0] == 204
                stream.sendall(renewal[8:])
                reply(stream, first_address, b"A", b"renewed")
                assert route(ctl, stream.getsockname()[1], "Raw", plain, udp) != session

            with trojan["connect"](framed) as stream:
                ws["upgrade"](stream, "/uot", framed=True)
                wire = ws["WebSocket"](stream)
                trojan["handshake"](wire, "local", target(V2, 0))
                wire.sendall(b"\x01" + domain_target + packet(b"", b"fixed"))
                reply(wire, b"", b"B", b"fixed")
                route(ctl, stream.getsockname()[1], "WebSocket", framed, second)

            with trojan["connect"](plain) as stream:
                trojan["handshake"](stream, "local", target("0.0.0.0", 0), command=127)
                session = smux["Session"](stream)
                session.open(3, 1, target(V2, 0))
                child = Child(session, 3)
                child.sendall(b"\x00" + first_target + packet(v6_address, b"ipv6"))
                reply(child, v6_address, b"V", b"ipv6")
                route(ctl, stream.getsockname()[1], "Raw", plain, ipv6)

            with trojan["connect"](plain) as stream:
                trojan["handshake"](stream, "local", sing["MUX_ADDRESS"])
                stream.sendall(b"\x00\x00")
                session = smux["Session"](stream)
                sing["open_stream"](session, 3, 0, target(V2, 0))
                child = Child(session, 3)
                child.sendall(b"\x01" + first_target + packet(b"", b"nested"))
                assert read(child, 1) == b"\x00"
                reply(child, b"", b"A", b"nested")
                route(ctl, stream.getsockname()[1], "Raw", plain, udp)

            for mux in (False, True):
                with trojan["connect"](plain) as stream:
                    address = target(PACKETADDR, 0)
                    if mux:
                        trojan["handshake"](stream, "local", sing["MUX_ADDRESS"])
                        stream.sendall(b"\x00\x00")
                        session = smux["Session"](stream)
                        sing["open_stream"](session, 3, 1, address)
                        wire = Child(session, 3)
                    else:
                        trojan["handshake"](stream, "local", target(V2, 0))
                        stream.sendall(b"\x01" + address)
                        wire = stream
                    for index, (destination, tag, port) in enumerate((
                        (first_target, b"A", udp),
                        (target(LOOPBACK, second), b"B", second),
                        (b"\x02" + v6_target[1:], b"V", ipv6),
                    )):
                        payload = tag * (index + 1)
                        wire.sendall(packet(b"", destination + payload))
                        if mux and index == 0:
                            assert read(wire, 1) == b"\x00"
                        length = struct.unpack("!H", read(wire, 2))[0]
                        assert length == len(destination) + 3 + len(payload), length
                        assert read(wire, len(destination)) == destination
                        assert read(wire, 1) == tag
                        read(wire, 2)  # UDP source port reported by the echo.
                        assert read(wire, len(payload)) == payload
                    route(ctl, stream.getsockname()[1], "Raw", plain, udp)

            with trojan["connect"](plain) as stream:
                trojan["handshake"](stream, "local", target(V2, 0))
                payload = b"addressed packetaddr upload"
                inner = target(LOOPBACK, second) + payload
                stream.sendall(b"\x00" + target(PACKETADDR, 0) + packet(first_address, inner))
                for _ in range(16):
                    if observed.get(timeout=3) == payload:
                        break
                else:
                    raise AssertionError("the inner packetaddr destination received no datagram")
                # An addressed carrier cannot encode the empty packetaddr reply destination.
                stream.settimeout(0.2)
                try:
                    result = stream.recv(1)
                except TimeoutError:
                    pass
                else:
                    raise AssertionError(f"expected the carrier to stay open without a reply, received {result!r}")
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: Trojan UDP-over-TCP legacy, v2, routing, renewal, WebSocket, mux and packetaddr passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        ports = []
        observed = Queue()
        for server_type, host, tag in (
            (socketserver.UDPServer, LOOPBACK, b"A"),
            (socketserver.UDPServer, LOOPBACK, b"B"),
            (Udp6Server, "::1", b"V"),
        ):
            handler = ObservedUdpEcho if tag == b"B" else trojan["tunnel"]["UdpEcho"]
            server = server_type((host, 0), handler)
            server.tag = tag
            server.received = observed
            ports.append(stack.enter_context(serving(server)))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), *ports, observed)


if __name__ == "__main__":
    main()
