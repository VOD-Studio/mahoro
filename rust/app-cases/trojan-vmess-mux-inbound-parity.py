#!/usr/bin/env python3
"""Compare VMess Mux.Cool streams accepted through a named Trojan listener."""

import argparse
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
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
DESTINATION = target("v1.mux.cool", 666)
NEW, KEEP, END, KEEP_ALIVE = range(1, 5)
DATA, ERROR = 1, 2
TCP, UDP = 1, 2


def mux_address(host, port):
    address = target(host, port)
    return address[-2:] + bytes([{1: 1, 3: 2, 4: 3}[address[0]]]) + address[1:-2]


class Session:
    def __init__(self, stream, *, sing_status=False):
        self.stream = stream
        self.sing_status = sing_status
        self.received = defaultdict(list)

    def send(self, stream_id, status, *, destination=b"", payload=None, global_id=b""):
        options = DATA if payload is not None else 0
        metadata = struct.pack("!HBB", stream_id, status, options) + destination + global_id
        frame = struct.pack("!H", len(metadata)) + metadata
        if payload is not None:
            frame += struct.pack("!H", len(payload)) + payload
        self.stream.sendall(frame)

    def frame(self, stream_id):
        if self.sing_status:
            assert read(self.stream, 1) == b"\0"
            self.sing_status = False
        queue = self.received[stream_id]
        while not queue:
            size = struct.unpack("!H", read(self.stream, 2))[0]
            assert size >= 4, size
            header = read(self.stream, size)
            child, status, options = struct.unpack("!HBB", header[:4])
            data = read(self.stream, struct.unpack("!H", read(self.stream, 2))[0]) if options & DATA else b""
            self.received[child].append((status, options, header[4:], data))
        return queue.pop(0)

    def echo(self, stream_id, expected):
        result = bytearray()
        while len(result) < len(expected):
            status, opt, target, data = self.frame(stream_id)
            assert (status, opt, target) == (KEEP, DATA, b""), (status, opt, target)
            result.extend(data)
        assert result == expected, result

    def udp(self, stream_id, address, tag, payload):
        status, opt, target, data = self.frame(stream_id)
        assert (status, opt, target) == (KEEP, DATA, bytes([UDP]) + address), (status, opt, target)
        assert data[:1] == tag and data[3:] == payload, data
        return struct.unpack("!H", data[1:3])[0]


class Child:
    def __init__(self, session, stream_id):
        self.session, self.stream_id = session, stream_id

    def sendall(self, data):
        self.session.send(smux["PSH"], self.stream_id, data)

    def recv(self, size):
        return self.session.receive_data(self.stream_id, size)


class EofEcho(socketserver.BaseRequestHandler):
    def handle(self):
        payload = bytearray()
        while data := self.request.recv(8192):
            payload.extend(data)
        self.request.sendall(payload)


class Greeting(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"server closes first")


class Udp6Server(socketserver.UDPServer):
    address_family = socket.AF_INET6


def verify(session, control, name, source_port, tcp, eof, greeting, primary, alternate, ipv6,
           *, inbound_type="Trojan"):
    tcp_target = bytes([TCP]) + mux_address(LOOPBACK, tcp)
    first = mux_address(LOOPBACK, primary)
    second = mux_address(LOOPBACK, alternate)
    session.send(0, KEEP_ALIVE, payload=b"ignored")
    session.send(2, NEW, destination=tcp_target)
    session.send(3, NEW, destination=tcp_target, payload=b"second")
    session.send(2, KEEP, payload=b"first")
    session.echo(2, b"Tfirst")
    session.echo(3, b"Tsecond")

    session.send(0, NEW, destination=bytes([UDP]) + first, payload=b"first datagram", global_id=b"local-id")
    source = session.udp(0, first, b"A", b"first datagram")
    session.send(0, KEEP, destination=bytes([UDP]) + mux_address("mux-fixture.test", alternate),
                 payload=b"changed destination")
    assert session.udp(0, second, b"B", b"changed destination") == source
    session.send(0, KEEP, payload=b"initial destination")
    assert session.udp(0, first, b"A", b"initial destination") == source
    third = mux_address("::1", ipv6)
    session.send(0, KEEP, destination=bytes([UDP]) + third, payload=b"IPv6 destination")
    assert session.udp(0, third, b"V", b"IPv6 destination") == source

    status, _, info = request(control, "GET", "/connections")
    assert status == 200, info
    rows = [row for row in info["connections"] if row["metadata"]["sourcePort"] == str(source_port)]
    assert sorted(row["metadata"]["network"] for row in rows) == ["tcp", "tcp", "udp"], rows
    for row in rows:
        meta = row["metadata"]
        assert (meta["type"], meta["inboundUser"], meta["inboundName"], meta["inboundPort"]) == (
            inbound_type, "mux", name, "0",
        ), row
        assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row

    session.send(55, KEEP, payload=b"unknown stream")
    assert session.frame(55) == (END, ERROR, b"", b"")
    session.send(2, END)
    session.send(3, KEEP, payload=b"still open")
    session.echo(3, b"Tstill open")

    eof_target = bytes([TCP]) + mux_address(LOOPBACK, eof)
    body = bytes(range(251)) * 260
    session.send(7, NEW, destination=eof_target, payload=body)
    session.send(7, END)
    session.echo(7, body)
    session.send(9, NEW, destination=bytes([TCP]) + mux_address(LOOPBACK, greeting))
    session.echo(9, b"server closes first")
    assert session.frame(9) == (END, 0, b"", b"")


def exercise(binary, tcp, eof, greeting, udp, second, ipv6):
    ctl, mixed, plain, framed = free_ports(4)
    common = {"type": "trojan", "listen": LOOPBACK, "allow-insecure": True,
              "users": [{"username": "mux", "password": "local"}]}
    listeners = [
        common | {"name": "Raw", "port": plain},
        common | {"name": "Framed", "port": framed, "ws-path": "/vmess-mux"},
    ]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
ipv6: true
hosts: {{mux-fixture.test: {LOOPBACK}}}
rules: ["IN-USER,mux,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-vmess-mux-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, env=env):
            for carrier in ("plain", "websocket", "smux", "sing"):
                name, port = ("Framed", framed) if carrier == "websocket" else ("Raw", plain)
                with trojan["connect"](port) as stream:
                    wire = stream
                    if carrier == "websocket":
                        ws["upgrade"](stream, "/vmess-mux", framed=True)
                        wire = ws["WebSocket"](stream)
                    if carrier == "smux":
                        trojan["handshake"](wire, "local", target("0.0.0.0", 0), command=127)
                        outer = smux["Session"](wire)
                        outer.open(3, TCP, DESTINATION)
                        wire = Child(outer, 3)
                    elif carrier == "sing":
                        trojan["handshake"](wire, "local", sing["MUX_ADDRESS"])
                        wire.sendall(b"\0\0")
                        outer = smux["Session"](wire)
                        sing["open_stream"](outer, 3, 0, DESTINATION)
                        wire = Child(outer, 3)
                    else:
                        trojan["handshake"](wire, "local", DESTINATION)
                    verify(Session(wire, sing_status=carrier == "sing"), ctl, name, stream.getsockname()[1],
                           tcp, eof, greeting, udp, second, ipv6)

            with trojan["connect"](plain) as stream:
                trojan["handshake"](stream, "local", DESTINATION)
                Session(stream).send(2, NEW, destination=b"\x03" + mux_address(LOOPBACK, tcp))
                trojan["expect_closed"](stream)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: Trojan VMess Mux TCP, UDP, metadata, nesting, keepalive and errors passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tcp.tag = b"T"
        eof = socketserver.ThreadingTCPServer((LOOPBACK, 0), EofEcho)
        greeting = socketserver.ThreadingTCPServer((LOOPBACK, 0), Greeting)
        peers = [socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"]) for _ in range(2)]
        for server, tag in zip(peers, (b"A", b"B"), strict=True):
            server.tag = tag
        ipv6 = Udp6Server(("::1", 0), trojan["tunnel"]["UdpEcho"])
        ipv6.tag = b"V"
        ports = [stack.enter_context(serving(server)) for server in (tcp, eof, greeting, *peers, ipv6)]
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), *ports)


if __name__ == "__main__":
    main()
