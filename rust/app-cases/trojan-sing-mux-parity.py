#!/usr/bin/env python3
"""Verify the sing-mux session and children carried by a Trojan TCP request."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import struct
import tempfile


CASES = Path(__file__).resolve().parent
smux = runpy.run_path(str(CASES / "trojan-smux-inbound-parity.py"))
trojan, ws = smux["trojan"], smux["ws"]
LOOPBACK, daemon, free_ports, read, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "serving", "target")
)
MAGIC = b"sp.mux.sing-box.arpa"
MUX_ADDRESS = b"\x03" + bytes([len(MAGIC)]) + MAGIC + b"\x01\xbc"


class Padding:
    def __init__(self, stream):
        self.stream = stream
        self.writes = self.reads = 0
        self.pending = bytearray()

    def sendall(self, data):
        if self.writes < 16:
            self.writes += 1
            data = struct.pack("!HH", len(data), 263) + data + bytes(263)
        self.stream.sendall(data)

    def recv(self, length):
        if not self.pending and self.reads < 16:
            size, padding = struct.unpack("!HH", read(self.stream, 4))
            assert 256 <= padding < 768, padding
            self.pending.extend(read(self.stream, size))
            read(self.stream, padding)
            self.reads += 1
        elif not self.pending:
            return self.stream.recv(length)
        data = bytes(self.pending[:length])
        del self.pending[:length]
        return data


def udp_payload(payload):
    return struct.pack("!H", len(payload)) + payload


def open_stream(session, stream_id, flags, address):
    session.send(smux["SYN"], stream_id)
    session.send(smux["PSH"], stream_id, struct.pack("!H", flags) + address)


def verify_streams(session, tcp, udp, second_udp, control, inbound_port, source_port):
    tcp_address, udp_address, second_address = (target(LOOPBACK, port) for port in (tcp, udp, second_udp))
    open_stream(session, 3, 0, tcp_address)
    open_stream(session, 5, 0, tcp_address)
    open_stream(session, 7, 1, udp_address)
    open_stream(session, 9, 3, MUX_ADDRESS)
    session.send(smux["PSH"], 5, b"second")
    session.send(smux["PSH"], 3, b"first")
    assert session.receive_data(3, 7) == b"\0Tfirst"
    assert session.receive_data(5, 8) == b"\0Tsecond"
    for i in range(19):
        payload = bytes([i]) * 33
        session.send(smux["PSH"], 5, payload)
        assert session.receive_data(5, len(payload) + 1) == b"T" + payload
    session.send(smux["PSH"], 7, udp_payload(b"fixed"))
    fixed = session.receive_data(7, 11)
    assert fixed[:4] == b"\0\0\x08U" and fixed.endswith(b"fixed"), fixed
    for i, address in enumerate((udp_address, second_address)):
        tag = bytes([65 + i])
        session.send(smux["PSH"], 9, address + udp_payload(tag))
        response = session.receive_data(9, (i == 0) + len(address) + 6)
        if i == 0:
            assert response[0] == 0, response
            response = response[1:]
        assert response.startswith(address + b"\0\x04U") and response.endswith(tag), response

    status, _, info = trojan["request"](control, "GET", "/connections")
    assert status == 200, info
    connections = [row for row in info["connections"] if row["metadata"]["sourcePort"] == str(source_port)]
    assert sorted(row["metadata"]["network"] for row in connections) == ["tcp", "tcp", "udp", "udp"], connections
    for row in connections:
        meta = row["metadata"]
        assert (meta["type"], meta["inboundUser"], meta["inboundPort"]) == ("Trojan", "mux", str(inbound_port)), row
        assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row

    name = b"_BrutalBwExchange"
    open_stream(session, 11, 0, b"\x03" + bytes([len(name)]) + name + bytes(2))
    session.send(smux["PSH"], 11, struct.pack("!Q", 100_000))
    message = b"brutal is not enabled by the server"
    assert session.receive_data(11, len(message) + 3) == bytes([0, 0, len(message)]) + message

    session.send(smux["FIN"], 3)
    session.wait_closed(3)
    session.send(smux["PSH"], 5, b"still open")
    assert session.receive_data(5, 11) == b"Tstill open"


def exercise(binary, tcp, udp, second_udp):
    ctl, mixed, raw, framed = free_ports(4)
    common = {"type": "trojan", "listen": LOOPBACK, "allow-insecure": True,
              "users": [{"username": "mux", "password": "local"}]}
    listeners = [
        common | {"name": "Raw", "port": raw},
        common | {"name": "Padded", "port": framed, "ws-path": "/bridge", "mux-option": {"padding": True}},
    ]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
rules: ["IN-USER,mux,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-sing-mux-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for port, preface in ((raw, b"\0\0"), (raw, b"\x01\0\0"), (framed, b"\x01\0\x01\0\x07" + bytes(7))):
                with trojan["connect"](port) as stream:
                    wire = stream
                    if port == framed:
                        ws["upgrade"](stream, "/bridge", framed=True)
                        wire = ws["WebSocket"](stream)
                    trojan["handshake"](wire, "local", MUX_ADDRESS)
                    wire.sendall(preface)
                    session = smux["Session"](Padding(wire) if port == framed else wire)
                    verify_streams(session, tcp, udp, second_udp, ctl, port, stream.getsockname()[1])
            for password in ("local", "wrong"):
                with trojan["connect"](framed) as stream:
                    ws["upgrade"](stream, "/bridge", framed=True)
                    wire = ws["WebSocket"](stream)
                    trojan["handshake"](wire, password, MUX_ADDRESS)
                    if password == "local":
                        wire.sendall(b"\0\0")
                    assert ws["read_frame"](stream) == (8, struct.pack("!H", 1000))
                    trojan["expect_closed"](stream)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: Trojan sing-mux smux TCP, fixed and addressed UDP, padding and stream isolation passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tcp.tag = b"T"
        udp = [socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"]) for _ in range(2)]
        for server in udp:
            server.tag = b"U"
        ports = [stack.enter_context(serving(server)) for server in (tcp, *udp)]
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), *ports)


if __name__ == "__main__":
    main()
