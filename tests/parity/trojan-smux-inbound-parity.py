#!/usr/bin/env python3
"""Verify the Trojan smux v1 server using independently encoded wire frames."""

import argparse
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import struct
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
ws = runpy.run_path(str(CASES / "trojan-websocket-inbound-parity.py"))
trojan = ws["trojan"]
grpc = ws["grpc"]
LOOPBACK, daemon, free_ports, read, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "serving", "target")
)
SYN, FIN, PSH, NOP = range(4)


class Session:
    def __init__(self, stream):
        self.stream = stream
        self.data = defaultdict(bytearray)
        self.closed = set()

    def send(self, command, stream_id, payload=b""):
        self.stream.sendall(struct.pack("<BBHI", 1, command, len(payload), stream_id) + payload)

    def recv(self):
        version, command, length, stream_id = struct.unpack("<BBHI", read(self.stream, 8))
        assert version == 1 and command in (FIN, PSH, NOP), (version, command, length, stream_id)
        if command == PSH:
            assert 0 < length <= 32768, length
            self.data[stream_id] += read(self.stream, length)
        else:
            assert length == 0
            if command == FIN:
                self.closed.add(stream_id)

    def open(self, stream_id, command, address):
        self.send(SYN, stream_id)
        self.send(PSH, stream_id, bytes([command]) + address)

    def receive_data(self, stream_id, count):
        while len(self.data[stream_id]) < count:
            assert stream_id not in self.closed, stream_id
            self.recv()
        buffer = self.data[stream_id]
        payload = bytes(buffer[:count])
        del buffer[:count]
        return payload

    def wait_closed(self, stream_id):
        while stream_id not in self.closed:
            self.recv()


def exercise(binary, executable, tcp, udp):
    ctl, mixed, raw, framed, gun = free_ports(5)
    common = {"type": "trojan", "listen": LOOPBACK, "allow-insecure": True,
              "users": [{"username": "mux", "password": "local"}]}
    listeners = [
        common | {"name": "Raw", "port": raw},
        common | {"name": "WebSocket", "port": framed, "ws-path": "/bridge"},
        common | {"name": "Grpc", "port": gun, "grpc-service-name": "MuxService"},
    ]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
rules: ["IN-USER,mux,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
    unused = target("0.0.0.0", 0)
    remote_tcp = target(LOOPBACK, tcp)
    remote_udp = target(LOOPBACK, udp)
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-smux-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            status, _, response = trojan["request"](ctl, "PUT", "/configs", {"payload": config})
            assert status == 204, response
            for name, port in (("Raw", raw), ("WebSocket", framed), ("Grpc", gun)):
                with ExitStack() as channels:
                    relay = None
                    client_port = port
                    if port == gun:
                        relay, client_port = channels.enter_context(grpc["probe"](executable, port, "MuxService", False, ""))
                    physical = channels.enter_context(trojan["connect"](client_port))
                    wire = physical
                    if port == framed:
                        ws["upgrade"](physical, "/bridge", framed=True)
                        wire = ws["WebSocket"](physical)
                    trojan["handshake"](wire, "local", unused, command=127)
                    session = Session(wire)
                    session.send(NOP, 0)
                    session.open(3, 1, remote_tcp)
                    session.open(5, 1, remote_tcp)
                    session.open(7, 3, remote_udp)
                    session.send(PSH, 5, b"second")
                    session.send(PSH, 3, b"first")
                    assert session.receive_data(3, 6) == b"Tfirst"
                    assert session.receive_data(5, 7) == b"Tsecond"
                    session.send(PSH, 7, trojan["datagram"](remote_udp, b"udp"))
                    size = len(remote_udp) + 4 + 6
                    response = session.receive_data(7, size)
                    assert response.startswith(remote_udp + b"\0\x06\r\nU") and response.endswith(b"udp"), response

                    status, _, info = trojan["request"](ctl, "GET", "/connections")
                    assert status == 200, info
                    source = physical.getsockname()[1]
                    if relay is not None:
                        event = grpc["h2"]["read_event"](relay)
                        assert event["event"] == "transport", event
                        source = event["port"]
                    entries = [row for row in info["connections"]
                               if row["metadata"]["sourcePort"] == str(source)]
                    assert sorted(row["metadata"]["network"] for row in entries) == ["tcp", "tcp", "udp"], entries
                    for row in entries:
                        meta = row["metadata"]
                        assert (meta["type"], meta["inboundName"], meta["inboundPort"], meta["inboundUser"]) == (
                            "Trojan", name, str(port), "mux",
                        ), row
                        assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row

                    session.send(FIN, 3)
                    session.wait_closed(3)
                    session.open(9, 127, unused)
                    session.wait_closed(9)
                    session.send(PSH, 5, b"still open")
                    assert session.receive_data(5, 11) == b"Tstill open"
                    session.open(11, 1, remote_tcp)
                    payload = b"abcd" * 16384
                    for offset in range(0, len(payload), 32768):
                        session.send(PSH, 11, payload[offset:offset + 32768])
                    merged = bytearray()
                    while len(merged) < len(payload):
                        session.recv()
                        merged.extend(session.data[11].replace(b"T", b""))
                        session.data[11].clear()
                    assert merged == payload
                for _ in range(100):
                    _, _, info = trojan["request"](ctl, "GET", "/connections")
                    entries = [row for row in info["connections"] or [] if row["metadata"]["inboundName"] == name]
                    if not any(row["metadata"]["network"] == "tcp" for row in entries):
                        break
                    time.sleep(0.01)
                else:
                    raise AssertionError(info["connections"])
                for row in entries:
                    assert trojan["request"](ctl, "DELETE", "/connections/" + row["id"])[0] == 204
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: Trojan smux TCP, UDP, routing, stream isolation and teardown passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trojan-smux-")))
        executable = directory / "probe"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/trojan-grpc-probe.go"],
                       cwd=grpc["h2"]["REFERENCE"], check=True, timeout=60)
        tcp_server = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tcp_server.tag = b"T"
        udp_server = socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"])
        udp_server.tag = b"U"
        tcp = stack.enter_context(serving(tcp_server))
        udp = stack.enter_context(serving(udp_server))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), executable, tcp, udp)


if __name__ == "__main__":
    main()
