#!/usr/bin/env python3
"""Verify routing reload on an authenticated AnyTLS carrier."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile

CASES = Path(__file__).resolve().parent
anytls = runpy.run_path(str(CASES / "anytls-inbound-parity.py"))
reload = runpy.run_path(str(CASES / "vless-xhttp-reload-inbound-parity.py"))
LOOPBACK, daemon, free_ports, request, serving = (
    anytls[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
USER, PASSWORD = "LocalAlice", "loopback-anytls-reload"


def verify(binary, tcp_ports, udp_ports, version):
    control, mixed, inbound = free_ports(3)
    listener = {"name": "Local", "type": "anytls", "listen": LOOPBACK, "port": inbound,
                "allow-insecure": True, "users": {USER: PASSWORD}}
    open_stream, receive = anytls["open_stream"], anytls["expect_data"]

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "listeners": [listener], "log-level": "warning",
                "proxies": [{"type": "direct", "name": chain}],
                "rules": [f"IN-USER,{USER},{chain}", "MATCH,REJECT"]}

    def udp_mode(port):
        address = socket.inet_aton(LOOPBACK) + struct.pack("!H", port)
        if version == "v1":
            return anytls["address"]("sp.udp-over-tcp.arpa", 0), b"", b"\0" + address
        return anytls["address"]("sp.v2.udp-over-tcp.arpa", 0), b"\x01\x01" + address, b""

    with tempfile.TemporaryDirectory(prefix="mahoro-anytls-routing-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        before = config("Before")
        stack.enter_context(daemon(binary, json.dumps(before), control, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(before)})[0] == 204
        wire = stack.enter_context(anytls["connect"](inbound))
        carrier = wire.getsockname()[1]

        def send(stream, data):
            wire.sendall(anytls["record"](anytls["DATA"], stream, data))

        open_stream(wire, 1, anytls["address"](LOOPBACK, tcp_ports[0]), b"held TCP",
                    password=PASSWORD)
        receive(wire, 1, anytls["GREETING"] + b"held TCP", initial=True)
        for stream, port in zip((2, 3), udp_ports):
            target, prelude, _ = udp_mode(port)
            open_stream(wire, stream, target, prelude)
            while True:
                command, incoming, body = anytls["read_record"](wire)
                if incoming == stream:
                    assert command == anytls["SYN_ACK"] and not body, (command, incoming, body)
                    break

        def udp(stream, port, payload):
            _, _, address = udp_mode(port)
            packet = address + struct.pack("!H", len(payload)) + payload
            send(stream, packet)
            receive(wire, stream, packet)

        udp(2, udp_ports[0], b"held datagram")
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier, port, "Before", USER)

        assert request(control, "PUT", "/configs", {"payload": json.dumps(config("After"))})[0] == 204
        send(1, b"held TCP after reload")
        receive(wire, 1, b"held TCP after reload")
        udp(2, udp_ports[0], b"held UDP after reload")
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier, port, "Before", USER)

        open_stream(wire, 4, anytls["address"](LOOPBACK, tcp_ports[1]), b"fresh TCP")
        receive(wire, 4, anytls["GREETING"] + b"fresh TCP", initial=True)
        udp(3, udp_ports[1], b"first UDP after reload")
        for port in (tcp_ports[1], udp_ports[1]):
            reload["expect_chain"](control, carrier, port, "After", USER)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: AnyTLS {version} held TCP/UDP and resolved new TCP and first datagram", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp, udp = [], []
        for server, handler, ports in (
            (socketserver.ThreadingTCPServer, anytls["outbound"]["tcp"]["Echo"], tcp),
            (socketserver.UDPServer, anytls["DatagramEcho"], udp),
        ):
            for _ in range(2):
                ports.append(stack.enter_context(serving(server((LOOPBACK, 0), handler))))
        for binary in filter(None, (args.original, args.build, args.front_door)):
            for version in ("v1", "v2"):
                verify(str(Path(binary).resolve()), tcp, udp, version)


if __name__ == "__main__":
    main()
