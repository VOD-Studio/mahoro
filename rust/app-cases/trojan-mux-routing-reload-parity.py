#!/usr/bin/env python3
"""Verify the routing generation of Trojan SMUX and sing-mux substreams after reload."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import struct
import tempfile

CASES = Path(__file__).resolve().parent
sing = runpy.run_path(str(CASES / "trojan-sing-mux-parity.py"))
reload = runpy.run_path(str(CASES / "vless-xhttp-reload-inbound-parity.py"))
smux, trojan, ws = (sing[key] for key in ("smux", "trojan", "ws"))
LOOPBACK, daemon, free_ports, request, serving, connect = (
    trojan[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving", "connect")
)
USER, PASSWORD = "loopback-mux", "loopback-password"


def verify(binary, transport, identity, tcp_ports, udp_ports, builtin):
    control, mixed, inbound = free_ports(3)
    listener = {"name": "Nested", "type": "trojan", "listen": LOOPBACK, "port": inbound,
                "allow-insecure": True, "users": [{"username": USER, "password": PASSWORD}]}
    tls, files = None, {}
    if transport == "TLS":
        cert, key = identity
        tls = ssl.create_default_context(cafile=str(cert))
        files = {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}
        listener.update({"certificate": "cert.pem", "private-key": "key.pem"})
    if transport == "WebSocket":
        listener["ws-path"] = "/bridge"

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                "proxies": [{"type": "direct", "name": chain}],
                "rules": [f"IN-USER,{USER},{chain}", "MATCH,REJECT"]}

    def target(port):
        return trojan["target"](LOOPBACK, port)

    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-mux-reload-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        before = config("Before")
        stack.enter_context(daemon(binary, json.dumps(before), control, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(before)})[0] == 204
        def open_carrier():
            wire = stack.enter_context(connect(inbound, tls))
            source = wire.getsockname()[1]
            if transport == "WebSocket":
                ws["upgrade"](wire, "/bridge", framed=True)
                wire = ws["WebSocket"](wire)
            return wire, source

        wire, carrier_port = open_carrier()
        direct = []
        if builtin:
            for port in udp_ports[3:]:
                stream, source = open_carrier()
                address = target(port)
                trojan["handshake"](stream, PASSWORD, address, command=3)
                direct.append((stream, source, address, port))
            stream, source, address, port = direct[0]
            direct_port = trojan["udp"](stream, address, b"held direct UDP", b"U")
            reload["expect_chain"](control, source, port, "Before", USER)

        if builtin:
            trojan["handshake"](wire, PASSWORD, trojan["target"]("0.0.0.0", 0), command=127)
        else:
            trojan["handshake"](wire, PASSWORD, sing["MUX_ADDRESS"])
            wire.sendall(b"\0\0")
        session = smux["Session"](wire)
        udp_addresses = {}

        def open_tcp(stream_id, port):
            if builtin:
                session.open(stream_id, 1, target(port))
            else:
                sing["open_stream"](session, stream_id, 0, target(port))

        def open_udp(stream_id, port):
            address = target(port)
            udp_addresses[stream_id] = address
            if builtin:
                session.open(stream_id, 3, address)
            else:
                sing["open_stream"](session, stream_id, 1, address)

        def tcp(stream_id, message, new=False):
            session.send(smux["PSH"], stream_id, message)
            expected = (b"\0" if new and not builtin else b"") + b"T" + message
            assert session.receive_data(stream_id, len(expected)) == expected

        def udp(stream_id, message, new=False):
            address = udp_addresses[stream_id]
            if builtin:
                frame = trojan["datagram"](address, message)
                prefix = address + struct.pack("!H", len(message) + 3) + b"\r\nU"
            else:
                frame = sing["udp_payload"](message)
                prefix = (b"\0" if new else b"") + struct.pack("!H", len(message) + 3) + b"U"
            session.send(smux["PSH"], stream_id, frame)
            reply = session.receive_data(stream_id, len(prefix) + len(message) + 2)
            assert reply.startswith(prefix) and reply.endswith(message), reply
            return reply[len(prefix):len(prefix) + 2]

        open_tcp(3, tcp_ports[0])
        tcp(3, b"held TCP", new=True)
        open_udp(5, udp_ports[0])
        held_udp_port = udp(5, b"held UDP", new=True)
        open_udp(7, udp_ports[1])
        tcp(3, b"carrier processed empty UDP child")
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier_port, port, "Before", USER)

        after = config("After")
        assert request(control, "PUT", "/configs", {"payload": json.dumps(after)})[0] == 204
        tcp(3, b"continuing TCP")
        assert udp(5, b"continuing UDP") == held_udp_port
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier_port, port, "Before", USER)

        open_tcp(9, tcp_ports[1])
        tcp(9, b"new TCP on existing Trojan connection", new=True)
        udp(7, b"first datagram after reload", new=True)
        open_udp(11, udp_ports[2])
        udp(11, b"new UDP child", new=True)

        for port in (tcp_ports[1], udp_ports[1], udp_ports[2]):
            reload["expect_chain"](control, carrier_port, port, "After", USER)
        if direct:
            stream, source, address, port = direct[0]
            assert trojan["udp"](stream, address, b"continuing direct UDP", b"U") == direct_port
            reload["expect_chain"](control, source, port, "Before", USER)
            stream, source, address, port = direct[1]
            trojan["udp"](stream, address, b"first direct UDP after reload", b"U")
            reload["expect_chain"](control, source, port, "After", USER)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    protocol = "Trojan SMUX" if builtin else "sing-mux"
    print(f"{binary}: {transport} {protocol} held TCP/UDP stayed on the old route and fresh children use current rules", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        vless = runpy.run_path(str(CASES / "vless-mux-reload-parity.py"))
        certificate = vless["shared"]["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        tcp, udp = [], []
        for server_type, handler, count, tag, ports in (
            (socketserver.ThreadingTCPServer, "TcpEcho", 2, b"T", tcp),
            (socketserver.UDPServer, "UdpEcho", 5, b"U", udp),
        ):
            for _ in range(count):
                server = server_type((LOOPBACK, 0), trojan["tunnel"][handler])
                server.tag = tag
                ports.append(stack.enter_context(serving(server)))
        for binary in filter(None, (args.original, args.build, args.front_door)):
            for transport in ("cleartext", "TLS", "WebSocket"):
                for builtin in (False, True):
                    verify(str(Path(binary).resolve()), transport, identity, tcp, udp, builtin)


if __name__ == "__main__":
    main()
