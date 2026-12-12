#!/usr/bin/env python3
"""Check rule reload on a ShadowQUIC stream carrying authenticated sing-mux traffic."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import struct
import tempfile
import time

CASES = Path(__file__).resolve().parent
shadow = runpy.run_path(str(CASES / "shadowquic-outbound-parity.py"))
sing = runpy.run_path(str(CASES / "trojan-sing-mux-parity.py"))
reload = runpy.run_path(str(CASES / "vless-xhttp-reload-inbound-parity.py"))
LOOPBACK, USER, PASSWORD, daemon, free_ports, request, serving = (
    shadow[key] for key in ("LOOPBACK", "USER", "PASSWORD", "daemon", "free_ports", "request", "serving")
)
smux, trojan = sing["smux"], sing["trojan"]


def verify(original, binary, version, tcp_ports, udp_ports):
    control, mixed, inbound, peer_control, peer_mixed = free_ports(5)
    listener = {"name": "Jls", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                "quic-versions": [version], "alpn": ["h3"], "max-datagram-frame-size": 1350, "users": [{"username": USER, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}
    peer = {"type": "shadowquic", "name": "Peer", "server": LOOPBACK, "port": inbound, "sni": "localhost",
            "quic-versions": [version], "alpn": ["h3"], "username": USER, "password": PASSWORD,
            "max-datagram-frame-size": 1350, "max-open-streams": 16, "recv-window-conn": 524288,
            "recv-window": 1048576, "congestion-controller": "cubic"}
    client = {"mixed-port": peer_mixed, "mode": "rule", "log-level": "debug", "find-process-mode": "off", "proxies": [peer], "rules": ["MATCH,Peer"]}

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "log-level": "debug", "find-process-mode": "off", "listeners": [listener],
                "proxies": [{"type": "direct", "name": chain}],
                "rules": [f"IN-USER,{USER},{chain}", "MATCH,REJECT"]}

    def source(port):
        rows = [item["metadata"] for item in shadow["snapshot"](control)["connections"]
                if item["metadata"]["destinationPort"] == str(port)]
        assert len(rows) == 1 and rows[0]["type"] == "ShadowQuic" and rows[0]["inboundName"] == "Jls", rows
        return int(rows[0]["sourcePort"])

    def target(port):
        return trojan["target"](LOOPBACK, port)

    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-mux-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        before = config("Before")
        stack.enter_context(daemon(binary, json.dumps(before), control, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(before)})[0] == 204
        stack.enter_context(daemon(original, json.dumps(client), peer_control, peer_mixed))
        status, _, info = request(peer_control, "GET", "/proxies/Peer")
        assert status == 200 and info["type"] == "ShadowQuic" and info["udp"], info
        readiness = shadow["socks"]["target"](LOOPBACK, tcp_ports[2])
        deadline = time.monotonic() + 4
        while True:
            try:
                with shadow["tunnel"](peer_mixed, readiness) as direct:
                    direct.settimeout(1)
                    direct.sendall(b"ordinary")
                    reply = shadow["socks"]["read"](direct, 9)
                break
            except (AssertionError, OSError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        assert reply == b"Tordinary", reply
        destination = shadow["socks"]["target"]("sp.mux.sing-box.arpa", 444)
        wire = stack.enter_context(shadow["tunnel"](peer_mixed, destination))
        wire.sendall(b"\0\0")
        session = smux["Session"](wire)

        def tcp(stream_id, message, new=False):
            session.send(smux["PSH"], stream_id, message)
            expected = (b"\0" if new else b"") + b"T" + message
            assert session.receive_data(stream_id, len(expected)) == expected

        def udp(stream_id, message, new=False):
            session.send(smux["PSH"], stream_id, sing["udp_payload"](message))
            prefix = (b"\0" if new else b"") + struct.pack("!H", len(message) + 3) + b"U"
            reply = session.receive_data(stream_id, len(prefix) + len(message) + 2)
            assert reply.startswith(prefix) and reply.endswith(message), reply
            return reply[len(prefix):len(prefix) + 2]

        sing["open_stream"](session, 3, 0, target(tcp_ports[0]))
        tcp(3, b"held TCP", new=True)
        sing["open_stream"](session, 5, 1, target(udp_ports[0]))
        held_udp_port = udp(5, b"held UDP", new=True)
        sing["open_stream"](session, 7, 1, target(udp_ports[1]))
        tcp(3, b"carrier processed empty UDP child")
        carrier_port = source(tcp_ports[0])
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier_port, port, "Before", USER)

        after = config("After")
        assert request(control, "PUT", "/configs", {"payload": json.dumps(after)})[0] == 204
        tcp(3, b"continuing TCP")
        assert udp(5, b"continuing UDP") == held_udp_port
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier_port, port, "Before", USER)

        sing["open_stream"](session, 9, 0, target(tcp_ports[1]))
        tcp(9, b"new TCP on existing QUIC stream", new=True)
        udp(7, b"first datagram after reload", new=True)
        sing["open_stream"](session, 11, 1, target(udp_ports[2]))
        udp(11, b"new UDP child", new=True)

        for port in (tcp_ports[1], udp_ports[1], udp_ports[2]):
            reload["expect_chain"](control, carrier_port, port, "After", USER)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {version} kept held TCP and UDP routes, updated fresh TCP and both UDP children", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp, udp = [], []
        for server_type, handler, count, tag, ports in (
            (socketserver.ThreadingTCPServer, "TcpEcho", 3, b"T", tcp),
            (socketserver.UDPServer, "UdpEcho", 3, b"U", udp),
        ):
            for _ in range(count):
                server = server_type((LOOPBACK, 0), trojan["tunnel"][handler])
                server.tag = tag
                ports.append(stack.enter_context(serving(server)))
        for binary in filter(None, (args.original, args.build, args.front_door)):
            for version in ("v1", "v2"):
                verify(original, str(Path(binary).resolve()), version, tcp, udp)


if __name__ == "__main__":
    main()
