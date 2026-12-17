#!/usr/bin/env python3
"""Verify routing reload on authenticated QUIC proxy streams carrying sing-mux."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import struct
import tempfile

CASES = Path(__file__).resolve().parent
shadow = runpy.run_path(str(CASES / "shadowquic-outbound-parity.py"))
sing = runpy.run_path(str(CASES / "trojan-sing-mux-parity.py"))
reload = runpy.run_path(str(CASES / "vless-xhttp-reload-inbound-parity.py"))
tuic = runpy.run_path(str(CASES / "tuic-inbound-parity.py"))
connect = runpy.run_path(str(CASES / "shadowsocks-vmess-mux-inbound-parity.py"))["probe_routed_stream"]
LOOPBACK, daemon, free_ports, request, serving = (
    shadow[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
smux, trojan = sing["smux"], sing["trojan"]
PASSWORD = "loopback-quic-mux"


def verify(original, binary, profile, tcp_ports, udp_ports, credentials):
    control, mixed, inbound, peer_control, peer_mixed = free_ports(5)
    user = "mux-user"
    name = "Nested"
    cert, key, pin = credentials
    listener = {"name": name, "listen": LOOPBACK, "port": inbound, "certificate": cert.read_text(),
                "private-key": key.read_text()}
    peer = {"name": "Peer", "server": LOOPBACK, "port": inbound, "sni": "localhost", "fingerprint": pin}
    if profile == "Hysteria2":
        kind = "Hysteria2"
        listener.update({"type": "hysteria2", "users": {user: PASSWORD}})
        peer.update({"type": "hysteria2", "password": PASSWORD})
    else:
        kind = "Tuic"
        listener.update({"type": "tuic", "congestion-controller": "cubic"})
        peer.update({"type": "tuic", "congestion-controller": "cubic"})
        if profile == "TUIC v4":
            user = ""
            listener["token"] = [PASSWORD]
            peer["token"] = PASSWORD
        else:
            user = tuic["UUID1"]
            listener["users"] = {user: PASSWORD}
            peer.update({"uuid": user, "password": PASSWORD})

    client = {"mixed-port": peer_mixed, "mode": "rule", "proxies": [peer], "rules": ["MATCH,Peer"]}

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                "proxies": [{"type": "direct", "name": chain}], "rules": [f"MATCH,{chain}"]}

    def source(port):
        rows = [item["metadata"] for item in shadow["snapshot"](control)["connections"]
                if item["metadata"]["destinationPort"] == str(port)]
        assert len(rows) == 1 and rows[0]["type"] == kind and rows[0]["inboundName"] == name, rows
        return int(rows[0]["sourcePort"])

    def target(port):
        return trojan["target"](LOOPBACK, port)

    with tempfile.TemporaryDirectory(prefix="mahoro-quic-mux-reload-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        before = config("Before")
        stack.enter_context(daemon(binary, json.dumps(before), control, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(before)})[0] == 204
        stack.enter_context(daemon(original, json.dumps(client), peer_control, peer_mixed))

        def start(wire):
            wire.sendall(b"\0\0")
            session = smux["Session"](wire)
            sing["open_stream"](session, 3, 0, target(tcp_ports[0]))
            session.send(smux["PSH"], 3, b"held TCP")
            assert session.receive_data(3, 10) == b"\0Theld TCP"
            return session

        session = connect(stack, peer_mixed, "sp.mux.sing-box.arpa", 444, start)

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

        sing["open_stream"](session, 5, 1, target(udp_ports[0]))
        held_udp_port = udp(5, b"held UDP", new=True)
        sing["open_stream"](session, 7, 1, target(udp_ports[1]))
        tcp(3, b"carrier processed empty UDP child")
        carrier_port = source(tcp_ports[0])
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier_port, port, "Before", user)

        after = config("After")
        assert request(control, "PUT", "/configs", {"payload": json.dumps(after)})[0] == 204
        tcp(3, b"continuing TCP")
        assert udp(5, b"continuing UDP") == held_udp_port
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier_port, port, "Before", user)

        sing["open_stream"](session, 9, 0, target(tcp_ports[1]))
        tcp(9, b"new TCP on existing authenticated stream", new=True)
        udp(7, b"first datagram after reload", new=True)
        sing["open_stream"](session, 11, 1, target(udp_ports[2]))
        udp(11, b"new UDP child", new=True)

        for port in (tcp_ports[1], udp_ports[1], udp_ports[2]):
            reload["expect_chain"](control, carrier_port, port, "After", user)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {profile} kept held TCP and UDP routes, updated fresh TCP and both UDP children", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-quic-mux-tls-"))
        credentials = tuic["make_cert"](directory, "loopback")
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
            for profile in ("TUIC v4", "TUIC v5", "Hysteria2"):
                verify(original, str(Path(binary).resolve()), profile, tcp, udp, credentials)


if __name__ == "__main__":
    main()
