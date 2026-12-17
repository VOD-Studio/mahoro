#!/usr/bin/env python3
"""Verify routing reload on authenticated named VMess connections."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
shadow = runpy.run_path(str(CASES / "shadowquic-outbound-parity.py"))
sing = runpy.run_path(str(CASES / "trojan-sing-mux-parity.py"))
reload = runpy.run_path(str(CASES / "vless-xhttp-reload-inbound-parity.py"))
framing = runpy.run_path(str(CASES / "vmess-framing-parity.py"))
vmess_mux = runpy.run_path(str(CASES / "trojan-vmess-mux-inbound-parity.py"))
connect = runpy.run_path(str(CASES / "shadowsocks-vmess-mux-inbound-parity.py"))["probe_routed_stream"]
LOOPBACK, daemon, free_ports, request, serving = (
    shadow[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
smux, trojan = sing["smux"], sing["trojan"]
UUID = framing["UUID"]
PROFILES = ("TCP", "WebSocket", "HTTPUpgrade", "gRPC", "mKCP", "builtin")


def verify(original, binary, profile, tcp_ports, udp_ports):
    control, mixed, inbound, peer_control, peer_mixed = free_ports(5)
    user = "mux-user"
    name = "Nested"
    listener = {"name": name, "type": "vmess", "listen": LOOPBACK, "port": inbound,
                "users": [{"username": user, "uuid": UUID}]}
    peer = {"type": "vmess", "name": "Peer", "server": LOOPBACK, "port": inbound,
            "cipher": "aes-128-gcm", "uuid": UUID, "alterId": 0}
    if profile == "WebSocket":
        listener["ws-path"] = "/mux"
        peer.update({"network": "ws", "ws-opts": {"path": "/mux"}})
    elif profile == "HTTPUpgrade":
        listener["ws-path"] = "/mux"
        peer.update({"network": "ws", "ws-opts": {
            "path": "/mux", "v2ray-http-upgrade": True,
        }})
    elif profile == "gRPC":
        listener["grpc-service-name"] = "Mux"
        peer.update({"network": "grpc", "grpc-opts": {"grpc-service-name": "Mux"}})
    elif profile == "mKCP":
        options = {"header": "wechat-video", "mtu": 1200, "tti": 20}
        listener["mkcp-config"] = {"enable": True, **options}
        peer.update({"network": "mkcp", "mkcp-opts": options})

    client = {"mixed-port": peer_mixed, "mode": "rule", "proxies": [peer], "rules": ["MATCH,Peer"]}

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                "proxies": [{"type": "direct", "name": chain}], "rules": [f"MATCH,{chain}"]}

    def source(port):
        rows = [item["metadata"] for item in shadow["snapshot"](control)["connections"]
                if item["metadata"]["destinationPort"] == str(port)]
        assert len(rows) == 1 and rows[0]["type"] == "Vmess" and rows[0]["inboundName"] == name, rows
        return int(rows[0]["sourcePort"])

    def target(port):
        return trojan["target"](LOOPBACK, port)

    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-mux-reload-") as directory, ExitStack() as stack:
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


def verify_builtin(binary, executable, tcp_ports, udp_ports):
    control, mixed, inbound = free_ports(3)
    user = "mux-user"
    listener = {"name": "Builtin", "type": "vmess", "listen": LOOPBACK, "port": inbound,
                "users": [{"username": user, "uuid": UUID}]}
    new, keep = vmess_mux["NEW"], vmess_mux["KEEP"]
    tcp, udp = vmess_mux["TCP"], vmess_mux["UDP"]

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "listeners": [listener],
                "proxies": [{"type": "direct", "name": chain}],
                "rules": [f"IN-USER,{user},{chain}", "MATCH,REJECT"]}

    def address(port):
        return vmess_mux["mux_address"](LOOPBACK, port)

    with (tempfile.TemporaryDirectory(prefix="mahoro-vmess-builtin-reload-") as directory,
          ExitStack() as stack):
        fallback = Path(directory, "fallback.log")
        before = json.dumps(config("Before"))
        stack.enter_context(daemon(binary, before, control, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": before})[0] == 204
        stream, bridge = socket.socketpair()
        stack.enter_context(stream)
        stream.settimeout(5)
        with bridge:
            peer = stack.enter_context(subprocess.Popen(
                [executable, "-address", f"{LOOPBACK}:{inbound}", "-uuid", UUID],
                stdin=bridge, stdout=bridge,
            ))
        stack.callback(peer.terminate)
        stack.callback(stream.close)
        session = vmess_mux["Session"](stream)
        first, idle, fresh = map(address, udp_ports)

        session.send(1, new, destination=bytes([tcp]) + address(tcp_ports[0]), payload=b"held TCP")
        session.echo(1, b"Theld TCP")
        session.send(2, new, destination=bytes([udp]) + first, payload=b"held UDP")
        held_source = session.udp(2, first, b"U", b"held UDP")
        session.send(3, new, destination=bytes([udp]) + idle)
        session.send(1, keep, payload=b"carrier processed idle stream")
        session.echo(1, b"Tcarrier processed idle stream")
        held_tcp = next(row["metadata"] for row in shadow["snapshot"](control)["connections"]
                        if row["metadata"]["destinationPort"] == str(tcp_ports[0]))
        carrier = int(held_tcp["sourcePort"])
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier, port, "Before", user)

        assert request(control, "PUT", "/configs", {"payload": json.dumps(config("After"))})[0] == 204
        session.send(1, keep, payload=b"continuing TCP")
        session.echo(1, b"Tcontinuing TCP")
        session.send(2, keep, payload=b"continuing UDP")
        assert session.udp(2, first, b"U", b"continuing UDP") == held_source
        for port in (tcp_ports[0], udp_ports[0]):
            reload["expect_chain"](control, carrier, port, "Before", user)

        session.send(4, new, destination=bytes([tcp]) + address(tcp_ports[1]), payload=b"fresh TCP")
        session.echo(4, b"Tfresh TCP")
        session.send(3, keep, payload=b"first datagram after reload")
        session.udp(3, idle, b"U", b"first datagram after reload")
        session.send(5, new, destination=bytes([udp]) + fresh, payload=b"fresh UDP")
        session.udp(5, fresh, b"U", b"fresh UDP")
        for port in (tcp_ports[1], udp_ports[1], udp_ports[2]):
            reload["expect_chain"](control, carrier, port, "After", user)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: built-in VMess mux kept held routes and resolved fresh TCP and UDP", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--case", action="append", choices=PROFILES)
    parser.add_argument("--peer", type=Path, help="prebuilt fixed-Go VMess mux fixture")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    profiles = args.case or PROFILES
    with ExitStack() as stack:
        peer = args.peer.resolve(strict=True) if args.peer else None
        if "builtin" in profiles and peer is None:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vmess-mux-go-")))
            peer = directory / "peer"
            subprocess.run(
                ["go", "build", "-mod=readonly", "-o", peer, CASES.parent / "fixtures/vmess-mux-stream-peer.go"],
                cwd=CASES.parent.parent / "reference/mihomo",
                env=os.environ | {"GOTMPDIR": str(directory)}, check=True, timeout=90,
            )
        tcp, udp = [], []
        for server_type, handler, count, tag, ports in (
            (socketserver.ThreadingTCPServer, "TcpEcho", 2, b"T", tcp),
            (socketserver.UDPServer, "UdpEcho", 3, b"U", udp),
        ):
            for _ in range(count):
                server = server_type((LOOPBACK, 0), trojan["tunnel"][handler])
                server.tag = tag
                ports.append(stack.enter_context(serving(server)))
        for binary in filter(None, (args.original, args.build, args.front_door)):
            binary = str(Path(binary).resolve())
            for profile in profiles:
                if profile == "builtin":
                    verify_builtin(binary, peer, tcp, udp)
                else:
                    verify(original, binary, profile, tcp, udp)


if __name__ == "__main__":
    main()
