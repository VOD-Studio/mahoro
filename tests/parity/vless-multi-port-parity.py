#!/usr/bin/env python3
"""Verify named VLESS port lists, metadata and same-address reload on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile

CASES = Path(__file__).resolve().parent
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
LOOPBACK, UUID, GRPC, daemon, free_ports, request, serving = (
    shared[name] for name in ("LOOPBACK", "UUID", "GRPC", "daemon", "free_ports", "request", "serving")
)
ws, vless = shared["ws"], shared["vless"]


def verify(binary, echo):
    control, mixed, reused, removed, added = free_ports(5)
    initial = shared["settings"](reused, False, True, GRPC) | {"port": f"{reused},{removed}", "ws-path": "GET /socket"}
    rotated = initial | {"port": f"{reused},{added}", "users": [{"username": "rotated", "uuid": vless["ALIAS"]}]}
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [initial],
              "rules": ["IN-USER,verified,DIRECT", "IN-USER,rotated,DIRECT", "MATCH,REJECT"]}

    def connect(port):
        return socket.create_connection((LOOPBACK, port), timeout=5)

    def open_tcp(wire, credential):
        ws["upgrade"](wire, "/socket", framed=True)
        stream = ws["WebSocket"](wire)
        vless["handshake"](stream, credential, vless["TCP"], vless["address"](LOOPBACK, echo))
        return stream

    def transfer(stream, payload):
        wrapped = vless["Reply"](stream)
        wrapped.sendall(payload)
        assert vless["read"](wrapped, len(payload)) == payload
        return wrapped

    with tempfile.TemporaryDirectory(prefix="mahoro-vless-port-rotation-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), control, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        active = []
        for port in (reused, removed):
            wire = stack.enter_context(connect(port))
            stream = transfer(open_tcp(wire, UUID), b"original VLESS on two ports")
            vless["expect_route"](control, wire, "Shared", "tcp", port, user="verified")
            active.append(stream)
        changed = config | {"listeners": [rotated]}
        assert request(control, "PUT", "/configs", {"payload": json.dumps(changed)})[0] == 204
        for stream in active:
            stream.sendall(b"accepted stream remains live")
            assert vless["read"](stream, len(b"accepted stream remains live")) == b"accepted stream remains live"
        try:
            with connect(removed):
                raise AssertionError("removed VLESS port accepts new connections")
        except ConnectionRefusedError:
            pass
        for port in (reused, added):
            with connect(port) as wire:
                transfer(open_tcp(wire, vless["ALIAS"]), b"rotated VLESS on two ports")
                vless["expect_route"](control, wire, "Shared", "tcp", port, user="rotated")
            with connect(port) as wire:
                ws["trojan"]["expect_closed"](open_tcp(wire, UUID))
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: multi-port VLESS metadata, credential rotation and active connections passed", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    wire = shared["wire"]
    with ExitStack() as stack:
        dest = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        for value in (args.original, args.build, args.front_door):
            if value:
                verify(str(Path(value).resolve()), dest)


if __name__ == "__main__":
    main()
