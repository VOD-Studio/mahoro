#!/usr/bin/env python3
"""Verify live rule reload on existing VLESS Mux.Cool and sing-mux connections."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import tempfile

CASES = Path(__file__).resolve().parent
vless = runpy.run_path(str(CASES / "vless-inbound-parity.py"))
reload = runpy.run_path(str(CASES / "vless-xhttp-reload-inbound-parity.py"))
LOOPBACK, UUID, daemon, free_ports, request, serving = (
    vless[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving")
)
mux, sing, smux, trojan = (vless[name] for name in ("mux", "sing", "smux", "trojan"))
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
websocket = shared["ws"]


def mux_cool(stream):
    vless["handshake"](stream, UUID, vless["MUX"])
    session = mux["Session"](vless["Reply"](stream))

    def echo(stream_id, dest, message):
        if dest:
            address = bytes([mux["TCP"]]) + vless["address"](LOOPBACK, dest)
            session.send(stream_id, mux["NEW"], destination=address, payload=message)
        else:
            session.send(stream_id, mux["KEEP"], payload=message)
        session.echo(stream_id, b"T" + message)

    return echo


def sing_mux(stream):
    vless["handshake"](stream, UUID, vless["TCP"], vless["address"]("sp.mux.sing-box.arpa", 444))
    stream.sendall(b"\0\0")
    session = smux["Session"](vless["Reply"](stream))

    def echo(stream_id, dest, message):
        if dest:
            sing["open_stream"](session, stream_id, 0, trojan["target"](LOOPBACK, dest))
        session.send(smux["PSH"], stream_id, message)
        wanted = (b"\0" if dest else b"") + b"T" + message
        assert session.receive_data(stream_id, len(wanted)) == wanted

    return echo


def verify(binary, tcp, extra, identity, transport):
    control, mixed, inbound = free_ports(3)
    listener = {"type": "vless", "name": "Mux", "listen": LOOPBACK, "port": inbound, "allow-insecure": True,
                "users": [{"username": "shared", "uuid": UUID}]}
    tls = None
    files = {}
    if transport == "TLS":
        listener.update({"certificate": "server.pem", "private-key": "server.key"})
        files.update({name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)})
        tls = ssl.create_default_context(cafile=str(identity[0]))
    if transport == "WebSocket":
        listener.update({"ws-path": "GET /socket", "xhttp-config": {"path": "/xhttp", "mode": "auto"}})
    base = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener]}

    def config(chain):
        return base | {"proxies": [{"name": chain, "type": "direct"}], "rules": [f"MATCH,{chain}"]}

    def open_carrier(stack):
        wire = stack.enter_context(trojan["connect"](inbound, tls))
        carrier = wire
        if transport == "WebSocket":
            websocket["upgrade"](wire, "/socket", framed=True)
            carrier = websocket["WebSocket"](wire)
        return carrier, wire.getsockname()[1]

    def open_single(stack, chain, message):
        carrier, source = open_carrier(stack)
        vless["handshake"](carrier, UUID, vless["TCP"], vless["address"](LOOPBACK, tcp))
        payload = vless["Reply"](carrier)
        vless["tcp_echo"](payload, message)
        reload["expect_chain"](control, source, tcp, chain, "shared")
        return payload, source

    with tempfile.TemporaryDirectory(prefix="mahoro-vless-mux-reload-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config("Before")), control, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config("Before"))})[0] == 204
        single, single_source = open_single(stack, "Before", b"single stream before reload")
        active = []
        for carrier in (mux_cool, sing_mux):
            wire, source = open_carrier(stack)
            echo = carrier(wire)
            echo(3, tcp, b"old child")
            reload["expect_chain"](control, source, tcp, "Before", "shared")
            active.append((carrier.__name__, source, echo))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config("After"))})[0] == 204
        vless["tcp_echo"](single, b"single held stream after reload")
        reload["expect_chain"](control, single_source, tcp, "Before", "shared")
        open_single(stack, "After", b"new single stream after reload")
        mismatches = []
        for name, source, echo in active:
            echo(3, None, b"continuing old child")
            reload["expect_chain"](control, source, tcp, "Before", "shared")
            echo(5, extra, b"new child on existing carrier")
            try:
                reload["expect_chain"](control, source, extra, "After", "shared")
            except AssertionError as error:
                mismatches.append((name, error.args[0]))
        assert not mismatches, (binary, transport, mismatches)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {transport} Mux.Cool and sing-mux reload kept held routes and updated new children", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        targets = []
        for _ in range(2):
            peer = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
            peer.tag = b"T"
            targets.append(stack.enter_context(serving(peer)))
        for selected in (args.original, args.build, args.front_door):
            if selected:
                for transport in ("cleartext", "TLS", "WebSocket"):
                    verify(str(Path(selected).resolve()), *targets, identity, transport)


if __name__ == "__main__":
    main()
