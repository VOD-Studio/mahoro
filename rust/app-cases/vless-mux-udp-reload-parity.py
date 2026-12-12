#!/usr/bin/env python3
"""Verify held and newly activated UDP associations on reloaded VLESS multiplexed connections."""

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
tcp = runpy.run_path(str(CASES / "vless-mux-reload-parity.py"))
LOOPBACK, UUID, daemon, free_ports, request, serving, vless, mux, sing, smux, trojan = (
    tcp[name] for name in (
        "LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving", "vless", "mux", "sing", "smux", "trojan",
    )
)
expect_chain = tcp["reload"]["expect_chain"]
websocket = tcp["websocket"]
shared = tcp["shared"]


def mux_cool(stream):
    vless["handshake"](stream, UUID, vless["MUX"])
    session = mux["Session"](vless["Reply"](stream))

    addresses = {}

    def open_stream(stream_id, dest):
        addresses[stream_id] = vless["address"](LOOPBACK, dest)
        session.send(stream_id, mux["NEW"], destination=bytes([mux["UDP"]]) + addresses[stream_id])

    def echo(stream_id, message):
        session.send(stream_id, mux["KEEP"], payload=message)
        return session.udp(stream_id, addresses[stream_id], b"U", message)

    return open_stream, echo


def sing_mux(stream):
    vless["handshake"](stream, UUID, vless["TCP"], vless["address"]("sp.mux.sing-box.arpa", 444))
    stream.sendall(b"\0\0")
    session = smux["Session"](vless["Reply"](stream))

    pending = set()

    def open_stream(stream_id, dest):
        sing["open_stream"](session, stream_id, 1, trojan["target"](LOOPBACK, dest))
        pending.add(stream_id)

    def echo(stream_id, message):
        session.send(smux["PSH"], stream_id, sing["udp_payload"](message))
        prefix = (b"\0" if stream_id in pending else b"") + struct.pack("!H", len(message) + 3) + b"U"
        pending.discard(stream_id)
        data = session.receive_data(stream_id, len(prefix) + 2 + len(message))
        assert data.startswith(prefix) and data.endswith(message), data
        return data[len(prefix):len(prefix) + 2]

    return open_stream, echo



def verify(binary, identity, transport, previous, delayed, fresh):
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

    with tempfile.TemporaryDirectory(prefix="mahoro-vless-mux-udp-reload-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config("Before")), control, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config("Before"))})[0] == 204
        active = []
        for carrier in (mux_cool, sing_mux):
            wire = stack.enter_context(trojan["connect"](inbound, tls))
            source = wire.getsockname()[1]
            if transport == "WebSocket":
                websocket["upgrade"](wire, "/socket", framed=True)
                wire = websocket["WebSocket"](wire)
            open_stream, echo = carrier(wire)
            open_stream(3, previous)
            echo_source = echo(3, b"old association")
            open_stream(5, delayed)
            # Wait for the older connection to process frames after the empty child was opened.
            assert echo(3, b"empty child opened") == echo_source
            expect_chain(control, source, previous, "Before", "shared")
            active.append((carrier.__name__, source, open_stream, echo, echo_source))
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config("After"))})[0] == 204
        mismatches = []
        for name, source, open_stream, echo, echo_source in active:
            assert echo(3, b"continuing old association") == echo_source
            expect_chain(control, source, previous, "Before", "shared")
            open_stream(7, fresh)
            for stream_id, dest, payload in ((5, delayed, b"first delayed packet"), (7, fresh, b"first fresh packet")):
                echo(stream_id, payload)
                try:
                    expect_chain(control, source, dest, "After", "shared")
                except AssertionError as error:
                    mismatches.append((name, stream_id, error.args[0]))
        assert not mismatches, (binary, transport, mismatches)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {transport} Mux.Cool and sing-mux preserved held UDP and routed fresh associations after reload",
          flush=True)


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
        for _ in range(3):
            peer = socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"])
            peer.tag = b"U"
            targets.append(stack.enter_context(serving(peer)))
        for selected in (args.original, args.build, args.front_door):
            if selected:
                for transport in ("cleartext", "TLS", "WebSocket"):
                    verify(str(Path(selected).resolve()), identity, transport, *targets)


if __name__ == "__main__":
    main()
