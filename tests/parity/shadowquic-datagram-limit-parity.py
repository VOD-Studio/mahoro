#!/usr/bin/env python3
"""Compare signed ShadowQUIC DATAGRAM limits and reliable UDP on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile

wire = runpy.run_path(str(Path(__file__).with_name("shadowquic-outbound-parity.py")))
daemon, free_ports, request, serving, exchange_tcp, socks, tunnel = (
    wire[name] for name in ("daemon", "free_ports", "request", "serving", "exchange_tcp", "socks", "tunnel")
)
LOOPBACK, USER, PASSWORD = (wire[name] for name in ("LOOPBACK", "USER", "PASSWORD"))


def expect_no_datagram(sock):
    try:
        data, source = sock.recvfrom(65535)
    except TimeoutError:
        return
    raise AssertionError(f"unexpected datagram {data!r} from {source}")


def verify(binary, original, version, tcp, echo, *, listener_limit, reliable):
    server_binary, client_binary = (binary, original) if listener_limit else (original, binary)
    server_ctl, server_mixed, relay = free_ports(3)
    client_ctl, client_mixed = free_ports(2)
    listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": relay,
                "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}
    node = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": relay,
            "quic-versions": [version], "sni": "localhost", "username": USER,
            "password": PASSWORD, "udp-over-stream": reliable}
    limited = listener if listener_limit else node
    limited["max-datagram-frame-size"] = -1 if reliable else "-1"
    server = json.dumps({"mixed-port": server_mixed, "mode": "rule", "log-level": "warning",
                         "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"], "listeners": [listener]})
    client = json.dumps({"mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
                         "rules": ["MATCH,Peer"], "proxies": [node]})
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-datagram-limit-") as directory, ExitStack() as flows:
        for label, entry, config, ctl, mixed in (
            ("server", server_binary, server, server_ctl, server_mixed),
            ("client", client_binary, client, client_ctl, client_mixed),
        ):
            fallback = Path(directory, label)
            flows.enter_context(daemon(entry, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        with tunnel(client_mixed, socks["target"](LOOPBACK, tcp)) as stream:
            exchange_tcp(stream, b"authenticated TCP before UDP")
            sender = socks["start_client"](flows, seconds=2)
            if reliable:
                assert socks["exchange"](sender, client_mixed, socks["target"](LOOPBACK, echo), b"reliable UDP")
            else:
                sink = flows.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sink.bind((LOOPBACK, 0))
                target = socks["target"](LOOPBACK, sink.getsockname()[1])
                payload = b"one ordinary UDP packet"
                sender.sendto(b"\0\0\0" + target + payload, (LOOPBACK, client_mixed))
                if listener_limit:
                    sink.settimeout(0.35)
                    expect_no_datagram(sink)
                else:
                    sink.settimeout(2)
                    received, source = sink.recvfrom(65535)
                    assert received == payload, received
                    sink.sendto(received, source)
                sender.settimeout(0.35)
                expect_no_datagram(sender)
            exchange_tcp(stream, b"authenticated TCP after UDP")
        for fallback in Path(directory).iterdir():
            assert not fallback.read_bytes(), fallback
    endpoint = "listener" if listener_limit else "outbound"
    result = "reliable UDP round trip" if reliable else ("DATAGRAM disabled inbound" if listener_limit else "DATAGRAM send only")
    print(f"{binary}: {version} {endpoint} signed limit, {result}, TCP held", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    original = str(Path(args.original).resolve(strict=True))
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), wire["carrier"]["http"]["shared"]["TcpEcho"])) as tcp:
        with serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])) as udp:
            for binary in binaries:
                for version in ("v1", "v2"):
                    for listener_limit in (False, True):
                        for reliable in (False, True):
                            verify(binary, original, version, tcp, udp, listener_limit=listener_limit, reliable=reliable)


if __name__ == "__main__":
    main()
