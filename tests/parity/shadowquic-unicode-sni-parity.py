#!/usr/bin/env python3
"""Check ShadowQUIC wire names and JLS upstream selection on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socketserver
import tempfile


wire = runpy.run_path(str(Path(__file__).with_name("shadowquic-outbound-parity.py")))
daemon, free_ports, request, serving, exchange_tcp, socks, tunnel = (
    wire[name] for name in ("daemon", "free_ports", "request", "serving", "exchange_tcp", "socks", "tunnel")
)
LOOPBACK, USER, PASSWORD = (wire[name] for name in ("LOOPBACK", "USER", "PASSWORD"))

UNICODE = "例子.测试"
ASCII = "xn--fsqu00a.xn--0zwm56d"
# None asks the listener to infer the name from the upstream address.
NAMES = (
    (UNICODE, UNICODE),
    (ASCII, ASCII),
    ("Bücher.example.", "Bücher.example"),
    (UNICODE, ASCII),
    (ASCII, UNICODE),
    ("Bücher.example", "bücher.example"),
    ("Bu\u0308cher.example", "Bücher.example"),
    (UNICODE, None),
    (ASCII, None),
)


def verify(client, server, version, sent, expected, tcp):
    with tempfile.TemporaryDirectory(prefix="shadowquic-utf8-") as directory, ExitStack() as stack:
        cover, target, sender = (socks["start_client"](stack) for _ in range(3))
        cover_port = cover.getsockname()[1]
        ctl, mixed, relay = free_ports(3)
        upstream = ({"addr": f"{UNICODE}:{cover_port}"} if expected is None else
                    {"addr": f"{LOOPBACK}:{cover_port}", "sni": expected})
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": relay,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "jls-upstream": upstream}
        proxy = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": relay,
                 "quic-versions": [version], "sni": sent, "username": USER, "password": PASSWORD}

        def start(label, binary, control, port, config):
            body = json.dumps({"mixed-port": port, "mode": "rule", "log-level": "warning", **config})
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(Path(directory, label))}
            stack.enter_context(daemon(binary, body, control, port, env=env))
            assert request(control, "PUT", "/configs", {"payload": body})[0] == 204

        start("server", server, ctl, mixed, {
            "listeners": [listener], "hosts": {UNICODE: LOOPBACK},
            "rules": [f"IN-USER,{USER},DIRECT", f"DST-PORT,{cover_port},DIRECT", "MATCH,REJECT"],
        })
        client_ctl, client_mixed = free_ports(2)
        start("client", client, client_ctl, client_mixed, {"proxies": [proxy], "rules": ["MATCH,Peer"]})

        # A mismatched name must deliver the original QUIC Initial to the JLS upstream.
        # A timeout or a local rejection is not a successful mismatch test.
        dst = socks["target"](LOOPBACK, target.getsockname()[1])
        packet = b"\0\0\0" + dst + b"ShadowQUIC UTF-8"
        sender.sendto(packet, (LOOPBACK, client_mixed))
        ready, _, _ = select.select([target, cover], [], [], 4)
        matches = sent.rstrip(".") == (UNICODE if expected is None else expected)
        assert ready == [target if matches else cover], (client, server, version, sent, expected, ready)
        if matches:
            data, peer = target.recvfrom(65535)
            assert data == b"ShadowQUIC UTF-8", data
            target.sendto(data, peer)
            assert sender.recvfrom(65535)[0] == packet
            with tunnel(client_mixed, socks["target"](LOOPBACK, tcp)) as stream:
                exchange_tcp(stream, b"authenticated TCP")
        else:
            initial, _ = cover.recvfrom(65535)
            assert len(initial) >= 1200 and int.from_bytes(initial[1:5], "big") == {
                "v1": 1, "v2": 0x6B3343CF,
            }[version], initial[:5]
        for log in Path(directory).iterdir():
            assert not log.read_bytes(), log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    original = Path(args.original).resolve(strict=True)
    binaries = [Path(path).resolve(strict=True) for path in (args.original, args.build, args.front_door) if path]
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), wire["carrier"]["http"]["shared"]["TcpEcho"])) as tcp:
        for client in binaries:
            for server in binaries:
                for version in ("v1", "v2"):
                    for sent, expected in NAMES:
                        verify(client, server, version, sent, expected, tcp)
                    print(f"{client} -> {server}: {version} passed {len(NAMES)} SNI cases", flush=True)


if __name__ == "__main__":
    main()
