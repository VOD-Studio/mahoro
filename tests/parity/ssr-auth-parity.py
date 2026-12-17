#!/usr/bin/env python3
"""Exercise SSR authentication and obfuscation against a peer built from pinned mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOOPBACK, daemon, free_ports, proxy_client = (
    controller[name] for name in ("LOOPBACK", "daemon", "free_ports", "proxy_client")
)
TARGET = 19375
PASSWORD = "ssr fixture"
METHODS = ("aes-128-cfb", "aes-256-ctr", "chacha20-ietf", "none")
PROTOCOLS = ("auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b")
PARAMS = ("4294967295:a user secret whose length exceeds a stream key:ignored", "", "invalid:user", "7:")
PAYLOAD = bytes(range(256)) * 139
CHAIN_FRAME_SIZES = (1, 400, 401, 900, 901, 1300, 1301, 1439, 1440, 1441, 2800, 2801)
COVER_CASES = (
    ("none", "origin", "", ""),
    ("aes-256-ctr", "origin", "", "cover.test"),
    ("aes-128-cfb", "auth_chain_b", PARAMS[0], ""),
    ("none", "auth_sha1_v4", "", "cover.test,alternate.test#X-Test: first\\nX-Second: next\nX-Third: last"),
    ("chacha20-ietf", "auth_aes128_md5", PARAMS[2], "cover.test#"),
)
TICKET_CASES = (
    ("none", "origin", "", ""),
    ("aes-256-ctr", "origin", "", "cover.test"),
    ("aes-128-cfb", "auth_chain_b", PARAMS[0], "cover.test,alternate.test"),
    ("none", "auth_chain_a", PARAMS[3], "cover.test,ignored7"),
    ("none", "auth_sha1_v4", "", "cover.test"),
    ("chacha20-ietf", "auth_aes128_md5", PARAMS[2], ""),
)


def verify(binary, peer, method, protocol, param, directory, cover="", cover_param=""):
    ctl, mixed = free_ports(2)
    server_method = "dummy" if method == "none" else method
    with subprocess.Popen(
        [peer, server_method, PASSWORD, f"{LOOPBACK}:{TARGET}", protocol, param, cover, cover_param],
        stdout=subprocess.PIPE, text=True,
    ) as server:
        try:
            port = int(server.stdout.readline())
            node = {
                "name": "SSR", "type": "ssr", "server": LOOPBACK, "port": port,
                "cipher": method, "password": PASSWORD, "protocol": protocol, "protocol-param": param,
                "obfs": cover or "plain", "obfs-param": cover_param, "udp": True,
            }
            config = {"mixed-port": mixed, "log-level": "warning",
                      "proxies": [node], "rules": ["MATCH,SSR"]}
            log = Path(directory, "fallback.log")
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(log)}
            with daemon(binary, json.dumps(config), ctl, mixed, env=env), ExitStack() as stack:
                ids = []
                for _ in range(2):
                    stream = stack.enter_context(proxy_client(mixed, TARGET, "socks5"))
                    if protocol != "origin":
                        stamp, client_id, sequence = struct.unpack("<I4sI", socks["read"](stream, 12))
                        assert abs(time.time() - stamp) < 10, stamp
                        ids.append((client_id, sequence))
                    if protocol.startswith("auth_chain"):
                        for size in CHAIN_FRAME_SIZES:
                            stream.sendall(PAYLOAD[:size])
                            assert socks["read"](stream, size) == PAYLOAD[:size], size
                    payload = PAYLOAD * 4 if cover == "random_head" or cover.startswith("tls1.2_ticket_") else PAYLOAD
                    stream.sendall(payload)
                    assert socks["read"](stream, len(payload)) == payload
                    stream.shutdown(socket.SHUT_WR)
                    assert stream.recv(1) == b""
                if ids:
                    assert ids[0][0] == ids[1][0] and ids[0][1] + 1 == ids[1][1], ids

                udp = socks["start_client"](stack)
                address = socks["target"](LOOPBACK, TARGET)
                for payload in (b"udp payload", b"", PAYLOAD[:1200]):
                    packet = b"\0\0\0" + address + payload
                    udp.sendto(packet, (LOOPBACK, mixed))
                    assert udp.recvfrom(65535) == (packet, (LOOPBACK, mixed))
            assert not log.exists() or not log.read_bytes(), log
        finally:
            server.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--protocol", choices=PROTOCOLS)
    group.add_argument("--http", action="store_true", help="check SSR HTTP cover against the peer")
    group.add_argument("--random-head", action="store_true", help="check the Random Head exchange")
    group.add_argument("--tls-ticket", action="store_true", help="check both TLS ticket aliases")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-ssr-auth-") as directory:
        peer = str(Path(directory, "peer"))
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", peer, CASES.parent / "fixtures/ssr-auth-peer.go",
             CASES.parent / "fixtures/ssr-chain-peer.go", CASES.parent / "fixtures/ssr-http-peer.go",
             CASES.parent / "fixtures/ssr-ticket-peer.go"],
            cwd=CASES.parents[1] / "reference/mihomo", check=True,
        )
        binaries = [binary for binary in (args.original, args.build, args.front_door) if binary]
        for binary in binaries:
            if args.http or args.random_head or args.tls_ticket:
                if args.tls_ticket:
                    covers = ("tls1.2_ticket_auth", "tls1.2_ticket_fastauth")
                else:
                    covers = ("http_simple", "http_post") if args.http else ("random_head",)
                cases = TICKET_CASES if args.tls_ticket else COVER_CASES
                for cover in covers:
                    for method, protocol, param, cover_param in cases:
                        verify(binary, peer, method, protocol, param, directory, cover, cover_param)
                    print(f"{binary}: SSR {cover} {len(cases)}/{len(cases)}")
                continue
            for protocol in (args.protocol,) if args.protocol else PROTOCOLS:
                params = PARAMS if protocol != "auth_sha1_v4" else ("",) * len(METHODS)
                for method, param in zip(METHODS, params, strict=True):
                    verify(binary, peer, method, protocol, param, directory)
                print(f"{binary}: SSR {protocol} {len(METHODS)}/{len(METHODS)}")


if __name__ == "__main__":
    main()
