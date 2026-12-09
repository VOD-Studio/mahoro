#!/usr/bin/env python3
"""Exercise SSR auth_sha1_v4 against a local peer built from pinned mihomo."""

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
PAYLOAD = bytes(range(256)) * 139


def verify(binary, peer, method, directory):
    ctl, mixed = free_ports(2)
    server_method = "dummy" if method == "none" else method
    with subprocess.Popen(
        [peer, server_method, PASSWORD, f"{LOOPBACK}:{TARGET}"], stdout=subprocess.PIPE, text=True,
    ) as server:
        try:
            port = int(server.stdout.readline())
            node = {
                "name": "SSR", "type": "ssr", "server": LOOPBACK, "port": port,
                "cipher": method, "password": PASSWORD, "protocol": "auth_sha1_v4",
                "obfs": "plain", "udp": True,
            }
            config = {"mixed-port": mixed, "log-level": "warning",
                      "proxies": [node], "rules": ["MATCH,SSR"]}
            log = Path(directory, "fallback.log")
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(log)}
            with daemon(binary, json.dumps(config), ctl, mixed, env=env), ExitStack() as stack:
                ids = []
                for _ in range(2):
                    stream = stack.enter_context(proxy_client(mixed, TARGET, "socks5"))
                    stamp, client_id, sequence = struct.unpack("<I4sI", socks["read"](stream, 12))
                    assert abs(time.time() - stamp) < 10, stamp
                    ids.append((client_id, sequence))
                    stream.sendall(PAYLOAD)
                    assert socks["read"](stream, len(PAYLOAD)) == PAYLOAD
                    stream.shutdown(socket.SHUT_WR)
                    assert stream.recv(1) == b""
                assert ids[0][0] == ids[1][0] and ids[0][1] + 1 == ids[1][1], ids

                udp = socks["start_client"](stack)
                address = socks["target"](LOOPBACK, TARGET)
                for payload in (b"udp payload", b""):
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
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-ssr-sha1-") as directory:
        peer = str(Path(directory, "peer"))
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", peer, CASES / "fixtures/ssr-auth-sha1-v4-peer.go"],
            cwd=CASES.parents[1] / "reference/mihomo", check=True,
        )
        binaries = [binary for binary in (args.original, args.build, args.front_door) if binary]
        for binary in binaries:
            for method in METHODS:
                verify(binary, peer, method, directory)
            print(f"{binary}: SSR auth_sha1_v4 {len(METHODS)}/{len(METHODS)}")


if __name__ == "__main__":
    main()
