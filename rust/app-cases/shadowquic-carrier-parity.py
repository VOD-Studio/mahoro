#!/usr/bin/env python3
"""Compare the QUIC v1/v2 JLS carrier against pinned ShadowQUIC on loopback."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess


CASES = Path(__file__).resolve().parent
http = runpy.run_path(str(CASES / "proxy-http2-parity.py"))
daemon, serving, free_ports = (http["vmess"][name] for name in ("daemon", "serving", "free_ports"))
socks = http["socks"]
LOOPBACK = "127.0.0.1"
USER, PASSWORD = "loopback-user", "loopback-password"
MESSAGE = b"shadowquic roundtrip"


@contextmanager
def rust_listener(probe, version):
    with subprocess.Popen([probe, "listener", version], stdout=subprocess.PIPE, text=True) as process:
        try:
            assert select.select([process.stdout], [], [], 5)[0], "Rust listener is not ready"
            port = int(process.stdout.readline())
            yield port
            assert process.wait(timeout=5) == 0, version
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)


def verify(probe, original, version, echo):
    ctl, mixed, port = free_ports(3)
    inbound = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
               "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
               "listeners": [{"name": "Jls", "type": "shadowquic", "listen": LOOPBACK,
                              "port": port, "quic-versions": [version],
                              "users": [{"username": USER, "password": PASSWORD}],
                              "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}]}
    with daemon(original, json.dumps(inbound), ctl, mixed):
        command = [probe, "client", version, f"{LOOPBACK}:{port}", str(echo)]
        subprocess.run([*command, PASSWORD], check=True, timeout=6)
        wrong = subprocess.run([*command, "wrong-password"], capture_output=True, timeout=6)
        assert wrong.returncode == 1 and b"Elapsed" in wrong.stderr, wrong
    print(f"{version}: Rust -> mihomo authenticated CONNECT and rejected bad credentials", flush=True)

    with rust_listener(probe, version) as port:
        ctl, mixed = free_ports(2)
        outbound = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "rules": ["MATCH,Local"],
                    "proxies": [{"type": "shadowquic", "name": "Local", "server": LOOPBACK, "port": port,
                                 "sni": "localhost", "quic-versions": [version], "username": USER,
                                 "password": PASSWORD}]}
        with daemon(original, json.dumps(outbound), ctl, mixed):
            with socket.create_connection((LOOPBACK, mixed), timeout=5) as stream:
                stream.sendall(b"\x05\x01\x00")
                assert socks["read"](stream, 2) == b"\x05\x00"
                stream.sendall(b"\x05\x01\x00" + socks["target"](LOOPBACK, 8080))
                assert socks["read"](stream, 10).startswith(b"\x05\x00")
                stream.sendall(MESSAGE)
                assert socks["read"](stream, len(MESSAGE)) == MESSAGE
                assert stream.recv(1) == b""
    print(f"{version}: mihomo -> Rust authenticated CONNECT after Retry", flush=True)

    with rust_listener(probe, version) as port:
        subprocess.run([probe, "client", version, f"{LOOPBACK}:{port}", "8080", PASSWORD],
                       check=True, timeout=6)
    print(f"{version}: Rust -> Rust authenticated CONNECT after Retry", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--probe", default="target/quinn-proto-jls/debug/mahoro-shadowquic-carrier-probe")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    probe = str(Path(args.probe).resolve())
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), http["shared"]["TcpEcho"])) as echo:
        for version in ("v1", "v2"):
            verify(probe, original, version, echo)


if __name__ == "__main__":
    main()
