#!/usr/bin/env python3
"""Exercise Hysteria 2 stream credit and window settings on a live HTTP/3 listener."""

import argparse
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
hysteria = runpy.run_path(str(CASES / "hysteria2-outbound-parity.py"))
daemon, free_ports, serving, local = (hysteria[key] for key in ("daemon", "free_ports", "serving", "LOOPBACK"))


def verify(binary, probe, echo, cert, key):
    snapshots = []
    for fields in ({}, {"initial-connection-receive-window": "0x700000", "initial-stream-receive-window": 123456,
                        "max-connection-receive-window": 16777216, "max-stream-receive-window": "0x800000",
                        "max-idle-time": "2000", "alpn": []}):
        ctl, mixed, port = free_ports(3)
        listener = {"type": "hysteria2", "name": "Streams", "listen": local, "port": port,
                    "certificate": "server.pem", "private-key": "server.key", "users": {"local": "sample"}, **fields}
        config = {"mixed-port": mixed, "mode": "direct", "listeners": [listener], "log-level": "warning"}
        files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
        with tempfile.TemporaryDirectory(prefix="mahoro-hysteria2-streams-") as work:
            fallback = Path(work, "fallback.log")
            with daemon(binary, json.dumps(config), ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
                result = subprocess.run([probe, f"{local}:{port}", cert, f"{local}:{echo}"],
                                        timeout=12, text=True, stdout=subprocess.PIPE)
                assert result.returncode == 0, (binary, result.stdout)
                params = [int(item) for item in result.stdout.split()]
                assert params[:3] == [1 << 60, 100, 30000], (binary, params)
                snapshots.append(params)
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: 1025 concurrent Hysteria 2 streams, 3 TCP echoes, default and custom QUIC parameters {snapshots}",
          flush=True)
    return snapshots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-hysteria2-probe-") as folder:
        probe = Path(folder, "probe")
        subprocess.run(["go", "build", "-mod=readonly", "-o", probe, CASES.parent / "fixtures/hysteria2-streams.go"],
                       cwd=CASES.parents[1] / "reference/mihomo", check=True)
        cert, key = hysteria["certificate"](folder)
        with serving(socketserver.ThreadingTCPServer((local, 0), hysteria["TcpEcho"])) as echo:
            expected = verify(str(Path(args.original).resolve(strict=True)), probe, echo, cert, key)
            for path in filter(None, (args.build, args.front_door)):
                actual = verify(str(Path(path).resolve(strict=True)), probe, echo, cert, key)
                assert actual == expected, (expected, actual)


if __name__ == "__main__":
    main()
