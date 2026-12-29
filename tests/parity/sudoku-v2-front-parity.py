#!/usr/bin/env python3
"""Check Sudoku v2 native QUIC through a named SOCKS5 front against mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess


sudoku = runpy.run_path(str(Path(__file__).with_name("sudoku-parity.py")))
LOOPBACK, tcp, udp = (sudoku[name] for name in ("LOOPBACK", "tcp", "udp"))
daemon, free_ports, serving, snapshot = (sudoku[name] for name in ("daemon", "free_ports", "serving", "snapshot"))


def generate(original, name):
    output = subprocess.check_output([original, "generate", name], text=True)
    return [line.split(": ", 1)[1] for line in output.splitlines()[:2]]


def exercise(binary, original, tcp_port, udp_ports):
    server_key, public_key = generate(original, "sudoku-v2-keypair")
    user_key, credential = generate(original, "sudoku-v2-user")
    ctl, mixed, front_ctl, front, relay_ctl, relay, on, force = free_ports(8)
    modes = {"on": on, "force": force}
    listener = json.dumps({
        "mixed-port": relay, "mode": "direct", "log-level": "warning",
        "listeners": [
            {"name": mode, "type": "sudoku", "listen": LOOPBACK, "port": port,
             "key": server_key, "users": [{"key": credential}]}
            for mode, port in modes.items()
        ],
    })
    hop = json.dumps({"mixed-port": front, "mode": "direct", "log-level": "warning"})
    client = json.dumps({
        "mixed-port": mixed, "log-level": "warning",
        "proxies": [
            {"name": "front", "type": "socks5", "server": LOOPBACK, "port": front, "udp": True},
            *({"name": mode, "type": "sudoku", "server": LOOPBACK, "port": port,
               "udp-mode": mode, "key": user_key, "server-key": public_key, "dialer-proxy": "front"}
              for mode, port in modes.items()),
        ],
        "proxy-groups": [{"name": "Choose", "type": "select", "proxies": list(modes)}],
        "rules": ["MATCH,Choose"],
    })
    with (
        daemon(original, listener, relay_ctl, relay),
        daemon(original, hop, front_ctl, front),
        daemon(binary, client, ctl, mixed),
    ):
        for mode, port in modes.items():
            sudoku["wait_for_listener"](port)
            assert sudoku["request"](ctl, "PUT", "/proxies/Choose", {"name": mode})[0] == 204
            if mode == "force":
                sudoku["connect_tcp"](mixed, tcp_port, b"native", half_close=False)
            with ExitStack() as sockets:
                source = udp["start_client"](sockets, seconds=5)
                for index, target in enumerate(udp_ports):
                    udp["exchange"](source, mixed, udp["target"](LOOPBACK, target), bytes([index]) * 1700)
            carriers = [
                row for row in snapshot(front_ctl)["connections"] or []
                if row["metadata"]["network"] == "udp" and row["metadata"]["destinationPort"] == str(port)
            ]
            assert len(carriers) == 1, f"udp-mode {mode}: expected one native carrier through front, saw {len(carriers)}"
            assert carriers[0]["upload"] > 0 and carriers[0]["download"] > 0
            print(f"{Path(binary).name}: Sudoku v2 {mode} through SOCKS5 front passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as resources:
        tcp_port = resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
        udp_ports = [resources.enter_context(serving(sudoku["UdpEndpoint"]((LOOPBACK, 0), udp["Echo"]))) for _ in range(2)]
        exercise(original, original, tcp_port, udp_ports)
        exercise(str(Path(args.build).resolve()), original, tcp_port, udp_ports)


if __name__ == "__main__":
    main()
