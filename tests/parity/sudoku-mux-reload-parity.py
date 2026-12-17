#!/usr/bin/env python3
"""Verify rule reloads affect new streams on an existing Sudoku mux carrier."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import time


sudoku = runpy.run_path(str(Path(__file__).with_name("sudoku-parity.py")))
(
    daemon, free_ports, proxy_client, read, request, serving, wait_for_carrier, carrier_ids, wait_for_listener,
) = (
    sudoku[name] for name in (
        "daemon", "free_ports", "proxy_client", "read", "request", "serving",
        "wait_for_carrier", "carrier_ids", "wait_for_listener",
    )
)
LOOPBACK = sudoku["LOOPBACK"]
GREETING = sudoku["GREETING"]


def wait_for_routed_tcp(mixed, tcp_port):
    deadline = time.monotonic() + 5
    while True:
        try:
            sudoku["connect_tcp"](mixed, tcp_port)
            return
        except (OSError, AssertionError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.025)


def exercise(listener_binary, original, tcp_port):
    client_ctl, client_mixed, relay_ctl, relay_mixed, hop_ctl, hop_mixed, relay_port = free_ports(7)
    relay = {
        "mixed-port": relay_mixed,
        "mode": "rule",
        "log-level": "warning",
        "rules": ["MATCH,DIRECT"],
        "listeners": [{
            "name": "sudoku-reload",
            "type": "sudoku",
            "port": relay_port,
            "listen": LOOPBACK,
            "key": sudoku["PUBLIC_KEY"],
            "disable-http-mask": True,
        }],
    }
    client = {
        "mixed-port": client_mixed,
        "mode": "rule",
        "log-level": "warning",
        "rules": ["MATCH,multiplexed"],
        "proxies": [
            {"name": "hop", "type": "socks5", "server": LOOPBACK, "port": hop_mixed},
            {
                "name": "multiplexed",
                "type": "sudoku",
                "server": LOOPBACK,
                "port": relay_port,
                "key": sudoku["MASTER_KEY"],
                "http-mask": False,
                "multiplex": "on",
                "dialer-proxy": "hop",
            },
        ],
    }
    hop = {"mixed-port": hop_mixed, "mode": "direct", "log-level": "warning"}
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-mux-reload-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        stack.enter_context(daemon(
            listener_binary, json.dumps(relay), relay_ctl, relay_mixed,
            env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
        ))
        wait_for_listener(relay_port)
        stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_mixed))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed))
        wait_for_routed_tcp(client_mixed, tcp_port)
        with proxy_client(client_mixed, tcp_port, "socks5") as held:
            assert read(held, len(GREETING)) == GREETING
            carrier = wait_for_carrier(client_ctl, relay_port)
            reject = relay | {"rules": ["MATCH,REJECT"]}
            assert request(relay_ctl, "PUT", "/configs?force=true", {"payload": json.dumps(reject)})[0] == 204
            held.sendall(b"keep established stream")
            assert read(held, len(b"keep established stream")) == b"keep established stream"

            with proxy_client(client_mixed, tcp_port, "socks5") as denied:
                assert denied.recv(1) == b"", "a new stream received data under a REJECT rule"
            assert carrier_ids(client_ctl, relay_port) == carrier

            assert request(relay_ctl, "PUT", "/configs?force=true", {"payload": json.dumps(relay)})[0] == 204
            sudoku["connect_tcp"](client_mixed, tcp_port)
            assert carrier_ids(client_ctl, relay_port) == carrier
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(listener_binary).name}: new mux streams use live rules on the same carrier", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), sudoku["tcp"]["Echo"])) as echo:
        exercise(original, original, echo)
        if not args.reference_only:
            for path in (args.build, args.front_door):
                if path:
                    exercise(str(Path(path).resolve()), original, echo)


if __name__ == "__main__":
    main()
