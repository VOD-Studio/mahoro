#!/usr/bin/env python3
"""Compare Linux UDP port sharing on top-level and named SOCKS and Mixed listeners."""

import argparse
import errno
from pathlib import Path
import runpy
import socket
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
fixtures = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = fixtures["LOOPBACK"]
daemon = fixtures["daemon"]
free_ports = fixtures["free_ports"]


def check_port(port, option):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        if option is not None:
            probe.setsockopt(socket.SOL_SOCKET, option, 1)
        probe.bind((LOOPBACK, port))


def exercise(binary, env):
    controller, mixed, socks, named_socks, named_mixed = free_ports(5)
    config = f"""mixed-port: {mixed}
socks-port: {socks}
log-level: warning
listeners:
  - {{name: LocalSocks, type: socks, listen: {LOOPBACK}, port: {named_socks}, udp: true}}
  - {{name: LocalMixed, type: mixed, listen: {LOOPBACK}, port: {named_mixed}, udp: true}}
rules: ["MATCH,DIRECT"]
"""
    with daemon(str(binary), config, controller, mixed, env=env):
        for kind, port in (
            ("mixed", mixed), ("socks", socks), ("named socks", named_socks), ("named mixed", named_mixed)
        ):
            deadline = time.monotonic() + 3
            while True:
                try:
                    check_port(port, None)
                except OSError as error:
                    assert error.errno == errno.EADDRINUSE, (kind, error)
                    break
                assert time.monotonic() < deadline, (kind, "UDP listener never bound")
                time.sleep(0.02)

            for option in (socket.SO_REUSEADDR, socket.SO_REUSEPORT):
                while True:
                    try:
                        check_port(port, option)
                    except OSError as error:
                        assert error.errno == errno.EADDRINUSE, (kind, option, error)
                    else:
                        break
                    assert time.monotonic() < deadline, (kind, option, "UDP socket does not allow sharing")
                    time.sleep(0.02)
    print(f"{binary}: SOCKS and Mixed UDP address and port reuse passed for all four listeners", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="mahoro-socks-udp-reuse-") as path:
        fallback = Path(path) / "fallback.jsonl"
        for binary in (args.original, args.build, args.front_door):
            if binary is not None:
                env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
                exercise(binary.resolve(), env)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


if __name__ == "__main__":
    main()
