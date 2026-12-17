#!/usr/bin/env python3
"""Verify retirement of idle TrustTunnel HTTP/2 client carriers on Linux."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import subprocess
import tempfile
import time


cases = runpy.run_path(str(Path(__file__).with_name("trusttunnel-outbound-parity.py")))
daemon, free_ports, socks_tcp, read = (cases[key] for key in ("daemon", "free_ports", "socks_tcp", "read"))
LOCAL, SERVER = cases["LOOPBACK"], cases["SERVER_NAME"]


def established(client, server):
    local = f"0100007F:{client:04X}"
    remote = f"0100007F:{server:04X}"
    with Path("/proc/net/tcp").open() as table:
        next(table)
        return any(row.split()[1:4] == [local, remote, "01"] for row in table)


def dial(stack, mixed, marker, target=14000):
    stream = stack.enter_context(socks_tcp(mixed, LOCAL, target))
    stream.settimeout(3)
    peer = int(read(stream, 5))
    stream.sendall(marker)
    assert read(stream, len(marker)) == marker
    return stream, peer


def wait_for_route(mixed):
    deadline = time.monotonic() + 4
    while True:
        try:
            with ExitStack() as probe:
                dial(probe, mixed, b"ready")
                return
        except (AssertionError, OSError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.025)


def exercise(binary, peer_port, certificate):
    ctl, mixed = free_ports(2)
    proxy = {"type": "trusttunnel", "server": LOCAL, "port": peer_port,
             "sni": SERVER, "username": cases["USER"], "password": cases["PASSWORD"]}
    config = {
        "mixed-port": mixed, "log-level": "warning",
        "tls": {"custom-certifactes": [certificate.read_text()]},
        "proxies": [proxy | {"name": name} for name in ["Tunnel", "Held"]],
        "rules": ["DST-PORT,14001,Held", "MATCH,Tunnel"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-idle-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), ctl, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}), ExitStack() as held_session:
            wait_for_route(mixed)
            with ExitStack() as initial:
                _, before = dial(initial, mixed, b"will be reused", 14001)
            held, held_port = dial(held_session, mixed, b"renewed carrier", 14001)
            assert held_port == before, (binary, before, held_port)
            with ExitStack() as session:
                active, first = dial(session, mixed, b"first stream")
                with ExitStack() as sibling:
                    _, same = dial(sibling, mixed, b"second stream")
                    assert same == first and established(first, peer_port), (binary, same, first)
                # Closing the second stream leaves the carrier available to the first.
                active.sendall(b"still active")
                assert read(active, len(b"still active")) == b"still active"
            idle_at = time.monotonic()

            while established(first, peer_port) and time.monotonic() - idle_at < 37:
                time.sleep(0.1)
            elapsed = time.monotonic() - idle_at
            assert not established(first, peer_port) and 27 < elapsed < 37, (binary, first, elapsed)
            assert established(held_port, peer_port), (binary, held_port)
            held.sendall(b"still leased")
            assert read(held, len(b"still leased")) == b"still leased"
            with ExitStack() as session:
                _, replacement = dial(session, mixed, b"new carrier")
                assert replacement != first and established(replacement, peer_port), (
                    binary, first, replacement,
                )
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: carrier reuse, idle retirement at {elapsed:.2f}s, active lease, and replacement passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, help="built fixtures/trusttunnel-idle-peer.go")
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    binaries = [str(Path(binary).resolve()) for binary in (args.original, args.build, args.front_door) if binary]
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-idle-cert-") as directory:
        cert, key, _ = cases["vision"]["make_cert"](directory, "server", cn=SERVER, san=f"DNS:{SERVER}")
        with subprocess.Popen([str(Path(args.peer).resolve()), str(cert), str(key)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as peer:
            try:
                assert select.select([peer.stdout], [], [], 3)[0], "HTTP/2 peer failed to start"
                port = int(peer.stdout.readline())
                with ThreadPoolExecutor(max_workers=len(binaries)) as executor:
                    workers = [executor.submit(exercise, binary, port, cert) for binary in binaries]
                    for worker in workers:
                        worker.result()
            finally:
                peer.stdin.close()
                peer.wait(timeout=5)


if __name__ == "__main__":
    main()
