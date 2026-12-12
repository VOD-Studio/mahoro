#!/usr/bin/env python3
"""Verify the lifecycle of outbound TrustTunnel health checks on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
from queue import Empty, Queue
import runpy
import select
import subprocess
import tempfile
from threading import Thread
import time


idle = runpy.run_path(str(Path(__file__).with_name("trusttunnel-idle-parity.py")))
cases = idle["cases"]
daemon, free_ports, dial = (idle[key] for key in ("daemon", "free_ports", "dial"))
LOCAL, SERVER = idle["LOCAL"], idle["SERVER"]


def record(stream, events):
    for line in stream:
        events.put((time.monotonic(), line.strip().split()))


def expect_quiet(events, duration):
    try:
        event = events.get(timeout=duration)
    except Empty:
        return
    raise AssertionError(("unexpected health event", event))


def next_probe(events, started):
    at, fields = events.get(timeout=max(0, started + 10 - time.monotonic()))
    assert len(fields) == 3 and fields[0] == "check", fields
    assert 6.5 <= at - started <= 10, (at - started, fields)
    return int(fields[1]), int(fields[2])


def expect_probes(events, connection_ports, attempt, started):
    seen = {next_probe(events, started) for _ in connection_ports}
    assert seen == {(port, attempt) for port in connection_ports}, seen


def run(binary, protocol, peer_binary, certificate, key, verify_retirement):
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-health-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        peer = stack.enter_context(subprocess.Popen(
            [peer_binary, str(certificate), str(key), protocol],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ))
        stack.callback(peer.stdin.close)
        assert select.select([peer.stdout], [], [], 4)[0], (protocol, "peer failed to start")
        port = int(peer.stdout.readline())
        events = Queue()
        Thread(target=record, args=(peer.stdout, events), daemon=True).start()
        ctl, mixed = free_ports(2)
        proxy = {
            "type": "trusttunnel", "server": LOCAL, "port": port, "sni": SERVER,
            "username": cases["USER"], "password": cases["PASSWORD"], "quic": protocol == "h3",
            "max-connections": 2, "min-streams": 2,
        }
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "tls": {"custom-certifactes": [certificate.read_text()]},
            "proxies": [
                proxy | {"name": "Active", "health-check": True},
                proxy | {"name": "Passive", "health-check": False},
            ],
            "rules": ["DST-PORT,14001,Passive", "MATCH,Active"],
        }
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env={
            "RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SSL_CERT_FILE": str(certificate),
        }))
        deadline = time.monotonic() + 5
        while True:
            try:
                with ExitStack() as ready:
                    dial(ready, mixed, b"healthy without probes", 14001)
                break
            except (AssertionError, OSError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        # Configured ports do not become probe targets until first used, and health-check:false stays quiet.
        expect_quiet(events, 7.3)
        with ExitStack() as requests:
            active, first = dial(requests, mixed, b"first active stream")
            time.sleep(2.4)
            _, reused = dial(requests, mixed, b"reset health timer")
            _, second = dial(requests, mixed, b"second carrier")
            rebased = time.monotonic()
            assert first == reused and first != second, (first, reused, second)
            expect_probes(events, {first, second}, 1, rebased)
            finished = time.monotonic()
            expect_probes(events, {first, second}, 2, finished)
            second_round = time.monotonic()
            active.sendall(b"still live")
            assert idle["read"](active, len(b"still live")) == b"still live"
        peer.stdin.write(f"{first}\n")
        peer.stdin.flush()
        third_round = dict(next_probe(events, second_round) for _ in range(2))
        assert third_round.pop(second) == 3, third_round
        replacement, = third_round
        assert replacement != first and third_round[replacement] == 1, third_round
        time.sleep(0.1)
        status = cases["request"](ctl, "PUT", "/configs?force=true", {
            "payload": json.dumps({"mode": "direct", "mixed-port": mixed}),
        })[0]
        assert status == 204, status
        if verify_retirement:
            expect_quiet(events, 7.3)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    retirement = ", and retirement on reload" if verify_retirement else ""
    print(f"{binary}: {protocol} lazy, reset, per-carrier, unsuccessful response, redial{retirement} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, help="built fixtures/trusttunnel-health-peer.go")
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    binaries = [str(Path(binary).resolve()) for binary in (args.original, args.build, args.front_door) if binary]
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-health-cert-") as directory:
        cert, key, _ = cases["vision"]["make_cert"](directory, "server", cn=SERVER, san=f"DNS:{SERVER}")
        with ThreadPoolExecutor(max_workers=2 * len(binaries)) as executor:
            tasks = [
                executor.submit(run, binary, protocol, str(Path(args.peer).resolve()), cert, key, index > 0)
                for index, binary in enumerate(binaries) for protocol in ("h2", "h3")
            ]
            for task in tasks:
                task.result()


if __name__ == "__main__":
    main()
