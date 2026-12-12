#!/usr/bin/env python3
"""Check authenticated ShadowQUIC reuse across the negotiated idle timeout."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import time

CASES = Path(__file__).resolve().parent
wire = runpy.run_path(str(CASES / "shadowquic-outbound-parity.py"))
tunnel, exchange_tcp, daemon, free_ports, socks, request = (
    wire[name] for name in ("tunnel", "exchange_tcp", "daemon", "free_ports", "socks", "request")
)
LOOPBACK, USER, PASSWORD = (wire[name] for name in ("LOOPBACK", "USER", "PASSWORD"))

def routes(control, target):
    connections = wire["snapshot"](control)["connections"] or []
    return {row["id"]: row["metadata"]["sourcePort"] for row in connections
            if row["metadata"]["destinationPort"] == str(target)}


def pair(binary, original, version, *, before, short_idle):
    # The TCP sink echoes bytes inside the existing Go listener. It emits no background data.
    carrier = wire["carrier"]
    with ExitStack() as services:
        target = services.enter_context(carrier["serving"](socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), carrier["http"]["shared"]["TcpEcho"])))
        server_ctl, server_mixed, relay = free_ports(3)
        idle_ms = 1400 if short_idle else 5200
        listener = {"mixed-port": server_mixed, "mode": "rule", "log-level": "warning",
                    "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
                    "listeners": [{"name": "Relay", "type": "shadowquic", "listen": LOOPBACK,
                                   "port": relay, "quic-versions": [version], "max-idle-time": idle_ms,
                                   "users": [{"username": USER, "password": PASSWORD}],
                                   "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}]}
        services.enter_context(daemon(original, json.dumps(listener), server_ctl, server_mixed))
        assert request(server_ctl, "PUT", "/configs", {"payload": json.dumps(listener)})[0] == 204
        addresses = socks["target"](LOOPBACK, target)
        profiles = ((15_000, short_idle),) if before else ((0, False), (500, True), (15_000, not short_idle))
        for interval, survives in profiles:
            ctl, mixed = free_ports(2)
            node = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": relay,
                    "quic-versions": [version], "username": USER, "password": PASSWORD,
                    "sni": "localhost", "keep-alive-interval": interval}
            config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                      "rules": ["MATCH,Peer"], "proxies": [node]}
            with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-keepalive-") as directory:
                log = Path(directory, "fallback.log")
                with daemon(binary, json.dumps(config), ctl, mixed,
                            env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
                    assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                    existing = routes(server_ctl, target)
                    with tunnel(mixed, addresses) as held:
                        exchange_tcp(held, b"before negotiated idle")
                        opened = routes(server_ctl, target)
                        ports = [port for key, port in opened.items() if key not in existing]
                        assert len(ports) == 1, opened
                        time.sleep(2.0 if short_idle else 7.4)
                        if survives:
                            exchange_tcp(held, b"continued on the held stream")
                            with tunnel(mixed, addresses) as subsequent:
                                exchange_tcp(subsequent, b"new stream without changing the profile")
                                updated = routes(server_ctl, target)
                                new_ports = [port for key, port in updated.items() if key not in opened]
                                assert new_ports == ports, (interval, new_ports, ports)
                        else:
                            held.settimeout(6 if short_idle else 1)
                            try:
                                held.sendall(b"past the negotiated idle deadline")
                                assert held.recv(1) == b""
                            except (ConnectionResetError, BrokenPipeError):
                                pass
                            except TimeoutError:
                                if short_idle:
                                    raise
                assert not log.exists() or not log.read_bytes(), log
    if before:
        behavior = "affected keepalive kept the held stream" if short_idle else "unclamped keepalive lost the held stream"
    else:
        behavior = ("1.4s peer idle expiry and 500ms keepalive passed" if short_idle else
                    "disabled expiry, short and capped keepalive passed")
    print(f"{binary} {version}: {behavior}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--before", default="", help="optional affected native binary")
    parser.add_argument("--short-idle", action="store_true", help="test the peer timeout below the JLS floor")
    parser.add_argument("--skip-original-client", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve(strict=True))
    candidates = tuple(str(Path(path).resolve(strict=True))
                       for path in (args.build, args.front_door) if path)
    binaries = candidates if args.skip_original_client else (original, *candidates)
    plans = [(binary, False) for binary in binaries]
    if args.before:
        plans.append((str(Path(args.before).resolve(strict=True)), True))
    with ThreadPoolExecutor(max_workers=6) as pool:
        tests = [pool.submit(pair, binary, original, version, before=before, short_idle=args.short_idle)
                 for binary, before in plans for version in ("v1", "v2")]
        for test in tests:
            test.result()


if __name__ == "__main__":
    main()
