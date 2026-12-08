#!/usr/bin/env python3
"""Compare Trojan sing-mux YAMux probes and idle failures over real TLS sockets."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import runpy
import ssl
import struct
import tempfile
from time import monotonic, sleep


CASES = Path(__file__).resolve().parent
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
LOOPBACK, connect, daemon, free_ports, handshake, read = (
    trojan[name] for name in ("LOOPBACK", "connect", "daemon", "free_ports", "handshake", "read")
)
PING, SYN, ACK = 2, 1, 2


def ping(flags, sequence):
    return struct.pack("!BBHII", 0, PING, flags, 0, sequence)


def check(port, scenario):
    address = b"sp.mux.sing-box.arpa"
    with connect(port, ssl._create_unverified_context()) as stream:
        start = monotonic()
        handshake(stream, "local", bytes([3, len(address)]) + address + b"\x01\xbc")
        stream.sendall(b"\x00\x01")  # sing-mux v0, YAMux
        assert read(stream, 12) == ping(SYN, 0), scenario
        if scenario in ("idle", "active"):
            stream.sendall(ping(ACK, 0))
        if scenario == "active":
            sleep(20)
            stream.sendall(ping(SYN, 100))
            assert read(stream, 12) == ping(ACK, 100)

        stream.settimeout(35)
        assert read(stream, 12) == ping(SYN, 1), scenario
        arrival = monotonic()
        assert 28 <= arrival - start <= 33, (scenario, arrival - start)

        if scenario == "recovered":
            stream.sendall(ping(ACK, 1))
            assert read(stream, 12) == ping(SYN, 2)
            stream.sendall(ping(ACK, 2) + ping(SYN, 102))
            assert read(stream, 12) == ping(ACK, 102)
        elif scenario == "active":
            sleep(12)  # An unanswered RTT probe must not close an active session.
            stream.sendall(ping(ACK, 1) + ping(SYN, 101))  # A stale pong is harmless.
            assert read(stream, 12) == ping(ACK, 101)
        else:
            stream.settimeout(13)
            stream.sendall(ping(ACK, 123))  # The wrong pong must not revive the connection.
            try:
                assert stream.recv(1) == b"", scenario
            except (ConnectionResetError, ssl.SSLEOFError):
                pass
            elapsed = monotonic() - arrival
            assert 8 <= elapsed <= 12, (scenario, elapsed)
        return f"{scenario} {arrival - start:.2f}s/{monotonic() - arrival:.2f}s"


def exercise(binary, identity):
    ctl, mixed, listener = free_ports(3)
    cert, key = identity
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    listeners = [{
        "type": "trojan", "name": "Mux", "listen": LOOPBACK, "port": listener,
        "certificate": "server.pem", "private-key": "server.key",
        "users": [{"username": "mux", "password": "local"}],
    }]
    config = f"""mixed-port: {mixed}
log-level: warning
listeners: {json.dumps(listeners)}
rules: ["MATCH,DIRECT"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-yamux-keepalive-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, fixtures, env=env), ThreadPoolExecutor(max_workers=4) as pool:
            scenarios = ("idle", "missed-initial", "active", "recovered")
            for future in [pool.submit(check, listener, scenario) for scenario in scenarios]:
                print(f"{binary} {future.result()}", flush=True)
        assert not fallback.exists() or not fallback.read_text().strip(), binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    certificate = trojan["mtls"]["provider"]["loopback_certificate"]
    with certificate("localhost") as identity, ThreadPoolExecutor(max_workers=3) as pool:
        binaries = [
            str(Path(binary).resolve()) for binary in (args.original, args.build, args.front_door) if binary
        ]
        for future in [pool.submit(exercise, binary, identity) for binary in binaries]:
            future.result()


if __name__ == "__main__":
    main()
