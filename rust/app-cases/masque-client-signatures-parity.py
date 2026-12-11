#!/usr/bin/env python3
"""Replay TLS 1.2 client CertificateVerify when the peer allows a single ECDSA hash."""

import argparse
from pathlib import Path
import re
import runpy
import socket
import subprocess
import tempfile
import time


def wait_for_text(log, marker, relay):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if marker in log.read_bytes():
            return
        if relay.poll() is not None:
            break
        time.sleep(0.02)
    raise AssertionError(f"did not observe {marker.decode()}\n{log.read_text(errors='replace')}")


def exercise(binary, h2, directory):
    server = h2["identity"](directory, "relay", "P-256")
    fallback = directory / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    cases = (
        ("P-256", "SHA384", "0503"),
        ("P-256", "SHA512", "0603"),
        ("P-384", "SHA256", "0403"),
        ("P-384", "SHA512", "0603"),
    )
    for index, (curve, digest, wire_scheme) in enumerate(cases):
        port, control, mixed = h2["free_ports"](3)
        client = h2["identity"](directory, f"client-{index}", curve)
        trace = directory / "trace.txt"
        state = directory / "state.txt"
        command = [
            "openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_2", "-alpn", "h2",
            "-cert", server[0], "-key", server[1], "-Verify", "2",
            "-client_sigalgs", f"ECDSA+{digest}", "-trace", "-state", "-www", "-naccept", "1",
        ]
        with trace.open("wb") as output, state.open("wb") as errors:
            relay = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=errors)
            try:
                wait_for_text(trace, b"ACCEPT", relay)
                config = h2["config"](mixed, port, client, server)
                with h2["daemon"](binary, config, control, mixed, env=env):
                    with socket.create_connection(("127.0.0.1", mixed), timeout=5) as trigger:
                        # s_server terminates TLS and verifies client auth without serving a tunnel.
                        target = f'{h2["FAR"][0]}:443'
                        trigger.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
                        wait_for_text(state, b"SSL_accept:SSLv3/TLS write finished", relay)
            finally:
                try:
                    relay.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    relay.terminate()
                    relay.wait(timeout=5)
        wire = trace.read_text(errors="replace")
        pattern = rf"CertificateVerify, Length=\d+\s+Signature Algorithm: [^\n]+\(0x{wire_scheme}\)"
        assert re.search(pattern, wire), wire
        print(f"{binary}: TLS 1.2 client {curve} with {digest} passed", flush=True)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    cases = Path(__file__).resolve().parent
    h2 = runpy.run_path(str(cases / "masque-h2-parity.py"))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default=str(h2["REFERENCE"] / "bin/mihomo"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-client-signatures-") as directory:
        exercise(str(Path(args.build).resolve()), h2, Path(directory))


if __name__ == "__main__":
    main()
