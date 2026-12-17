#!/usr/bin/env python3
"""Compare raw DNS SNI and certificate rejection for Sudoku split and WSS."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
carrier = runpy.run_path(str(CASES / "sudoku-env-proxy-parity.py"))
sudoku = carrier["sudoku"]
events = carrier["tls_case"]["events"]
LOOPBACK = sudoku["LOOPBACK"]
UNICODE_HOST = "Bücher.Fixture.test"
ASCII_HOST = "xn--bcher-kva.fixture.test"
ALERT = "remote error: tls: bad certificate"


@contextmanager
def tls_peer(executable, directory, version):
    ca, log = (directory / name for name in ("ca.pem", "peer.jsonl"))
    with log.open("wb") as out:
        process = subprocess.Popen([executable, version, ca], stdout=out, stderr=out)
        try:
            for _ in range(200):
                lines = events(log)
                if lines:
                    assert lines[0]["event"] == "ready", lines
                    yield lines[0]["port"], ca, log
                    return
                if process.poll() is not None:
                    break
                time.sleep(0.025)
            raise AssertionError(f"raw-SNI TLS peer did not start\n{log.read_text()}")
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=4)


def check(binary, executable, directory, mode, version):
    ctl, mixed, unused = sudoku["free_ports"](3)
    fallback = directory / "fallback"
    with ExitStack() as stack:
        port, ca, event_path = stack.enter_context(tls_peer(executable, directory, version))
        # Split canonicalizes its direct lookup, while WSS remaps to the physical server.
        endpoint = LOOPBACK if mode == "ws" else "127.0.0.2"
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "debug", "find-process-mode": "off",
            "hosts": {ASCII_HOST: LOOPBACK},
            "proxies": [{"name": "Test", "type": "sudoku", "key": sudoku["MASTER_KEY"],
                         "server": endpoint, "port": port, "httpmask": {
                             "mode": mode, "tls": True, "host": f"{UNICODE_HOST}:{port}",
                             "path-root": "raw-sni", "multiplex": "off",
                         }}],
            "rules": ["MATCH,Test"],
        }
        env = carrier["PROXY_ENV"] | {
            "SSL_CERT_FILE": str(ca), "DISABLE_SYSTEM_CA": "false", "DISABLE_EMBED_CA": "true",
            "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        }
        stack.enter_context(sudoku["daemon"](binary, json.dumps(config), ctl, mixed, env=env))
        deadline = time.monotonic() + 3
        while True:
            try:
                with sudoku["proxy_client"](mixed, unused, "socks5") as stream:
                    ended = stream.recv(1)
            except (AssertionError, ConnectionResetError):
                ended = b""
            assert not ended, "an invalid DNS certificate must not establish a tunnel"
            handshakes = [item for item in events(event_path) if item["event"] == "handshake"]
            if handshakes:
                break
            if time.monotonic() >= deadline:
                raise AssertionError("daemon did not send a ClientHello to the fixture")
            time.sleep(0.025)
        expected_alpn = [] if mode == "ws" else ["h2", "http/1.1"]
        assert all((item["sni"], item["alpn"], item["error"]) == (
            UNICODE_HOST, expected_alpn, ALERT,
        ) for item in handshakes), handshakes
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: Sudoku {mode} TLS {version} sent raw DNS SNI and rejected the punycode SAN", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    binaries = [args.original] if args.reference_only else [args.original, args.build, args.front_door]
    with tempfile.TemporaryDirectory(prefix="sudoku-raw-sni-") as temp:
        directory = Path(temp)
        executable = directory / "tls-peer"
        subprocess.run([
            "go", "build", "-o", executable, CASES.parent / "fixtures/sudoku-raw-sni-tls-peer.go",
        ], check=True, timeout=45)
        for index, binary in enumerate(filter(None, binaries)):
            for version in ("1.2", "1.3"):
                for mode in ("stream", "poll", "ws"):
                    work = directory / f"{index}-{version}-{mode}"
                    work.mkdir()
                    check(str(Path(binary).resolve()), executable, work, mode, version)


if __name__ == "__main__":
    main()
