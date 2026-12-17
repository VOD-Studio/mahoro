#!/usr/bin/env python3
"""Verify HTTPMask redirect query octets in live HTTP/1 and HTTP/2 requests."""

import argparse
from base64 import b64decode
from contextlib import ExitStack, contextmanager, suppress
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
authority = runpy.run_path(str(CASES / "sudoku-authority-parity.py"))
carrier = authority["carrier"]
sudoku = carrier["sudoku"]
events = carrier["tls_case"]["events"]
LOOPBACK = sudoku["LOOPBACK"]
SESSION = b"/raw-query/session"
RAW_TARGET = b'/audit?q=\xff x"'


@contextmanager
def peer(executable, directory, protocol, profile, cert, key):
    requests = directory / "peer.jsonl"
    errors = directory / "peer.log"
    with requests.open("wb") as output, errors.open("wb") as error:
        process = subprocess.Popen(
            [executable, protocol, profile, cert, key],
            stdout=output,
            stderr=error,
        )
        try:
            deadline = time.monotonic() + 5
            while process.poll() is None and time.monotonic() < deadline:
                records = events(requests)
                if records:
                    assert records[0]["kind"] == "ready", records
                    yield records[0]["port"], requests
                    return
                time.sleep(0.025)
            raise AssertionError(f"Sudoku redirect peer failed to start\n{errors.read_text()}")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def observed(path):
    return {
        (b64decode(record["target"]), b64decode(record.get("referer", "")))
        for record in events(path)
        if record["kind"] == "request"
    }


def check(binary, executable, directory, protocol, profile, certs):
    ca, cert, key = certs
    fallback = directory / "fallback.log"
    ctl, mixed, unused = sudoku["free_ports"](3)
    tls = protocol == "h2"
    with ExitStack() as stack:
        port, requests = stack.enter_context(peer(executable, directory, protocol, profile, cert, key))
        cover = f"{LOOPBACK}:{port}"
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
            "proxies": [{
                "name": "Relay", "type": "sudoku", "server": LOOPBACK, "port": port,
                "key": sudoku["MASTER_KEY"], "httpmask": {
                    "mode": "stream", "host": cover, "path-root": "raw-query",
                    "tls": tls, "multiplex": "off",
                },
            }],
            "rules": ["MATCH,Relay"],
        }
        env = carrier["PROXY_ENV"] | {
            "SSL_CERT_FILE": str(ca), "DISABLE_SYSTEM_CA": "false", "DISABLE_EMBED_CA": "true",
            "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        }
        stack.enter_context(sudoku["daemon"](binary, json.dumps(config), ctl, mixed, env=env))
        deadline = time.monotonic() + 4
        rows = set()
        while time.monotonic() < deadline:
            # The terminal 409 intentionally leaves the SOCKS connection unestablished.
            with suppress(AssertionError, OSError):
                with sudoku["proxy_client"](mixed, unused, "socks5") as stream:
                    assert not stream.recv(1)
            rows = observed(requests)
            if profile == "control":
                if rows:
                    break
            elif any(target == b"/end" for target, _ in rows):
                break
            time.sleep(0.025)
        if profile == "control":
            assert rows == {(SESSION, b"")}, rows
        else:
            scheme = "https" if tls else "http"
            referer = f"{scheme}://{cover}".encode() + RAW_TARGET + b"#frag%09trail"
            assert any(target == RAW_TARGET for target, _ in rows), rows
            assert (b"/end", referer) in rows, rows
        assert not fallback.exists() or not fallback.read_bytes()
    print(f"{binary}: Sudoku {protocol} redirect query {profile} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default=ROOT / "rust/app/target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    binaries = [args.original] if args.reference_only else [args.original, args.build, args.front_door]
    with tempfile.TemporaryDirectory(prefix="sudoku-raw-query-") as temp:
        directory = Path(temp)
        executable = directory / "peer"
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", executable,
             CASES.parent / "fixtures/sudoku-raw-query-peer.go"],
            cwd=ROOT / "reference/mihomo", check=True, timeout=45,
        )
        certs = authority["ip_certificates"](directory, LOOPBACK)
        for index, binary in enumerate(filter(None, binaries)):
            binary = str(Path(binary).resolve())
            for protocol in ("h1", "h2"):
                for profile in ("raw", "control"):
                    work = directory / f"{index}-{protocol}-{profile}"
                    work.mkdir()
                    check(binary, executable, work, protocol, profile, certs)


if __name__ == "__main__":
    main()
