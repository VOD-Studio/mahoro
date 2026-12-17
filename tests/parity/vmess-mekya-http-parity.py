#!/usr/bin/env python3
"""Compare VMess Mekya HTTP startup, poll buffering and optional four-minute idle timeouts."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import runpy
import struct
import tempfile
import time


CASES = Path(__file__).resolve().parent
startup = runpy.run_path(str(CASES / "vless-h2-handshake-timeouts-parity.py"))
settings = runpy.run_path(str(CASES / "vless-h2-settings-parity.py"))
idle, shared = startup["idle"], startup["shared"]
daemon, dial, free_ports, request = (startup[key] for key in ("daemon", "dial", "free_ports", "request"))
frame, receive = idle["frame"], idle["receive"]


def http1_poll(port, identity):
    with dial(port, identity, "http/1.1") as stream:
        for _ in range(2):
            start = time.monotonic()
            stream.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            response = http.client.HTTPResponse(stream)
            response.begin()
            elapsed = time.monotonic() - start
            assert 0.26 <= elapsed < 2.0, elapsed
            assert response.status == 200 and response.getheader("Content-Length") == "0", response.headers
            assert response.read() == b"" and not response.will_close


def http2_poll(port, identity):
    with startup["h2"](port, identity) as stream:
        stream.sendall(idle["PREFACE"] + frame(idle["SETTINGS"]))
        while True:
            kind, flags, _, _ = receive(stream)
            if kind == idle["SETTINGS"] and not flags:
                stream.sendall(frame(idle["SETTINGS"], idle["ACK"]))
                break
        headers = b"\x83" + (b"\x87" if identity else b"\x86") + b"\x84\x01\x09localhost"
        start = time.monotonic()
        stream.sendall(frame(idle["HEADERS"], idle["END_STREAM"] | idle["END_HEADERS"], 1, headers))
        while True:
            kind, flags, stream_id, body = receive(stream)
            assert kind != idle["GOAWAY"], body
            if stream_id == 1:
                elapsed = time.monotonic() - start
                assert 0.26 <= elapsed < 2.0, elapsed
                assert (kind, flags, body[0]) == (idle["HEADERS"], 5, 0x88), (kind, flags, body)
                return


def http2_idle(port, identity):
    with startup["h2"](port, identity) as stream:
        stream.sendall(idle["PREFACE"] + frame(idle["SETTINGS"]))
        start = time.monotonic()
        stream.settimeout(245)
        while True:
            kind, flags, stream_id, body = receive(stream)
            if kind == idle["SETTINGS"] and not flags:
                stream.sendall(frame(idle["SETTINGS"], idle["ACK"]))
            if kind == idle["GOAWAY"]:
                elapsed = time.monotonic() - start
                assert (flags, stream_id, body) == (0, 0, struct.pack("!II", 0, 0))
                assert 239.0 <= elapsed <= 243, elapsed
                break
        start = time.monotonic()
        idle["ping"](stream, b"draining")
        startup["expect_close"](stream, start, 0.6, 2.0)


def http1_idle(port, identity):
    with dial(port, identity, "http/1.1") as stream:
        stream.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Session-ID: ?\r\n\r\n")
        reply = http.client.HTTPResponse(stream)
        reply.begin()
        assert reply.status == 400 and reply.read() == b"invalid session id\n"
        startup["expect_close"](stream, time.monotonic(), 239.0, 243)


def verify(binary, identity, long):
    ctl, mixed, clear, tls = free_ports(4)
    listeners = []
    for port in (clear, tls):
        config = startup["listener"](port, "VMess Gun+WS", port == tls)
        del config["ws-path"], config["grpc-service-name"]
        config["mekya-config"] = {"enable": True, "max-write-duration-ms": 350}
        listeners.append(config)
    config = json.dumps({"mixed-port": mixed, "log-level": "warning", "listeners": listeners, "rules": ["MATCH,DIRECT"]})
    files = {name: p.read_bytes() for name, p in zip(("server.pem", "server.key"), identity, strict=True)}
    cases = []
    for port in (clear, tls):
        tests = [settings["observe"], startup["no_settings"], startup["timely_settings"], http1_poll, http2_poll]
        if port == tls:
            tests.extend((startup["no_preface"], startup["delayed_preface"]))
        if long:
            tests.extend((http1_idle, http2_idle))
        cases.extend((test, port, identity if port == tls else None) for test in tests)
    with tempfile.TemporaryDirectory(prefix="mahoro-mekya-http-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            with ThreadPoolExecutor(len(cases)) as pool:
                results = [pool.submit(test, port, key) for test, port, key in cases]
                errors = []
                for test, result in zip(cases, results, strict=True):
                    try:
                        result.result()
                    except (OSError, AssertionError, http.client.HTTPException) as error:
                        errors.append((test[0].__name__, bool(test[2]), repr(error)))
                assert not errors, (binary, errors)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(cases)} VMess Mekya HTTP/1.1 and HTTP/2 checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--idle", action="store_true", help="also wait for the 240-second idle deadlines")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
    with certificate("localhost") as identity, ThreadPoolExecutor(len(binaries)) as pool:
        for _ in pool.map(verify, binaries, [identity] * len(binaries), [args.idle] * len(binaries)):
            pass


if __name__ == "__main__":
    main()
