#!/usr/bin/env python3
"""Verify VLESS XHTTP HTTP/2 idle GOAWAY, stream ID and drain time."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import struct
import tempfile
import time

CASES = Path(__file__).resolve().parent
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
GRPC, HOST, XHTTP_PATH, daemon, dial, free_ports, request, settings = (
    shared[name] for name in ("GRPC", "HOST", "XHTTP_PATH", "daemon", "dial", "free_ports", "request", "settings")
)
read = shared["vless"]["read"]
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, SETTINGS, PING, GOAWAY = 0, 1, 4, 6, 7
ACK, END_STREAM, END_HEADERS = 1, 1, 4


def frame(kind, flags=0, stream_id=0, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + struct.pack("!I", stream_id) + payload


def receive(stream):
    header = read(stream, 9)
    return header[3], header[4], struct.unpack("!I", header[5:])[0], read(stream, int.from_bytes(header[:3], "big"))


def options(stream):
    path = f"{XHTTP_PATH}/".encode()
    host = HOST.encode()
    # HPACK, using indexed names and literal method, path and authority values.
    headers = b"\x02\x07OPTIONS\x86\x04" + bytes((len(path),)) + path + b"\x01" + bytes((len(host),)) + host
    stream.sendall(frame(HEADERS, END_HEADERS | END_STREAM, 1, headers))
    while True:
        kind, flags, stream_id, payload = receive(stream)
        assert kind != GOAWAY, payload
        if stream_id == 1 and kind in (HEADERS, DATA) and flags & END_STREAM:
            return


def ping(stream, payload):
    stream.sendall(frame(PING, payload=payload))
    while True:
        kind, flags, stream_id, data = receive(stream)
        assert kind != GOAWAY, data
        if kind == PING:
            assert (flags, stream_id, data) == (ACK, 0, payload)
            return


def exercise(port, identity, use_request):
    with dial(port, identity, "h2") as stream:
        stream.sendall(PREFACE + frame(SETTINGS))
        while True:
            kind, flags, _, _ = receive(stream)
            if kind == SETTINGS and not flags & ACK:
                stream.sendall(frame(SETTINGS, ACK))
                break
        idle_start = time.monotonic()
        if use_request:
            time.sleep(2)
            options(stream)
            idle_start = time.monotonic()
        time.sleep(14)
        ping(stream, b"idleping")
        stream.settimeout(21)
        while True:
            kind, flags, stream_id, data = receive(stream)
            if kind == GOAWAY:
                elapsed = time.monotonic() - idle_start
                assert (flags, stream_id, data) == (0, 0, struct.pack("!II", int(use_request), 0)), data
                assert 29.3 <= elapsed <= 31.7, elapsed
                break
        drain_start = time.monotonic()
        ping(stream, b"draining")
        stream.settimeout(3)
        assert stream.recv(1) == b""
        drained = time.monotonic() - drain_start
        assert 0.65 <= drained <= 1.6, drained


def verify(listener, identity):
    control, mixed, *ports = free_ports(6)
    profiles = [(tls, coexists) for tls in (False, True) for coexists in (False, True)]
    listeners = [
        settings(port, tls, coexists, GRPC if coexists else "") | {"name": f"Vless-{port}"}
        for port, (tls, coexists) in zip(ports, profiles, strict=True)
    ]
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
        "rules": ["MATCH,DIRECT"],
    }
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-h2-idle-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(listener, json.dumps(config), control, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            with ThreadPoolExecutor(8) as pool:
                cases = [pool.submit(exercise, port, identity if tls else None, use_request)
                         for port, (tls, _) in zip(ports, profiles, strict=True) for use_request in (False, True)]
                for case in cases:
                    case.result()
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{listener}: all eight HTTP/2 idle GOAWAY and drain checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    binaries = [str(Path(value).resolve()) for value in (args.original, args.build, args.front_door) if value]
    with ExitStack() as stack:
        certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        with ThreadPoolExecutor(len(binaries)) as pool:
            for _ in pool.map(verify, binaries, [identity] * len(binaries)):
                pass


if __name__ == "__main__":
    main()
