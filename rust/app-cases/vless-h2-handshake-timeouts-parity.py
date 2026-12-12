#!/usr/bin/env python3
"""Compare named HTTP/2 listener deadlines for the preface and initial SETTINGS."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import tempfile
import time

CASES = Path(__file__).resolve().parent
idle = runpy.run_path(str(CASES / "vless-xhttp-h2-idle-parity.py"))
shared = idle["shared"]
LOOPBACK, UUID, GRPC, daemon, dial, free_ports, request, settings = (
    shared[name]
    for name in ("LOOPBACK", "UUID", "GRPC", "daemon", "dial", "free_ports", "request", "settings")
)
PREFACE, SETTINGS, ACK, PING, frame, receive = (
    idle[name] for name in ("PREFACE", "SETTINGS", "ACK", "PING", "frame", "receive")
)


def h2(port, identity):
    stream = dial(port, identity, "h2")
    if identity:
        assert stream.selected_alpn_protocol() == "h2"
    return stream


def expect_close(stream, start, minimum, maximum):
    while True:
        remaining = maximum - (time.monotonic() - start)
        assert remaining > 0, (minimum, maximum, "connection still open")
        stream.settimeout(remaining)
        if not stream.recv(4096):
            break
    elapsed = time.monotonic() - start
    assert minimum <= elapsed <= maximum, (elapsed, minimum, maximum)


def no_settings(port, identity):
    with h2(port, identity) as stream:
        start = time.monotonic()
        stream.sendall(PREFACE)
        expect_close(stream, start, 1.6, 2.8)


def no_preface(port, identity):
    with h2(port, identity) as stream:
        start = time.monotonic()
        assert receive(stream)[:3] == (SETTINGS, 0, 0)
        expect_close(stream, start, 9.0, 11.5)


def delayed_preface(port, identity):
    with h2(port, identity) as stream:
        assert receive(stream)[:3] == (SETTINGS, 0, 0)
        stream.sendall(PREFACE[:12])
        time.sleep(3)
        start = time.monotonic()
        stream.sendall(PREFACE[12:])
        expect_close(stream, start, 1.6, 2.8)


def timely_settings(port, identity):
    with h2(port, identity) as stream:
        if not identity:
            # Clear prior knowledge is still waiting for protocol classification.
            stream.sendall(PREFACE[:12])
            time.sleep(11)
            stream.sendall(PREFACE[12:])
        else:
            stream.sendall(PREFACE)
        time.sleep(0.25)
        stream.sendall(frame(SETTINGS))
        received = set()
        while len(received) < 2:
            kind, flags, stream_id, _ = receive(stream)
            if kind == SETTINGS:
                assert stream_id == 0
                received.add(flags)
                if not flags:
                    stream.sendall(frame(SETTINGS, ACK))
        assert received == {0, ACK}
        # Acknowledging and then waiting past the old deadline keeps the connection usable.
        time.sleep(2.1)
        idle["ping"](stream, b"settings")


def http1_after_delay(port, identity):
    with dial(port, identity, "http/1.1") as stream:
        assert stream.selected_alpn_protocol() == "http/1.1"
        time.sleep(2.6)
        stream.sendall(b"GET /tunnel/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        stream.settimeout(5)
        response = b""
        while b"\r\n" not in response:
            data = stream.recv(1024)
            assert data, response
            response += data
        assert response.startswith(b"HTTP/1.1 404 "), response


def listener(port, profile, tls):
    if profile in ("VLESS Gun", "XHTTP", "Shared"):
        config = settings(port, tls, profile == "Shared", "" if profile == "XHTTP" else GRPC)
        if profile == "VLESS Gun":
            config.pop("xhttp-config")
    else:
        protocol = "vmess" if profile == "VMess Gun+WS" else "trojan"
        credential = {"password": "loopback-password"} if protocol == "trojan" else {"uuid": UUID}
        config = {"type": protocol, "listen": LOOPBACK, "port": port,
                  "users": [{"username": "loopback", **credential}], "grpc-service-name": GRPC,
                  "ws-path": "GET /socket"}
        if tls:
            config.update({"certificate": "server.pem", "private-key": "server.key"})
        elif protocol == "trojan":
            config["allow-insecure"] = True
    return config | {"name": f"listener-{port}"}


def verify(binary, identity):
    profiles = [(profile, tls) for tls in (False, True)
                for profile in ("VLESS Gun", "XHTTP", "Shared", "VMess Gun+WS", "Trojan Gun+WS")]
    control, mixed, *ports = free_ports(2 + len(profiles))
    config = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,DIRECT"],
              "listeners": [listener(port, *profile) for port, profile in zip(ports, profiles, strict=True)]}
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-h2-handshake-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), control, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            cases = []
            for port, (profile, tls) in zip(ports, profiles, strict=True):
                tests = [no_settings, timely_settings]
                if tls:
                    tests += [no_preface, delayed_preface]
                    if profile != "VLESS Gun":
                        tests.append(http1_after_delay)
                cases.extend((test, port, identity if tls else None, profile, tls) for test in tests)
            with ThreadPoolExecutor(len(cases)) as pool:
                results = [pool.submit(test, port, certificate) for test, port, certificate, _, _ in cases]
                for result, (test, _, _, profile, tls) in zip(results, cases, strict=True):
                    try:
                        result.result()
                    except (AssertionError, OSError) as error:
                        raise AssertionError((binary, profile, tls, test.__name__, error)) from error
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(cases)} HTTP/2 handshake deadline and HTTP/1.1 coexistence checks passed",
          flush=True)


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
