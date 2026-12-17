#!/usr/bin/env python3
"""Compare named HTTP transport selection and HTTP/1 keep-alive deadlines on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
from pathlib import Path
import runpy
import tempfile
import time


startup = runpy.run_path(str(Path(__file__).with_name("vless-h2-handshake-timeouts-parity.py")))
daemon, dial, free_ports, request = (startup[key] for key in ("daemon", "dial", "free_ports", "request"))
PREFACE, SETTINGS, frame = (startup[key] for key in ("PREFACE", "SETTINGS", "frame"))
HEAD = b"GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n"
DELAY = 31.5


def delayed_preface(port, identity):
    with dial(port, identity) as stream:
        if identity:
            assert stream.selected_alpn_protocol() is None
        stream.sendall(PREFACE[:12])
        time.sleep(DELAY)
        stream.sendall(PREFACE[12:] + frame(SETTINGS))
        startup["idle"]["ping"](stream, b"selected")


def mismatched_prefix(port, identity):
    with dial(port, identity) as stream:
        # The first comparison peeks the complete "PRI * HTTP/2.0" prefix.
        stream.sendall(HEAD[:13])
        stream.settimeout(0.25)
        try:
            data = stream.recv(1)
        except TimeoutError:
            pass
        else:
            raise AssertionError(("premature protocol selection", data))
        stream.sendall(HEAD[13:14])
        stream.settimeout(2)
        assert not stream.recv(1)


def response(stream):
    reply = http.client.HTTPResponse(stream)
    reply.begin()
    assert reply.status == 404 and not reply.will_close, (reply.status, reply.headers)
    reply.read()


def initial_header(port, identity):
    with dial(port, identity, "http/1.1") as stream:
        stream.sendall(HEAD[:25])
        time.sleep(DELAY)
        stream.sendall(HEAD[25:])
        response(stream)


def next_header(port, identity):
    with dial(port, identity, "http/1.1") as stream:
        stream.sendall(HEAD)
        response(stream)
        stream.sendall(HEAD[:4])
        time.sleep(DELAY)
        stream.sendall(HEAD[4:])
        response(stream)


def idle_prefix(port, identity):
    with dial(port, identity, "http/1.1") as stream:
        stream.sendall(HEAD)
        response(stream)
        start = time.monotonic()
        stream.sendall(HEAD[:3])
        stream.settimeout(34)
        assert not stream.recv(1)
        elapsed = time.monotonic() - start
        assert 29 <= elapsed < 34, elapsed


def listener(port, profile, tls):
    base = {
        "VLESS WS": "Shared", "VMess WS": "VMess Gun+WS", "Trojan WS": "Trojan Gun+WS",
        "VMess Gun": "VMess Gun+WS", "Trojan Gun": "Trojan Gun+WS",
    }.get(profile, profile)
    config = startup["listener"](port, base, tls)
    if profile.endswith(" WS"):
        config.pop("grpc-service-name")
        config.pop("xhttp-config", None)
    if profile.endswith(" Gun"):
        config.pop("ws-path", None)
    if "ws-path" in config:
        config["ws-path"] = "GET /socket"
    return config


def verify(binary, identity):
    names = ("VLESS Gun", "VMess Gun", "Trojan Gun", "XHTTP", "Shared", "VMess Gun+WS",
             "Trojan Gun+WS", "VLESS WS", "VMess WS", "Trojan WS")
    profiles = [(name, tls) for tls in (False, True) for name in names]
    ctl, mixed, *ports = free_ports(2 + len(profiles))
    config = {
        "mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,DIRECT"],
        "listeners": [listener(port, *profile) for port, profile in zip(ports, profiles, strict=True)],
    }
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-named-http-preselection-") as folder:
        fallback = Path(folder, "fallback.log")
        with daemon(binary, json.dumps(config), ctl, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            cases = []
            for port, (profile, tls) in zip(ports, profiles, strict=True):
                if not profile.endswith(" WS"):
                    cases.append((delayed_preface, port, profile, tls))
                checks = (mismatched_prefix,) if profile.endswith(" Gun") else (initial_header, next_header, idle_prefix)
                cases.extend((test, port, profile, tls) for test in checks)
            failures = []
            with ThreadPoolExecutor(len(cases)) as pool:
                results = [pool.submit(test, port, identity if tls else None) for test, port, _, tls in cases]
                for result, (test, _, profile, tls) in zip(results, cases, strict=True):
                    try:
                        result.result()
                    except (AssertionError, OSError, http.client.HTTPException) as error:
                        failures.append((profile, tls, test.__name__, repr(error)))
            assert not failures, (binary, failures)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(cases)} HTTP preselection and keep-alive checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    certificate = startup["shared"]["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
    with certificate("localhost") as identity, ThreadPoolExecutor(len(binaries)) as pool:
        for _ in pool.map(verify, binaries, [identity] * len(binaries)):
            pass


if __name__ == "__main__":
    main()
