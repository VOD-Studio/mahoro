#!/usr/bin/env python3
"""Exercise certificate verification for raw ASCII HTTPMask server names."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
wire = runpy.run_path(str(CASES / "sudoku-wire-authority-parity.py"))
carrier, authority, sudoku, tls = (
    wire[name] for name in ("carrier", "authority", "sudoku", "tls")
)
LOOPBACK, PERCENT_HOST, INVALID_HOST = (
    wire[name] for name in ("LOOPBACK", "PERCENT_HOST", "INVALID_HOST")
)
daemon, free_ports, serving = (wire[name] for name in ("daemon", "free_ports", "serving"))


def request(binary, endpoint, relay, host, port, mode, env, *, accepted=True):
    ctl, mixed = free_ports(2)
    config = json.dumps(authority["client_config"](mixed, mode, host, LOOPBACK, port, True))
    with daemon(binary, config, ctl, mixed, env=env):
        # Wait for a synchronous reload before counting any network attempt.
        response = sudoku["request"](ctl, "PUT", "/configs", {"payload": config})
        assert response[0] == 204, response
        if accepted:
            authority["connect"](mixed, endpoint, relay, mode)
        else:
            try:
                authority["connect"](mixed, endpoint, relay, mode)
            except (AssertionError, OSError):
                pass
            else:
                raise AssertionError("TLS accepted an untrusted chain or mismatched DNS SAN")


def check_http1(binary, backend, endpoint, env, certs, host, mode, *, via_proxy=False,
                accepted=True, trust=None):
    ca, cert, key = certs
    with ExitStack() as stack:
        context = carrier["tls_context"](cert, key)
        relay = carrier["Relay"]((LOOPBACK, backend), "origin", context)
        port = stack.enter_context(serving(relay))
        expected = f"{host}:{port}".encode() if host == PERCENT_HOST or mode == "ws" else b""
        env = env | {"SSL_CERT_FILE": str(trust or ca)}
        if via_proxy:
            proxy = carrier["Relay"]((LOOPBACK, port), "connect")
            proxy.RequestHandlerClass = wire["ConnectHandler"]
            proxy_port = stack.enter_context(serving(proxy))
            env |= {"HTTPS_PROXY": wire["proxy_url"](proxy_port), "NO_PROXY": ""}
        request(binary, endpoint, relay, host, port, mode, env, accepted=accepted)
        relay.check_errors()
        if via_proxy:
            proxy.check_errors()
            assert proxy.events and all(
                event == (f"{host}:{port}".encode(), expected) for event in proxy.events
            ), proxy.events
        if accepted:
            assert relay.events and all(event[3:] == (expected, host) for event in relay.events), relay.events
        else:
            assert relay.accepted and not relay.events, (relay.accepted, relay.events)
            alert = relay.transport_errors.get(timeout=3)
            assert "alert bad certificate" in alert.lower(), alert


def check_http2(binary, executable, directory, backend, endpoint, env, certs):
    ca, cert, key = certs
    with tls["relay"](executable, directory, backend, cert, key) as (port, event_path):
        relay = authority["Http2Events"](event_path, "stream")
        request(binary, endpoint, relay, PERCENT_HOST, port, "stream", env | {"SSL_CERT_FILE": str(ca)})
        names = {(item["authority"], item["sni"], item["http"]) for item in relay.requests()}
        assert names == {(f"{PERCENT_HOST}:{port}", PERCENT_HOST, "HTTP/2.0")}, names


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [original] if args.reference_only else [original, args.build, args.front_door]
    with tempfile.TemporaryDirectory(prefix="sudoku-raw-authority-tls-") as temp, ExitStack() as stack:
        directory = Path(temp)
        certificates = {}
        for key, host in (("percent", PERCENT_HOST.upper()), ("invalid", INVALID_HOST),
                          ("wildcard", "*.fixture.test")):
            work = directory / key
            work.mkdir()
            certificates[key] = tls["certificates"](work, host)
        for constraint in ("permitted", "excluded"):
            work = directory / constraint
            work.mkdir()
            certificates[constraint] = tls["certificates"](
                work, PERCENT_HOST, name_constraints=f"{constraint};DNS:.fixture.test",
            )
        executable = directory / "http2-relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable,
                        CASES.parent / "fixtures/sudoku-split-tls-relay.go"],
                       cwd=tls["REFERENCE"], check=True, timeout=60)
        endpoint = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), sudoku["tcp"]["Echo"])))
        ctl, mixed, backend = free_ports(3)
        server = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "listeners": [{"name": "authority", "type": "sudoku", "listen": LOOPBACK, "port": backend,
                           "key": sudoku["PUBLIC_KEY"], "httpmask": {"mode": "auto", "path-root": "authority"}}],
            "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(daemon(original, json.dumps(server), ctl, mixed, env=carrier["PROXY_ENV"]))
        sudoku["wait_for_listener"](backend)
        for index, binary in enumerate(filter(None, binaries)):
            binary = str(Path(binary).resolve())
            work = directory / str(index)
            work.mkdir()
            fallback = work / "fallback"
            env = carrier["PROXY_ENV"] | {
                "DISABLE_SYSTEM_CA": "false", "DISABLE_EMBED_CA": "true",
                "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
            }
            for host, cert in ((PERCENT_HOST, "percent"), (INVALID_HOST, "invalid")):
                check_http1(binary, backend, endpoint, env, certificates[cert], host, "stream")
                check_http1(binary, backend, endpoint, env, certificates[cert], host, "poll", via_proxy=True)
            check_http1(binary, backend, endpoint, env, certificates["percent"], PERCENT_HOST, "ws")
            check_http2(binary, executable, work, backend, endpoint, env, certificates["percent"])
            check_http1(binary, backend, endpoint, env, certificates["wildcard"], PERCENT_HOST, "stream",
                        accepted=False)
            check_http1(binary, backend, endpoint, env, certificates["percent"], PERCENT_HOST, "stream",
                        accepted=False, trust=certificates["invalid"][0])
            check_http1(binary, backend, endpoint, env, certificates["permitted"], PERCENT_HOST, "stream")
            check_http1(binary, backend, endpoint, env, certificates["excluded"], PERCENT_HOST, "stream",
                        accepted=False)
            assert not fallback.exists() or not fallback.read_bytes(), fallback
            print(f"{binary}: ten raw ASCII TLS profiles matched SNI, HTTP authorities, certificate trust, DNS constraints and alerts")


if __name__ == "__main__":
    main()
