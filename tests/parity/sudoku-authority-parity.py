#!/usr/bin/env python3
"""Compare Sudoku HTTPMask IDNA routing and scoped IPv6 TLS on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time
from urllib.parse import quote


CASES = Path(__file__).resolve().parent
carrier = runpy.run_path(str(CASES / "sudoku-env-proxy-parity.py"))
sudoku = carrier["sudoku"]
split_tls = carrier["tls_case"]
LOOPBACK = sudoku["LOOPBACK"]
Relay = carrier["Relay"]
daemon, free_ports, serving = (sudoku[name] for name in ("daemon", "free_ports", "serving"))


class IPv6Relay(Relay):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.server_address = ("::1", self.server_address[1], 0, 0)
        super().server_bind()


def ip_certificates(directory, ip):
    ca, ca_key, cert, key, csr, extensions = (
        directory / name for name in ("ca.pem", "ca.key", "leaf.pem", "leaf.key", "leaf.csr", "leaf.ext")
    )
    extensions.write_text(f"basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{ip}\n")
    commands = [
        ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
         "-subj", "/CN=Sudoku authority fixture CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-keyout", ca_key, "-out", ca],
        ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
         "-subj", "/CN=Sudoku scoped IP", "-keyout", key, "-out", csr],
        ["x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", "1", "-days", "1",
         "-extfile", extensions, "-out", cert],
    ]
    for command in commands:
        subprocess.run(["openssl", *command], check=True, capture_output=True, timeout=8)
    return ca, cert, key


def connect(mixed, tcp_port, relay, mode):
    deadline = time.monotonic() + 3
    while True:
        try:
            sudoku["connect_tcp"](mixed, tcp_port, half_close=mode != "ws")
            return
        except (AssertionError, OSError):
            if relay.accepted or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def client_config(mixed, mode, cover, physical, port, tls):
    return {
        "mixed-port": mixed, "mode": "rule", "log-level": "debug", "ipv6": True,
        "find-process-mode": "off", "hosts": {"xn--bcher-kva.fixture.test": LOOPBACK},
        "proxies": [{"name": "Test", "type": "sudoku", "server": physical, "port": port,
                     "key": sudoku["MASTER_KEY"], "httpmask": {"mode": mode, "host": f"{cover}:{port}",
                         "path-root": "authority", "multiplex": "off", "tls": tls}}],
        "rules": ["MATCH,Test"],
    }


def check_http1(binary, backend, tcp_port, cases, cert, key, env):
    for mode, cover, expected_host, physical, tls in cases:
        with ExitStack() as stack:
            relay_type = IPv6Relay if ":" in physical else Relay
            context = carrier["tls_context"](cert, key) if tls else None
            relay = relay_type((LOOPBACK, backend), "origin", context)
            port = stack.enter_context(serving(relay))
            ctl, mixed = free_ports(2)
            config = client_config(mixed, mode, cover, physical, port, tls)
            stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env=env))
            try:
                connect(mixed, tcp_port, relay, mode)
            finally:
                relay.check_errors()
            expected = (f"{expected_host}:{port}".encode(), None)
            assert relay.events and all(event[3:] == expected for event in relay.events), relay.events
            print(f"{binary}: Sudoku {mode} {cover} TLS={tls} and wire Host matched", flush=True)


def check_https_proxy(binary, backend, tcp_port, cert, key, env):
    with ExitStack() as stack:
        proxy = Relay((LOOPBACK, backend), "http", carrier["tls_context"](cert, key))
        proxy_port = stack.enter_context(serving(proxy))
        username = carrier["USER"].decode()
        password = quote(carrier["PASSWORD"], safe="")
        env = env | {"HTTP_PROXY": f"https://{username}:{password}@[::ffff:7f00:1]:{proxy_port}"}
        ctl, mixed = free_ports(2)
        config = client_config(mixed, "stream", carrier["HOST"], "127.0.0.2", backend, False)
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env=env))
        try:
            connect(mixed, tcp_port, proxy, "stream")
        finally:
            proxy.check_errors()
        assert proxy.events and all(event == ("absolute", None) for event in proxy.events), proxy.events
    print(f"{binary}: Sudoku stream HTTPS proxy verified mapped IPv6 via IPv4 SAN", flush=True)


class Http2Events:
    def __init__(self, path, mode):
        self.path = path
        self.mode = mode

    def requests(self):
        return [record for record in split_tls["events"](self.path)
                if record["event"] == "request" and record["mode"] == self.mode]

    @property
    def accepted(self):
        return bool(self.requests())


def check_http2(binary, executable, directory, backend, tcp_port, scoped_ip, cert, key, env):
    with split_tls["relay"](executable, directory, backend, cert, key) as (port, event_path):
        for mode in ("stream", "poll"):
            ctl, mixed = free_ports(2)
            config = client_config(mixed, mode, f"[{scoped_ip}]", LOOPBACK, port, True)
            events = Http2Events(event_path, mode)
            with daemon(binary, json.dumps(config), ctl, mixed, env=env):
                connect(mixed, tcp_port, events, mode)
                requests = events.requests()
                expected = ("h2", "HTTP/2.0", f"[{scoped_ip}]:{port}", "")
                assert requests and all(
                    (request["alpn"], request["http"], request["authority"], request["sni"]) == expected
                    for request in requests
                ), requests
            print(f"{binary}: Sudoku {mode} HTTP/2 preserved scoped authority with no SNI", flush=True)


def check(binary, executable, directory, backend, tcp_port, certificates, mapped_certificates):
    scope = next((name for _, name in socket.if_nameindex() if name in ("lo", "lo0")), "0")
    scoped_ip = f"::1%{scope}"
    ca, cert, key = certificates
    fallback = directory / "fallback"
    env = carrier["PROXY_ENV"] | {
        "SSL_CERT_FILE": str(ca), "DISABLE_SYSTEM_CA": "false", "DISABLE_EMBED_CA": "true",
        "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
    }
    cases = [
        ("stream", "Bücher.Fixture.test", "xn--Bcher-kva.Fixture.test", "127.0.0.2", False),
        ("poll", "bücher。fixture.test", "xn--bcherfixture-dlb0569n.test", "127.0.0.2", False),
        ("ws", "Bücher.Fixture.test", "Bücher.Fixture.test", LOOPBACK, False),
        ("stream", f"[{scoped_ip}]", "[::1]", scoped_ip, True),
        ("poll", f"[{scoped_ip}]", "[::1]", scoped_ip, True),
        ("ws", f"[{scoped_ip}]", f"[{scoped_ip}]", scoped_ip, True),
    ]
    check_http1(binary, backend, tcp_port, cases, cert, key, env)
    check_http2(binary, executable, directory, backend, tcp_port, scoped_ip, cert, key, env)
    mapped_ca, mapped_cert, mapped_key = mapped_certificates
    mapped_cases = [(mode, "[::ffff:7f00:1]", "[::ffff:7f00:1]", LOOPBACK, True)
                    for mode in ("stream", "poll", "ws")]
    mapped_env = env | {"SSL_CERT_FILE": str(mapped_ca)}
    check_http1(binary, backend, tcp_port, mapped_cases, mapped_cert, mapped_key, mapped_env)
    check_https_proxy(binary, backend, tcp_port, mapped_cert, mapped_key, mapped_env)
    assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="sudoku-authority-")))
        certificates = ip_certificates(directory, "::1")
        mapped = directory / "mapped"
        mapped.mkdir()
        mapped_certificates = ip_certificates(mapped, LOOPBACK)
        executable = directory / "http2-relay"
        subprocess.run([
            "go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/sudoku-split-tls-relay.go",
        ], cwd=split_tls["REFERENCE"], check=True, timeout=60)
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), sudoku["tcp"]["Echo"])))
        ctl, mixed, backend = free_ports(3)
        server = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
            "proxies": [{"name": "Relay", "type": "direct"}],
            "rules": ["IN-TYPE,INNER,Relay", "MATCH,REJECT"],
            "listeners": [{"name": "authority", "type": "sudoku", "listen": LOOPBACK, "port": backend,
                           "key": sudoku["PUBLIC_KEY"], "proxy": "Relay",
                           "httpmask": {"mode": "auto", "path-root": "authority"}}],
        }
        stack.enter_context(daemon(original, json.dumps(server), ctl, mixed, env=carrier["PROXY_ENV"]))
        sudoku["wait_for_listener"](backend)
        binaries = [original] if args.reference_only else [original, args.build, args.front_door]
        for index, binary in enumerate(filter(None, binaries)):
            work = directory / str(index)
            work.mkdir()
            check(str(Path(binary).resolve()), executable, work, backend, tcp_port, certificates,
                  mapped_certificates)


if __name__ == "__main__":
    main()
