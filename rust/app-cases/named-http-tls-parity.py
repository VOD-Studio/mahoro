#!/usr/bin/env python3
"""Compare TLS, client certificates and certificate rotation on named HTTP listeners."""

import argparse
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile
import time


proxy = runpy.run_path(str(Path(__file__).with_name("http-inbound-parity.py")))
mtls = runpy.run_path(str(Path(__file__).with_name("controller-mtls-parity.py")))
rotation = runpy.run_path(str(Path(__file__).with_name("controller-cert-rotation-parity.py")))
LOOPBACK = proxy["LOOPBACK"]
daemon, free_ports, send_connect, serving, tcp_echo = (
    proxy[name] for name in ("daemon", "free_ports", "send_connect", "serving", "tcp_echo")
)


def context(bundle, client, version):
    ctx = ssl.create_default_context(cafile=bundle)
    ctx.minimum_version = ctx.maximum_version = version
    if client is not None:
        ctx.load_cert_chain(*client)
    return ctx


def connect_tcp(port, ctx):
    stream = socket.create_connection((LOOPBACK, port), timeout=2)
    try:
        return ctx.wrap_socket(stream, server_hostname=LOOPBACK)
    except BaseException:
        stream.close()
        raise


def connect_status(stream, target, use_password):
    credential = proxy["credentials"]("named", "password") if use_password else None
    send_connect(stream, target, credential=credential)
    with stream.makefile("rb") as reply:
        line = reply.readline()
        if not line:
            return None
        status = int(line.split()[1])
        http.client.parse_headers(reply)
    if status == 200:
        tcp_echo(stream, b"A", b"TLS proxy connection")
    return status


def exchange(port, ctx, target, use_password=True):
    try:
        with connect_tcp(port, ctx) as stream:
            peer = stream.getpeercert(binary_form=True)
            status = connect_status(stream, target, use_password)
            return (peer, status) if status is not None else None
    except (ssl.SSLError, ConnectionError):
        return None


def exercise(binary, tcp, bundle, server, next_server, authority, authorized, foreign, env=None):
    target = f"{LOOPBACK}:{tcp.server_address[1]}"
    ctl, mixed, rotating, inline, partial, *ports = free_ports(11)
    cases = (
        ("request", "", (200, 200, 200)),
        ("require-any", "missing.pem", (None, 200, 200)),
        ("verify-if-given", "client-ca.pem", (200, 200, None)),
        ("", "client-ca.pem", (None, 200, None)),
        ("verify-if-given", "invalid-ca.pem", (200, None, None)),
        ("require-and-verify", "missing.pem", (None, None, None)),
    )
    original_cert, original_key = server
    replacement_cert, replacement_key = next_server
    old_identity = ssl.PEM_cert_to_DER_cert(original_cert.read_text())
    new_identity = ssl.PEM_cert_to_DER_cert(replacement_cert.read_text())
    assert old_identity != new_identity
    fixtures = {
        "server.pem": original_cert.read_bytes(),
        "server.key": original_key.read_bytes(),
        "client-ca.pem": authority.read_bytes(),
        "invalid-ca.pem": b"not a certificate\n",
    }
    template = {
        "type": "http", "listen": LOOPBACK, "certificate": "server.pem", "private-key": "server.key",
        "users": [{"username": "named", "password": "password"}],
    }
    listeners = [
        template | {"name": "Rotate", "port": rotating, "client-auth-type": "require-and-verify",
                    "client-auth-cert": "client-ca.pem"},
        template | {"name": "Inline", "port": inline, "certificate": original_cert.read_text(),
                    "private-key": original_key.read_text(), "client-auth-cert": authority.read_text()},
        template | {"name": "Partial", "port": partial, "private-key": ""},
    ]
    for port, (mode, ca, _) in zip(ports, cases, strict=True):
        listeners.append(template | {"name": f"TLS-{port}", "port": port,
                                    "client-auth-cert": ca, "client-auth-type": mode})
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
rules: ["MATCH,DIRECT"]
listeners: {json.dumps(listeners)}
"""
    with daemon(binary, config, ctl, mixed, fixtures, env=env) as home:
        proxy["tunnel"]["check_config"](binary, home, config, env=env)
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            clients = [context(bundle, client, version) for client in (None, authorized, foreign)]
            for port, (mode, ca, expected) in zip(ports, cases, strict=True):
                observed = [exchange(port, ctx, target) for ctx in clients]
                expected_pairs = [(old_identity, status) if status else None for status in expected]
                assert observed == expected_pairs, (binary, version.name, mode, ca, observed)
            assert exchange(inline, clients[0], target) is None
            assert exchange(inline, clients[1], target) == (old_identity, 200)
            assert exchange(inline, clients[1], target, use_password=False) == (old_identity, 407)
            assert exchange(inline, clients[2], target) is None

        with socket.create_connection((LOOPBACK, partial), timeout=2) as stream:
            assert connect_status(stream, target, True) == 200

        ctx = context(bundle, authorized, ssl.TLSVersion.TLSv1_3)
        with connect_tcp(rotating, ctx) as existing:
            assert existing.getpeercert(binary_form=True) == old_identity
            assert connect_status(existing, target, True) == 200
            rotation["replace"](home / "server.pem", replacement_cert.read_bytes())
            for _ in range(5):
                assert exchange(rotating, ctx, target) == (old_identity, 200)
                time.sleep(0.025)
            rotation["replace"](home / "server.key", replacement_key.read_bytes())
            for _ in range(100):
                if exchange(rotating, ctx, target) == (new_identity, 200):
                    break
                time.sleep(0.03)
            else:
                raise AssertionError("replacement key pair did not take effect")
            tcp_echo(existing, b"A", b"established stream after certificate rotation")
            rotation["replace"](home / "server.key", b"broken key")
            for _ in range(5):
                assert exchange(rotating, ctx, target) == (new_identity, 200)
                time.sleep(0.025)
    print(f"{binary}: named HTTP TLS 1.2/1.3, mTLS policies, inline keys and certificate rotation passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-http-tls-")))
        server = stack.enter_context(mtls["provider"]["loopback_certificate"]())
        next_server = stack.enter_context(mtls["provider"]["loopback_certificate"]())
        authority, authorized, foreign = mtls["credentials"](temp)
        bundle = temp / "trusted.pem"
        bundle.write_bytes(server[0].read_bytes() + next_server[0].read_bytes())
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), proxy["tunnel"]["TcpEcho"])
        tcp.tag = b"A"
        stack.enter_context(serving(tcp))
        for binary in (args.original, args.build):
            exercise(binary, tcp, bundle, server, next_server, authority, authorized, foreign)
        if args.front_door:
            fallback = temp / "fallback.jsonl"
            exercise(args.front_door, tcp, bundle, server, next_server, authority, authorized, foreign,
                     {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
