#!/usr/bin/env python3
"""Compare nested VLESS, VMess and Trojan options in config tests and live controller reloads."""

import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile


common = runpy.run_path(str(Path(__file__).with_name("named-http-preselection-parity.py")))
daemon, free_ports, request = (common[key] for key in ("daemon", "free_ports", "request"))
LOOPBACK = "127.0.0.1"
USER = {"username": "fixture", "password": "loopback", "uuid": "4a07b40a-4d43-4136-a19a-e45d2271641a"}


def mismatch(field, expected="string", actual="bool"):
    return f"'{field}' expected type '{expected}', got unconvertible type '{actual}'"


def missing(field, fields):
    return f"'{field}' has unset fields: {fields}"


def integer(field, value, unsigned=False, reason="invalid syntax"):
    parser = "ParseUint" if unsigned else "ParseInt"
    return f"cannot parse '{field}' as int: strconv.{parser}: parsing {json.dumps(value)}: {reason}"


def cases(protocol):
    yield {}, None
    yield {"shadow-tls": None, "res-tls": None, "jls-config": None}, None
    yield {"shadow-tls": {"enable": False, "version": 3}}, None
    yield {"res-tls": {"enable": False, "dest": "", "password": ""}}, None
    yield {"jls-config": {"enable": False, "users": [None], "dest": "", "rate-limit": -1}}, None
    yield {"shadow-tls": False}, "'shadow-tls' expected a map, got 'bool'"
    yield {"shadow-tls": {}}, missing("shadow-tls", "enable")
    yield {"shadow-tls": {"enable": False, "handshake": {}}}, missing("shadow-tls.handshake", "dest")
    yield {"shadow-tls": {"enable": True, "users": [[], False]}}, "'shadow-tls.users[0]' expected a map, got 'slice'"
    yield {"shadow-tls": {"enable": True, "users": [{"password": False}]}}, mismatch("shadow-tls.users[0].password")
    yield {"shadow-tls": {"enable": 0, "version": "bad"}}, integer("shadow-tls.version", "bad")
    yield {"shadow-tls": {"enable": 0, "handshake-for-server-name": {"test": {"proxy": False}}}}, ",".join((
        mismatch("shadow-tls.handshake-for-server-name[test].proxy"),
        missing("shadow-tls.handshake-for-server-name[test]", "dest")))
    yield {"shadow-tls": {"enable": False, "handshake-for-server-name": {"test": None}}}, (
        "filed shadow-tls.handshake-for-server-name[test] invalid")
    yield {"res-tls": {"enable": False}}, missing("res-tls", "dest, password")
    yield {"res-tls": {"enable": True, "dest": "localhost:443"}}, missing("res-tls", "password")
    yield {"res-tls": {"enable": 0, "dest": "", "password": "", "rate-limit": "-1"}}, integer(
        "res-tls.rate-limit", "-1", True)
    yield {"jls-config": {}}, missing("jls-config", "dest, enable, users")
    yield {"jls-config": {"enable": True, "dest": "localhost:443", "users": [{}]}}, missing(
        "jls-config.users[0]", "password, username")
    yield {"jls-config": {"enable": False, "users": False, "alpn": False}}, ",".join((
        "'jls-config.users' is not a slice", "'jls-config.alpn' is not a slice", missing("jls-config", "dest")))
    yield {"jls-config": {"users": [{}, {}], "alpn": [False, False]}}, ",".join((
        missing("jls-config.users[0]", "password, username"), mismatch("jls-config.alpn[0]"),
        missing("jls-config", "dest, enable")))
    yield {"reality-config": {"short-id": False, "server-names": [False],
                               "limit-fallback-download": {"burst-bytes-per-sec": "oops"}}}, ",".join((
        "'reality-config.short-id' is not a slice", mismatch("reality-config.server-names[0]"),
        integer("reality-config.limit-fallback-download.burst-bytes-per-sec", "oops", True),
        missing("reality-config", "dest, private-key")))
    yield {"users": False, "certificate": False, "ws-path": False, "jls-config": {}, "shadow-tls": {}}, ",".join((
        "'users' is not a slice", mismatch("ws-path"), mismatch("certificate"), missing("shadow-tls", "enable"),
        missing("jls-config", "dest, enable, users")))
    if protocol == "vless":
        yield {"xhttp-config": False}, "'xhttp-config' expected a map, got 'bool'"
        yield {"xhttp-config": {"x-padding-key": False}}, mismatch("xhttp-config.x-padding-key")
        yield {"xhttp-config": {"path": "/path", "no-sse-header": "wrong"}}, mismatch(
            "xhttp-config.no-sse-header", "bool", "string")
        yield {"xhttp-config": {"path": False, "host": False, "x-padding-obfs-mode": "bad"}}, ",".join((
            mismatch("xhttp-config.path"), mismatch("xhttp-config.host"), mismatch(
                "xhttp-config.x-padding-obfs-mode", "bool", "string")))


def reload_config(ctl, contents, expected):
    status, _, data = request(ctl, "PUT", "/configs", {"payload": contents})
    if expected:
        assert (status, data) == (400, {"message": expected}), (status, data, expected)
    else:
        assert status == 204, (status, data)


def verify(binary):
    ctl, mixed, port = free_ports(3)
    base = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,DIRECT"]}
    count = 0
    with tempfile.TemporaryDirectory(prefix="mahoro-named-options-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, json.dumps(base), ctl, mixed, env=env) as home:
            for protocol in ("trojan", "vmess", "vless"):
                listener = {"name": "Fixture", "type": protocol, "port": port, "listen": LOOPBACK,
                            "users": [USER], "allow-insecure": True, "ws-path": "GET /socket"}

                def payload(extra):
                    return json.dumps(base | {"listeners": [listener | extra]})

                for extra, diagnostic in cases(protocol):
                    body = payload(extra)
                    expected = "listener 0: " + diagnostic if diagnostic else None
                    result = subprocess.run([binary, "-t", "-d", directory, "-f", "-"], input=body, text=True,
                                            capture_output=True, env={**os.environ, **env}, timeout=10)
                    output = result.stdout + result.stderr
                    messages = [json.loads(line.split(" msg=", 1)[1]) for line in output.splitlines()
                                if ' msg="listener 0:' in line]
                    assert result.returncode == int(bool(expected)), (binary, protocol, extra, output)
                    assert messages == ([expected] if expected else []), (binary, protocol, extra, messages, expected)
                    reload_config(ctl, body, expected)
                    count += 1
                # A rejected configuration leaves the working WebSocket service in place.
                with socket.create_connection((LOOPBACK, port), timeout=4) as stream:
                    stream.sendall(b"GET /other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    assert stream.makefile("rb").readline().startswith(b"HTTP/1.1 404 ")
                for version in (0, 4):
                    reload_config(ctl, payload({"shadow-tls": {"enable": True, "version": version}}), None)
                    assert f"Listener Fixture listen err: shadow-tls: unknown protocol version: {version}" in (
                        home / "process.log").read_text()
                    with socket.socket() as probe:
                        probe.settimeout(2)
                        assert probe.connect_ex((LOOPBACK, port)) != 0
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {count} nested option cases through -t and /configs plus invalid listener versions passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    for path in (args.original, args.build, args.front_door):
        if path:
            verify(str(Path(path).resolve(strict=True)))


if __name__ == "__main__":
    main()
