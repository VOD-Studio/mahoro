#!/usr/bin/env python3
"""Compare named proxy transport options in config tests and live controller reloads."""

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
    if protocol == "anytls":
        yield {"certificate": False, "shadow-tls": {}, "allow-insecure": "bad", "padding-scheme": False}, ",".join((
            mismatch("certificate"), missing("shadow-tls", "enable"), mismatch("allow-insecure", "bool", "string"),
            mismatch("padding-scheme")))
        return
    if protocol == "snell":
        yield {"obfs-opts": []}, "'obfs-opts' expected a map, got 'slice'"
        yield {"version": False, "udp": "bad", "res-tls": {}}, ",".join((
            mismatch("version", "int"), mismatch("udp", "bool", "string"), missing("res-tls", "dest, enable, password")))
        return
    if protocol == "shadowsocks":
        yield {"password": False, "users": False, "cipher": False, "mux-option": False, "jls-config": {}}, ",".join((
            mismatch("password"), "'users' expected a map, got 'bool'", mismatch("cipher"),
            "'mux-option' expected a map, got 'bool'", missing("jls-config", "dest, enable, users")))
        yield {"kcp-tun": False}, "'kcp-tun' expected a map, got 'bool'"
        yield {"kcp-tun": []}, "'kcp-tun' expected a map, got 'slice'"
        yield {"kcp-tun": {}}, missing("kcp-tun", "enable")
        yield {"kcp-tun": {"enable": False, "mtu": "0x500"}}, None
        yield {"kcp-tun": {"enable": False, "key": False, "nocomp": "bad", "mtu": "bad"}}, ",".join((
            mismatch("kcp-tun.key"), integer("kcp-tun.mtu", "bad"), mismatch("kcp-tun.nocomp", "bool", "string")))
        yield {"kcp-tun": {"crypt": False, "smuxver": False}, "simple-obfs": False}, ",".join((
            mismatch("kcp-tun.crypt"), mismatch("kcp-tun.smuxver", "int"), missing("kcp-tun", "enable"),
            "'simple-obfs' expected a map, got 'bool'"))
        yield {"kcp-tun": {"enable": True, "ratelimit": "9223372036854775808"}}, integer(
            "kcp-tun.ratelimit", "9223372036854775808", reason="value out of range")
        yield {"simple-obfs": False}, "'simple-obfs' expected a map, got 'bool'"
        yield {"simple-obfs": {"enable": "bad", "mode": False}}, ",".join((
            mismatch("simple-obfs.enable", "bool", "string"), mismatch("simple-obfs.mode")))
        yield {"simple-obfs": {"enable": False, "mode": False}}, mismatch("simple-obfs.mode")
        return
    yield {"reality-config": {"short-id": False, "server-names": [False],
                               "limit-fallback-download": {"burst-bytes-per-sec": "oops"}}}, ",".join((
        "'reality-config.short-id' is not a slice", mismatch("reality-config.server-names[0]"),
        integer("reality-config.limit-fallback-download.burst-bytes-per-sec", "oops", True),
        missing("reality-config", "dest, private-key")))
    yield {"users": False, "certificate": False, "ws-path": False, "jls-config": {}, "shadow-tls": {}}, ",".join((
        "'users' is not a slice", mismatch("ws-path"), mismatch("certificate"), missing("shadow-tls", "enable"),
        missing("jls-config", "dest, enable, users")))
    yield {"mux-option": {"padding": 1, "brutal": {"enabled": 0, "up": 1, "down": 2}}}, None
    yield {"mux-option": False}, "'mux-option' expected a map, got 'bool'"
    yield {"mux-option": {"brutal": "bad"}}, "'mux-option.brutal' expected a map, got 'string'"
    yield {"mux-option": {"padding": "bad", "brutal": {"enabled": "bad", "up": False, "down": {}}}}, ",".join((
        mismatch("mux-option.padding", "bool", "string"), mismatch("mux-option.brutal.enabled", "bool", "string"),
        mismatch("mux-option.brutal.up"), mismatch("mux-option.brutal.down", "string", "map[string]interface {}")))
    if protocol == "trojan":
        yield {"ss-option": {"enabled": 0, "method": "unused", "password": 123}}, None
        yield {"ss-option": []}, "'ss-option' expected a map, got 'slice'"
        yield {"ss-option": {"enabled": "bad", "method": False, "password": []}}, ",".join((
            mismatch("ss-option.enabled", "bool", "string"), mismatch("ss-option.method"),
            mismatch("ss-option.password", "string", "[]interface {}")))
    if protocol == "vmess":
        yield {"tlsmirror-config": {"explicit-nonce-ciphersuites": [None, -1, "0xffff", 65536]}}, None
        yield {"tlsmirror-config": {"primary-key": False, "dest": False, "explicit-nonce-ciphersuites": [False],
                                    "connection-enrolment": False}}, ",".join((
            mismatch("tlsmirror-config.primary-key"), mismatch("tlsmirror-config.dest"),
            mismatch("tlsmirror-config.explicit-nonce-ciphersuites[0]", "uint16"),
            "'tlsmirror-config.connection-enrolment' expected a map, got 'bool'"))
        yield {"tlsmirror-config": {"explicit-nonce-ciphersuites": ["65536", False]}}, integer(
            "tlsmirror-config.explicit-nonce-ciphersuites[0]", "65536", True, "value out of range")
        yield {"tlsmirror-config": {"explicit-nonce-ciphersuites": False}}, (
            "'tlsmirror-config.explicit-nonce-ciphersuites' is not a slice")
        yield {"tlsmirror-config": {"defer-instance-derived-write-time": {"base-nanoseconds": "-1"},
                                    "transport-layer-padding": {"enabled": "bad"},
                                    "connection-enrolment": {"primary-ingress-outbound": False},
                                    "sequence-watermarking-enabled": "bad"}}, ",".join((
            integer("tlsmirror-config.defer-instance-derived-write-time.base-nanoseconds", "-1", True),
            mismatch("tlsmirror-config.transport-layer-padding.enabled", "bool", "string"),
            mismatch("tlsmirror-config.connection-enrolment.primary-ingress-outbound"),
            mismatch("tlsmirror-config.sequence-watermarking-enabled", "bool", "string")))
        yield {"mekya-config": {"packet-writing-buffer": -1, "kcp": {"mtu": -1}}}, None
        yield {"mekya-config": {"enable": "bad", "url": False, "max-request-size": False,
                                "kcp": {"header": False, "mtu": "bad", "read-buffer": False}}}, ",".join((
            mismatch("mekya-config.enable", "bool", "string"), mismatch("mekya-config.url"),
            mismatch("mekya-config.max-request-size", "int"), integer("mekya-config.kcp.mtu", "bad", True),
            mismatch("mekya-config.kcp.read-buffer", "uint32"), mismatch("mekya-config.kcp.header")))
        yield {"mekya-config": {"kcp": False}}, "'mekya-config.kcp' expected a map, got 'bool'"
        yield {"mkcp-config": {"enable": False, "tti": -1, "mtu": "0xff", "read-buffer": 4294967296}}, None
        yield {"mkcp-config": {"tti": "4294967296", "mtu": "-1", "read-buffer": 4294967296}}, ",".join((
            integer("mkcp-config.mtu", "-1", True),
            integer("mkcp-config.tti", "4294967296", True, "value out of range")))
        yield {"mkcp-config": {"congestion": "bad", "header": False}}, ",".join((
            mismatch("mkcp-config.congestion", "bool", "string"), mismatch("mkcp-config.header")))
        yield {"tlsmirror-config": False, "mekya-config": False, "mkcp-config": False, "mux-option": False}, ",".join(
            f"'{key}' expected a map, got 'bool'" for key in (
                "tlsmirror-config", "mekya-config", "mkcp-config", "mux-option"))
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


def fixture(protocol):
    if protocol == "anytls":
        return {"users": {"fixture": "loopback"}, "allow-insecure": True}
    if protocol == "shadowsocks":
        return {"cipher": "aes-128-gcm", "password": "loopback"}
    if protocol == "snell":
        return {"psk": "loopback"}
    return {"users": [USER], "allow-insecure": True, "ws-path": "GET /socket"}


def invalid_layers(protocol):
    for version in (0, 4):
        yield {"shadow-tls": {"enable": True, "version": version}}, f"shadow-tls: unknown protocol version: {version}"
    if protocol == "shadowsocks":
        yield {"simple-obfs": {"enable": True, "mode": "wrong"}}, "unsupported simple obfs mode: wrong"
        yield {"cipher": "wrong"}, "cipher not supported"
        yield {"cipher": "wrong", "users": {"fixture": "loopback"}}, "shadowsocks: users is not supported for method: wrong"


def verify(binary):
    ctl, mixed, port = free_ports(3)
    base = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,DIRECT"]}
    count = 0
    with tempfile.TemporaryDirectory(prefix="mahoro-named-options-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, json.dumps(base), ctl, mixed, env=env) as home:
            for protocol in ("trojan", "vmess", "vless", "anytls", "shadowsocks", "snell"):
                listener = {"name": f"Fixture-{protocol}", "type": protocol, "port": port,
                            "listen": LOOPBACK, **fixture(protocol)}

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
                # A rejected configuration leaves the working listener in place.
                with socket.create_connection((LOOPBACK, port), timeout=4) as stream:
                    if "ws-path" in listener:
                        stream.sendall(b"GET /other HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                        assert stream.makefile("rb").readline().startswith(b"HTTP/1.1 404 ")
                for extra, error in invalid_layers(protocol):
                    reload_config(ctl, payload(extra), None)
                    expected = f"Listener {listener['name']} listen err: {error}"
                    assert expected in (home / "process.log").read_text(), (binary, expected)
                    with socket.socket() as probe:
                        probe.settimeout(2)
                        assert probe.connect_ex((LOOPBACK, port)) != 0
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {count} nested option cases through -t and /configs plus listener startup diagnostics passed", flush=True)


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
