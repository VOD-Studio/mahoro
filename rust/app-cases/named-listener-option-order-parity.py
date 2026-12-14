#!/usr/bin/env python3
"""Compare declaration-order diagnostics for named listeners and rejected reloads."""

import argparse
import base64
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


options = runpy.run_path(str(Path(__file__).with_name("named-proxy-transport-options-parity.py")))
LOOPBACK, daemon, free_ports, request = (options[key] for key in ("LOOPBACK", "daemon", "free_ports", "request"))
TLS = {"certificate": False, "private-key": False, "client-auth-type": False, "client-auth-cert": False, "ech-key": False}


def cases():
    for protocol in ("http", "socks", "mixed"):
        yield protocol, {"reality-config": False, **TLS, "users": False, "udp": "bad"}
        yield protocol, {"reality-config": {}, "certificate": False, "users": [{}], "routing-mark": "bad"}
        yield protocol, {"users": [{"password": False}], "client-auth-type": False, "reality-config": []}
    yield "trusttunnel", {"network": False, "bbr-profile": False, "congestion-controller": False, "cwnd": False,
                          "users": False, **TLS}
    yield "trusttunnel", {"network": [False], "certificate": False, "cwnd": "oops", "users": [{}]}

    for protocol in ("tuic", "shadowquic"):
        common = {"alpn": [123, False], "congestion-controller": False, "max-idle-time": "not-ms",
                  "cwnd": False, "bbr-profile": False, "mux-option": {"padding": "bad"}, "listen": False}
        if protocol == "tuic":
            yield protocol, {**common, **TLS, "users": [], "token": "scalar",
                             "authentication-timeout": False, "max-udp-relay-packet-size": "1.5"}
            yield protocol, {"users": {"key": None}, "token": [1, {}], "alpn": {}}
            yield protocol, {"users": {"key": False}, "token": [{}], "max-idle-time": "9223372036854775808"}
            yield protocol, {"users": False, "token": False, **TLS, "cwnd": "x", "authentication-timeout": "x"}
        else:
            yield protocol, {**common, "users": [{}], "jls-upstream": [], "quic-versions": [False],
                             "zero-rtt": "bad", "up": False, "down": False, "ignore-client-bandwidth": "bad",
                             "max-datagram-frame-size": "1.5", "recv-window-conn": False, "recv-window": False,
                             "disable-mtu-discovery": "bad"}
            yield protocol, {"jls-upstream": {"rate-limit": "18446744073709551616", "sni": []}, "alpn": "h3",
                             "max-idle-time": "9223372036854775808", "cwnd": "bad", "recv-window": "1.5"}
            yield protocol, {"users": False, "up": {}, "max-datagram-frame-size": False, "recv-window-conn": []}
            yield protocol, {"jls-upstream": False, "zero-rtt": "bad", "cwnd": "9223372036854775808"}

    invalid_realm = {"enable": "bad", "server-url": False, "token": False, "realm-id": False,
                     "stun-servers": [1, False], "sni": False, "skip-cert-verify": "bad", "name-cert-verify": False,
                     "fingerprint": False, "certificate": False, "private-key": False, "alpn": [False], "proxy": False}
    yield "hysteria2", {"users": [], "obfs": False, "obfs-password": False, "obfs-min-packet-size": "bad",
                        "obfs-max-packet-size": False, **TLS, "max-idle-time": False, "alpn": "h3",
                        "up": False, "down": False, "ignore-client-bandwidth": "bad", "masquerade": False,
                        "cwnd": False, "bbr-profile": False, "udp-mtu": False, "mux-option": [],
                        "realm-opts": invalid_realm, "initial-stream-receive-window": False,
                        "max-stream-receive-window": "bad", "initial-connection-receive-window": False,
                        "max-connection-receive-window": "-1", "routing-mark": "bad"}
    yield "hysteria2", {"realm-opts": {**invalid_realm, "enable": False}, "users": {"a": None}}
    yield "hysteria2", {"realm-opts": [], "users": {"a": []}, "alpn": [1, False], "cwnd": "1.5"}
    yield "hysteria2", {"realm-opts": {"enable": True, "stun-servers": "local", "alpn": "x"},
                        "udp-mtu": "9223372036854775808", "max-connection-receive-window": "18446744073709551616"}
    yield "hysteria2", {"realm-opts": {"SERVER_URL": False, "ALPN": [[]]}, "initial-stream-receive-window": "-1"}
    yield "hysteria2-realm", {"token": False, "max-realms": False, "max-realms-per-ip": False,
                              "trusted-proxy-header": False, "realm-name-pattern": False, **TLS, "alpn": False}
    yield "hysteria2-realm", {"max-realms": "bad", "max-realms-per-ip": "9223372036854775808",
                              "alpn": ["h2", {}], "certificate": False, "routing-mark": "oops"}
    yield "hysteria2-realm", {"token": False, "realm-name-pattern": [], "alpn": "h2"}


def check(binary, directory, env, raw):
    config = Path(directory, "config.yaml")
    config.write_bytes(raw)
    message = None
    for source, args, stdin in (
        ("file", ["-f", config], None),
        ("stdin", ["-f", "-"], raw),
        ("base64", ["-config", base64.b64encode(raw).decode()], None),
    ):
        result = subprocess.run([binary, "-t", "-d", directory, *args], input=stdin, capture_output=True,
                                env={**os.environ, **env}, timeout=10)
        output = (result.stdout + result.stderr).decode()
        details = [json.loads(line.split(" msg=", 1)[1]) for line in output.splitlines() if ' msg="listener 0:' in line]
        assert result.returncode == 1 and len(details) == 1, (binary, source, raw, output)
        if message is not None:
            assert message == details[0], (source, raw, message, details)
        message, = details
    return message


def verify(binary, expected=None):
    ctl, mixed, port = free_ports(3)
    base = {"mixed-port": mixed, "rules": ["MATCH,DIRECT"], "log-level": "warning"}
    good = {"type": "vless", "allow-insecure": True, "name": "Keep", "listen": LOOPBACK, "port": port,
            "users": [options["USER"]], "ws-path": "/ws"}
    results = []
    with tempfile.TemporaryDirectory(prefix="mahoro-listener-order-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, json.dumps(base | {"listeners": [good]}), ctl, mixed, env=env):
            with closing(http.client.HTTPConnection(LOOPBACK, port, timeout=4)) as stream:
                stream.connect()
                held = stream.sock
                for protocol, extras in cases():
                    entry = {"type": protocol, "name": "Invalid", "listen": LOOPBACK, "port": port, **extras}
                    payload = json.dumps(base | {"listeners": [entry]})
                    message = check(binary, directory, env, payload.encode())
                    if expected is not None:
                        assert message == expected[len(results)], (binary, entry, expected[len(results)], message)
                    options["reload_config"](ctl, payload, message)
                    stream.request("GET", "/other")
                    reply = stream.getresponse()
                    assert reply.status == 404 and reply.read() == b"404 page not found\n"
                    assert stream.sock is held
                    results.append(message)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(results)} ordered errors matched through file, stdin, Base64 and /configs", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    expected = verify(str(Path(args.original).resolve(strict=True)))
    for path in (args.build, args.front_door):
        if path:
            assert verify(str(Path(path).resolve(strict=True)), expected) == expected


if __name__ == "__main__":
    main()
