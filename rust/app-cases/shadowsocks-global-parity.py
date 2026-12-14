#!/usr/bin/env python3
"""Compare top-level ss-config startup and controller lifecycle with mihomo."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
from urllib.parse import quote, quote_from_bytes


cases = Path(__file__).resolve().parent
named = runpy.run_path(str(cases / "shadowsocks-inbound-parity.py"))
udp_suite = runpy.run_path(str(cases / "shadowsocks-udp-parity.py"))
socks = named["socks"]
daemon, free_ports, request, serving, target, exchange, start_client = (
    socks[name] for name in ("daemon", "free_ports", "request", "serving", "target", "exchange", "start_client")
)
LOOPBACK = named["LOOPBACK"]
proxy_client, select, session, tcp_echo = (
    named[name] for name in ("proxy_client", "select", "session", "tcp_echo")
)
START_PASSWORD = "fixture:@<>＋"
SS2022_KEY = udp_suite["PSK16"]
BINARY_PASSWORD = b"binary:\xe2\x82\xff@\x00"


def profile(method, password, listen):
    return f"ss://{quote(method, safe='')}:{quote(password, safe='')}@{listen}"


def binary_traffic(port, tcp, udp):
    key = hashlib.md5(BINARY_PASSWORD).hexdigest()
    payload = b"packet with a binary password"

    def crypt(iv, data):
        return subprocess.run(
            ["openssl", "enc", "-aes-128-ctr", "-K", key, "-iv", iv.hex()],
            input=data, capture_output=True, check=True,
        ).stdout

    with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
        iv = bytes(range(16))
        stream.sendall(iv + crypt(iv, target(LOOPBACK, tcp) + payload))
        reply = socks["read"](stream, 16 + len(payload))
        assert crypt(reply[:16], reply[16:]) == payload

    with ExitStack() as clients:
        client = start_client(clients)
        iv = bytes(range(16, 32))
        address = target(LOOPBACK, udp)
        client.sendto(iv + crypt(iv, address + payload), (LOOPBACK, port))
        reply, peer = client.recvfrom(65535)
        assert peer == (LOOPBACK, port), peer
        data = crypt(reply[:16], reply[16:])
        assert data.startswith(address) and data[len(address) + 2:] == payload, data


def verify(binary, original, ports, tcp, udp, blocked):
    ctl, mixed, client_ctl, client_mixed, first, second, legacy, current, dummy, named_a, named_b = ports
    listen = f":{first},[::1]:{second}"
    startup = profile("aes-128-gcm", START_PASSWORD, listen)
    replacement = profile("AES-128-CFB", "legacy", f"{LOOPBACK}:{legacy}")
    unknown = profile("unknown-method", "fixture", f"{LOOPBACK}:{legacy}")
    next_config = profile("2022-blake3-aes-128-gcm", SS2022_KEY, f"localhost:{current}")
    plaintext = f"//DUMMY:@{LOOPBACK}:{dummy}/ignored?key=1#fixture"
    named_options = {"type": "shadowsocks", "name": "Named", "listen": LOOPBACK,
                     "cipher": "aes-128-gcm", "password": "named"}

    def config(value, named_port):
        cipher = "DUMMY" if named_port == named_b else named_options["cipher"]
        return f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
allow-lan: false
ss-config: {json.dumps(value)}
listeners: {json.dumps([named_options | {"port": named_port, "cipher": cipher}])}
rules: ["MATCH,DIRECT"]
"""

    nodes = [
        ("startup", first, "aes-128-gcm", START_PASSWORD, LOOPBACK),
        ("startup-v6", second, "aes-128-gcm", START_PASSWORD, "::1"),
        ("legacy", legacy, "aes-128-cfb", "legacy", LOOPBACK),
        ("embedded", legacy, "aes-128-gcm", "alias", LOOPBACK),
        ("current", current, "2022-blake3-aes-128-gcm", SS2022_KEY, LOOPBACK),
        ("dummy", dummy, "none", "placeholder", LOOPBACK),
        ("named-a", named_a, "aes-128-gcm", "named", LOOPBACK),
        ("named-b", named_b, "none", "named", LOOPBACK),
    ]
    proxies = [{"name": name, "type": "ss", "port": port, "cipher": method, "password": key,
                "server": host, "udp": True} for name, port, method, key, host in nodes]
    client = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([node[0] for node in nodes])}}}]
rules: ["MATCH,Choose"]
"""
    snapshots = []

    def active(method="", password="", address=""):
        status, _, state = request(ctl, "GET", "/configs")
        assert status == 200, state
        value = state["ss-config"]
        snapshots.append(value)
        assert isinstance(value, str), value
        if not method:
            assert value == "", value
            return
        settings = json.loads(value)
        assert (settings["Enable"], settings["Listen"], settings["Password"], settings["Cipher"],
                settings["Udp"]) == (True, address, password, method, True), settings

    def traffic(name, port, inbound_name="DEFAULT-SHADOWSOCKS"):
        select(client_ctl, name)
        with proxy_client(client_mixed, tcp, "socks5") as stream, ExitStack() as clients:
            tcp_echo(stream, b"TCP from global profile")
            session(ctl, inbound_name, "tcp", "", "DIRECT", "Match", inbound_port=port)
            client_udp = start_client(clients)
            exchange(client_udp, client_mixed, target(LOOPBACK, udp), b"UDP")
            session(ctl, inbound_name, "udp", "", "DIRECT", "Match", inbound_port=port)

    def closed(port):
        snapshot = socks["controller"]["listener_snapshot"](process, ctl)
        if snapshot:
            assert not snapshot(LOOPBACK, port)[0], (binary, port)
        else:
            named["tunnel"]["closed"](port)

    with tempfile.TemporaryDirectory(prefix="mahoro-ss-config-") as directory:
        fallback = Path(directory, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        named["tunnel"]["check_config"](binary, Path(directory), config(unknown, named_a), env=env)
        with daemon(binary, config(unknown, named_a), ctl, mixed, env=env, with_process=True) as (_, process):
            active()
            closed(legacy)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind((LOOPBACK, legacy))
            with socket.create_connection((LOOPBACK, named_a), timeout=2):
                pass
        with (daemon(binary, config(startup, named_a), ctl, mixed, env=env, with_process=True) as (_, process),
              daemon(original, client, client_ctl, client_mixed)):
            active("aes-128-gcm", START_PASSWORD, listen)
            traffic("startup", first)
            traffic("startup-v6", second)

            assert request(ctl, "PUT", "/configs", {"payload": config(replacement, named_b)})[0] == 204
            active("aes-128-gcm", START_PASSWORD, listen)
            closed(legacy)
            closed(named_a)
            traffic("named-b", named_b, "Named")

            assert request(ctl, "PUT", "/configs?force=true", {"payload": config(replacement, named_b)})[0] == 204
            active("AES-128-CFB", "legacy", f"{LOOPBACK}:{legacy}")
            closed(first)
            traffic("legacy", legacy)

            assert request(ctl, "PATCH", "/configs", {"ss-config": next_config})[0] == 204
            active("2022-blake3-aes-128-gcm", SS2022_KEY, f"localhost:{current}")
            closed(legacy)
            traffic("current", current)
            assert request(ctl, "PATCH", "/configs", {"ss-config": next_config})[0] == 204
            active("2022-blake3-aes-128-gcm", SS2022_KEY, f"localhost:{current}")
            assert request(ctl, "PATCH", "/configs", {"mode": "rule"})[0] == 204
            active()
            closed(current)

            assert request(ctl, "PATCH", "/configs", {"ss-config": plaintext})[0] == 204
            active("DUMMY", "", f"{LOOPBACK}:{dummy}")
            traffic("dummy", dummy)
            assert request(ctl, "PATCH", "/configs", {"ss-config": None})[0] == 204
            active()
            closed(dummy)

            assert request(ctl, "PATCH", "/configs", {"ss-config": replacement})[0] == 204
            assert request(ctl, "PATCH", "/configs", {"ss-config": "ss://%ZZ:bad@:12345"})[0] == 204
            active()
            closed(legacy)

            assert request(ctl, "PATCH", "/configs", {"ss-config": replacement})[0] == 204
            conflict = profile("aes-128-gcm", "busy", f"{LOOPBACK}:{blocked}")
            assert request(ctl, "PATCH", "/configs", {"ss-config": conflict})[0] == 204
            active()
            closed(legacy)
            if binary != original:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as unused:
                    unused.bind((LOOPBACK, blocked))
            traffic("named-b", named_b, "Named")

            alias = profile("AEAD_AES_128_GCM", "alias", f"{LOOPBACK}:{legacy}")
            assert request(ctl, "PATCH", "/configs", {"ss-config": alias})[0] == 204
            active("AEAD_AES_128_GCM", "alias", f"{LOOPBACK}:{legacy}")
            traffic("embedded", legacy)

            encoded = quote_from_bytes(BINARY_PASSWORD, safe="")
            binary_config = f"ss://aes-128-ctr:{encoded}@{LOOPBACK}:{legacy}"
            assert request(ctl, "PATCH", "/configs", {"ss-config": binary_config})[0] == 204
            active("aes-128-ctr", "binary:\ufffd\ufffd\ufffd@\x00", f"{LOOPBACK}:{legacy}")
            binary_traffic(legacy, tcp, udp)
            invalid = {"payload": config(unknown, named_a)}
            assert request(ctl, "PUT", "/configs", invalid)[0] == 204
            active("aes-128-ctr", "binary:\ufffd\ufffd\ufffd@\x00", f"{LOOPBACK}:{legacy}")
            assert request(ctl, "PUT", "/configs?force=true", invalid)[0] == 204
            active()
            closed(legacy)
            traffic("named-a", named_a, "Named")
            assert request(ctl, "PATCH", "/configs", {"ss-config": replacement})[0] == 204
            active("AES-128-CFB", "legacy", f"{LOOPBACK}:{legacy}")
            traffic("legacy", legacy)
            assert request(ctl, "PATCH", "/configs", {"ss-config": unknown})[0] == 204
            active()
            closed(legacy)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: global ss-config TCP/UDP, PATCH, reload, and exact status passed", flush=True)
    return snapshots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    ports = free_ports(11)
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), named["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        blocked = stack.enter_context(socket.create_server((LOOPBACK, 0))).getsockname()[1]
        expected = verify(original, original, ports, tcp, udp, blocked)
        for binary in (args.build, args.front_door):
            if binary:
                actual = verify(str(Path(binary).resolve()), original, ports, tcp, udp, blocked)
                assert actual == expected, (actual, expected)


if __name__ == "__main__":
    main()
