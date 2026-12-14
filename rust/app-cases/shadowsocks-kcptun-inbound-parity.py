#!/usr/bin/env python3
"""Compare named Shadowsocks Kcptun listeners, UoT, and reload on loopback."""

import argparse
from contextlib import ExitStack, contextmanager
import errno
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
outbound = runpy.run_path(str(CASES / "shadowsocks-kcptun-parity.py"))
socks = outbound["socks"]
LOOPBACK, daemon, free_ports, proxy_client, request, serving, ready = (
    outbound[name] for name in ("LOOPBACK", "daemon", "free_ports", "proxy_client", "request", "serving", "ready")
)
NAME = "KcpTunIn"
USER = "local-kcp-user"
PASSWORD = "local kcptun inbound SS fixture"
KEY = "local kcptun listener fixture key"
PASSTHROUGH = {"crypt": "null", "nocomp": True, "datashard": -1, "parityshard": -1,
               "framesize": 2048, "smuxbuf": 1025, "streambuf": 257,
               "keepalive": 1, "mode": "fast3", "acknodelay": True}
V2_OPTIONS = {"key": KEY, **outbound["V2_OPTIONS"]}
RATE_OPTIONS = {"key": KEY, "ratelimit": outbound["RATE_LIMIT"]}
LARGE_SEND_WINDOW = {"key": KEY, **outbound["LARGE_SEND_WINDOW"]}
AES_GCM_OPTIONS = {"key": KEY, "crypt": outbound["AES_GCM_MODE"]}
ENCRYPTED_PROFILES = tuple(
    ({"key": KEY, "crypt": crypt}, version)
    for version, crypt in enumerate(outbound["AES_CFB_MODES"], start=1)
) + (
    (AES_GCM_OPTIONS, 1),
    (AES_GCM_OPTIONS, 2),
    (AES_GCM_OPTIONS | {"crypt": outbound["AES_GCM_MODE"].upper()}, 2),
) + tuple(({"key": KEY, **options}, version) for _, options, version in outbound["PACKET_CIPHER_PROFILES"])


def listener(port, options, password=PASSWORD):
    return {"name": NAME, "type": "shadowsocks", "listen": LOOPBACK, "port": port,
            "cipher": "aes-128-gcm", "users": {USER: password},
            "udp": options.get("crypt") == "null",
            "kcp-tun": {"enable": True, **options}}


def node(name, port, options, password=PASSWORD, version=1):
    return {"name": name, "type": "ss", "server": LOOPBACK, "port": port,
            "cipher": "aes-128-gcm", "password": password, "udp": True,
            "plugin": "kcptun", "plugin-opts": options, "udp-over-tcp-version": version}


def exchange(stream, payload):
    stream.sendall(payload)
    assert socks["read"](stream, len(payload)) == payload


def rows(ctl, port):
    results = [item for item in (socks["snapshot"](ctl)["connections"] or [])
               if item["metadata"]["inboundName"] == NAME]
    for item in results:
        metadata = item["metadata"]
        assert metadata["type"] == "ShadowSocks", item
        assert (metadata["inboundUser"], metadata["inboundPort"]) == (USER, str(port)), item
        assert item["chains"] == ["DIRECT"] and item["rule"] == "InUser", item
    return results


def wait_rows(ctl, port, predicate):
    deadline = time.monotonic() + 4
    while True:
        current = rows(ctl, port)
        if predicate(current):
            return current
        assert time.monotonic() < deadline, current
        time.sleep(0.02)


def assert_udp_only(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=1):
            raise AssertionError("Kcptun unexpectedly opened a TCP listener")
    except ConnectionRefusedError:
        pass


@contextmanager
def setup(server_binary, client_binary, health, options, version, *, rotate=False, udp_relay=None,
          client_options=None, replacement_options=None):
    ctl, mixed, client_ctl, client_mixed, port = free_ports(5)
    server = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
              "listeners": [listener(port, options)],
              "rules": [f"DST-PORT,{health},DIRECT", f"IN-USER,{USER},DIRECT", "MATCH,REJECT"]}
    if client_options is None:
        client_options = {key: value for key, value in options.items() if key != "ratelimit"}
    nodes = [node("Before", port, client_options, version=version)]
    rotated_options = (options if replacement_options is None else replacement_options) | {
        "key": "rotated local kcptun fixture key", "smuxbuf": 4097, "streambuf": 257}
    rotated_password = "rotated local Shadowsocks fixture password"
    if rotate:
        nodes.append(node("After", port, rotated_options, rotated_password, version))
    client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
              "proxy-groups": [{"name": "UseKcp", "type": "select", "proxies": [p["name"] for p in nodes]}],
              "rules": [f"DST-PORT,{health},DIRECT", "MATCH,UseKcp"]}
    with tempfile.TemporaryDirectory(prefix="mahoro-kcptun-named-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server_binary, json.dumps(server), ctl, mixed, env=env))
        ready(mixed, health)
        if udp_relay is not None:
            relay_port = stack.enter_context(udp_relay(port))
            for proxy in nodes:
                proxy["port"] = relay_port
        stack.enter_context(daemon(client_binary, json.dumps(client), client_ctl, client_mixed, env=env))
        ready(client_mixed, health)
        assert_udp_only(port)
        replacement = server | {"listeners": [listener(port, rotated_options, rotated_password)]}
        yield ctl, client_ctl, client_mixed, port, replacement
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def verify_profile(server, client, endpoints, options, version):
    tcp, udp, health = endpoints
    rate = options.get("ratelimit", 0)
    with setup(server, client, health, options, version) as (ctl, _, mixed, port, _), ExitStack() as stack:
        first = stack.enter_context(proxy_client(mixed, tcp, "socks5"))
        payload = bytes(range(256)) * 516
        started = time.monotonic()
        exchange(first, payload)
        if rate:
            outbound["assert_pacing"](started, len(payload), rate)

        udp_client = socks["start_client"](stack, seconds=5)
        dst = socks["target"](LOOPBACK, udp)
        initial_source = socks["exchange"](udp_client, mixed, dst, b"first UoT request")
        flows = wait_rows(ctl, port, lambda rows: len(rows) == 2)
        assert {item["metadata"]["network"] for item in flows} == {"tcp", "udp"}, flows
        assert len({item["metadata"]["sourcePort"] for item in flows}) == 1, flows

        tcp_id = next(item["id"] for item in flows if item["metadata"]["network"] == "tcp")
        assert request(ctl, "DELETE", f"/connections/{tcp_id}")[0] == 204
        first.settimeout(4)
        try:
            assert first.recv(1) == b"", "closed TCP child still returned data"
        except ConnectionResetError:
            pass
        wait_rows(ctl, port, lambda rows: tcp_id not in {item["id"] for item in rows})
        assert socks["exchange"](udp_client, mixed, dst, bytes(range(256)) * 4) == initial_source
        with proxy_client(mixed, tcp, "socks5") as next_stream:
            exchange(next_stream, b"subsequent TCP child")
    smux_version = options.get("smuxver", 1)
    pacing = f", rate {rate} B/s" if rate else ""
    send_window = f", send window {options['sndwnd']}" if "sndwnd" in options else ""
    crypt = options.get("crypt", "aes")
    fec = "off" if options.get("datashard", 10) < 0 else "on"
    print(f"{Path(server).name} <- {Path(client).name}: SMUX v{smux_version}, crypt {crypt}, FEC {fec}{pacing}{send_window}, "
          f"TCP, UoT v{version}, UDP-only binding and child close passed", flush=True)


def verify_reload(server, client, endpoints, options):
    tcp, udp, health = endpoints
    with setup(server, client, health, options, 2, rotate=True) as (ctl, client_ctl, mixed, port, replacement):
        with proxy_client(mixed, tcp, "socks5") as previous:
            exchange(previous, b"established before named listener reload")
            old, = wait_rows(ctl, port, lambda rows: len(rows) == 1)
            result = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(replacement)})
            assert result[0] == 204, result
            wait_rows(ctl, port, lambda rows: old["id"] not in {item["id"] for item in rows})
            assert_udp_only(port)

            assert request(client_ctl, "PUT", "/proxies/UseKcp", {"name": "After"})[0] == 204
            with proxy_client(mixed, tcp, "socks5") as next_stream, ExitStack() as stack:
                exchange(next_stream, b"same named port after KCP and SS key rotation")
                if options.get("smuxver") == 2:
                    exchange(next_stream, bytes(range(256)) * 12)
                udp_client = socks["start_client"](stack, seconds=5)
                socks["exchange"](udp_client, mixed, socks["target"](LOOPBACK, udp), b"UoT after reload")
                current = wait_rows(ctl, port, lambda rows: len(rows) == 2)
                assert all(item["id"] != old["id"] for item in current), current
    smux_version = options.get("smuxver", 1)
    print(f"{Path(server).name} <- {Path(client).name}: SMUX v{smux_version} same-port reload applied receive limits and rotated keys", flush=True)


def verify_invalid_smux(server, client, endpoints, *, inbound):
    tcp, _, health = endpoints
    controller = outbound["controller"]
    for invalid, reason in outbound["INVALID_SMUX"]:
        server_options, client_options = (invalid, {}) if inbound else ({}, invalid)
        with setup(server, client, health, server_options, 1, rotate=True, client_options=client_options,
                   replacement_options={}) as (ctl, client_ctl, mixed, port, replacement):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                try:
                    probe.bind((LOOPBACK, port))
                except OSError as error:
                    assert error.errno == errno.EADDRINUSE, error
                else:
                    raise AssertionError(f"missing UDP listener for {invalid}")
            if inbound:
                with proxy_client(mixed, tcp, "socks5") as stream:
                    stream.settimeout(0.25)
                    stream.sendall(b"invalid SMUX carrier")
                    try:
                        assert not stream.recv(1), invalid
                    except (TimeoutError, ConnectionResetError):
                        pass
            else:
                with controller["websocket"](client_ctl, "/logs?level=warning",
                                             auth=controller["BEARER"]) as receive:
                    with proxy_client(mixed, tcp, "socks5") as stream:
                        stream.sendall(b"invalid SMUX options")
                        event = receive()
                        assert event["type"] == "warning", event
                        assert event["payload"].endswith(f"{LOOPBACK}:{port} connect error: {reason}"), event
            assert not rows(ctl, port)
            result = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(replacement)})
            assert result[0] == 204, result
            assert request(client_ctl, "PUT", "/proxies/UseKcp", {"name": "After"})[0] == 204
            with proxy_client(mixed, tcp, "socks5") as stream:
                exchange(stream, b"valid stream on the same port after SMUX rejection")
    side = "listener" if inbound else "outbound"
    print(f"{Path(server).name} <- {Path(client).name}: {len(outbound['INVALID_SMUX'])} {side} SMUX "
          "errors deferred to the carrier, followed by successful same-port reload", flush=True)


def verify_unsupported(binary):
    cases = [({"rcvwnd": 4294967296}, "Shadowsocks kcp-tun receive window is unavailable")]
    with tempfile.TemporaryDirectory(prefix="mahoro-kcptun-unsupported-") as directory:
        path = Path(directory, "config.yaml")
        port, = free_ports(1)
        for options, expected in cases:
            config = {"mode": "direct", "listeners": [listener(port, options)]}
            path.write_text(json.dumps(config))
            result = subprocess.run([binary, "-d", directory, "-f", str(path)],
                                    capture_output=True, text=True, timeout=5)
            assert result.returncode != 0 and result.stderr.rstrip().endswith(expected), (options, result)
    print(f"{Path(binary).name}: {len(cases)} unsupported listener settings reported explicitly", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    if args.front_door:
        os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with ExitStack() as stack:
        endpoints = (
            stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), outbound["TcpEcho"]))),
            stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"]))),
            stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), outbound["TcpEcho"]))),
        )
        native = [str(Path(path).resolve()) for path in (args.build, args.front_door) if path]
        for server in [original, *native]:
            verify_invalid_smux(server, original, endpoints, inbound=True)
            verify_invalid_smux(original, server, endpoints, inbound=False)
            verify_profile(server, original, endpoints, {"key": KEY}, 1)
            verify_profile(server, original, endpoints, PASSTHROUGH, 2)
            verify_reload(server, original, endpoints, {"key": KEY})
            verify_profile(server, original, endpoints, V2_OPTIONS, 2)
            verify_reload(server, original, endpoints, V2_OPTIONS)
            verify_profile(server, original, endpoints, RATE_OPTIONS, 2)
            verify_profile(server, original, endpoints, LARGE_SEND_WINDOW, 2)
            for options, version in ENCRYPTED_PROFILES:
                verify_profile(server, original, endpoints, options, version)
        for client in native:
            verify_profile(original, client, endpoints, V2_OPTIONS, 2)
            verify_profile(original, client, endpoints, LARGE_SEND_WINDOW, 2)
            for options, version in ENCRYPTED_PROFILES:
                verify_profile(original, client, endpoints, options, version)
        if native:
            verify_profile(original, native[0], endpoints, {"key": KEY}, 1)
            verify_profile(original, native[0], endpoints, PASSTHROUGH, 2)
        if args.build:
            verify_profile(native[0], native[0], endpoints, {"key": KEY}, 2)
            verify_profile(native[0], native[0], endpoints, V2_OPTIONS, 2)
            verify_profile(native[0], native[0], endpoints, LARGE_SEND_WINDOW, 2)
            for options, version in ENCRYPTED_PROFILES:
                verify_profile(native[0], native[0], endpoints, options, version)
            verify_unsupported(native[0])


if __name__ == "__main__":
    main()
