#!/usr/bin/env python3
"""Compare top-level vmess-config traffic and controller lifecycle with mihomo."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
from urllib.parse import quote, quote_from_bytes
import uuid


CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "vmess-inbound-parity.py"))
LOOPBACK, daemon, serving, free_ports, config, request = (
    named[key] for key in ("LOOPBACK", "daemon", "serving", "free_ports", "config", "request")
)
udp = named["udp"]
mux = named["mux"]
USER = "vmess<测试>&+"
PASSWORD = "name:local@fixture+"
BINARY_PASSWORD = b"second\xe2\x82\xff"
REPLACEMENT_UUID = "7acf199c-b552-4549-9397-0ccf80958744"


def mapped_uuid(value):
    return str(uuid.UUID(bytes=hashlib.sha1(bytes(16) + value).digest()[:16], version=5))


def profile(address, username, password):
    return f"vmess://{quote(username, safe='')}:{quote_from_bytes(password, safe='')}@{address}"


def verify(binary, original, ports, tcp_port, udp_port, occupied):
    ctl, mixed, client_ctl, client_mixed, first, second, replacement, empty, spare = ports
    primary = f"{LOOPBACK}:{first},[::1]:{second}"
    remote = f"{LOOPBACK}:{replacement}"
    without_user = f"{LOOPBACK}:{empty}"
    startup = profile(primary, USER, PASSWORD.encode()) + "/ignored?query=%not-checked#fragment"
    change = profile(remote, "new", REPLACEMENT_UUID.encode())
    binary_config = profile(remote, "bytes", BINARY_PASSWORD)
    rules = [f"IN-USER,{USER},DIRECT", "IN-USER,new,DIRECT", "IN-USER,bytes,DIRECT", "MATCH,DIRECT"]

    def server(value):
        return config(mixed, rules=rules, **{"vmess-config": value})

    nodes = [
        ("AEAD", LOOPBACK, first, PASSWORD, 0), ("Legacy", LOOPBACK, first, PASSWORD, 1),
        ("IPv6", "::1", second, PASSWORD, 1), ("Replacement", LOOPBACK, replacement, REPLACEMENT_UUID, 1),
        ("Binary", LOOPBACK, replacement, mapped_uuid(BINARY_PASSWORD), 0),
        ("Empty", LOOPBACK, empty, mapped_uuid(b""), 1),
    ]
    proxies = [{"name": name, "type": "vmess", "server": host, "port": port, "uuid": credential,
                "alterId": alter_id, "cipher": "aes-128-gcm", "udp": True}
               for name, host, port, credential, alter_id in nodes]
    client = config(client_mixed, proxies=proxies, rules=["MATCH,Route"], **{
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node[0] for node in nodes]}],
    })
    snapshots = []

    def active(address=None, username="", password=""):
        status, _, state = request(ctl, "GET", "/configs")
        assert status == 200, state
        result = state["vmess-config"]
        snapshots.append(result)
        if address is None:
            assert result == "", result
        else:
            state = json.loads(result)
            assert state["Enable"] is True and state["Listen"] == address, state
            assert state["Users"] == [{"Username": username, "UUID": password, "AlterID": 1}], state

    def select(name):
        assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204

    def traffic(name, port, user):
        select(name)
        route = "InUser" if user else "Match"
        with mux["grpc"]["tunnel"](client_mixed, tcp_port, b"top-level VMess"), ExitStack() as clients:
            channel = udp["start_client"](clients, seconds=5)
            udp["exchange"](channel, client_mixed, udp["target"](LOOPBACK, udp_port), b"VMess UDP")
            rows = [row for row in named["flows"](ctl) if row["metadata"]["inboundPort"] == str(port)]
            assert sorted(row["metadata"]["network"] for row in rows) == ["tcp", "udp"], rows
            for row in rows:
                meta = row["metadata"]
                assert (meta["type"], meta["inboundName"], meta["inboundUser"], row["rule"], row["chains"]) == (
                    "Vmess", "DEFAULT-VMESS", user, route, ["DIRECT"],
                ), row
        assert request(ctl, "DELETE", "/connections")[0] == 204

    def patch(value):
        assert request(ctl, "PATCH", "/configs", {"vmess-config": value})[0] == 204

    closed = mux["trojan"]["tunnel"]["closed"]
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-config-") as directory:
        fallback = Path(directory, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(binary, server(startup), ctl, mixed, env=env),
              daemon(original, client, client_ctl, client_mixed)):
            active(primary, USER, PASSWORD)
            traffic("AEAD", first, USER)
            traffic("Legacy", first, USER)
            traffic("IPv6", second, USER)
            assert request(ctl, "PUT", "/configs", {"payload": server(change)})[0] == 204
            active(primary, USER, PASSWORD)
            closed(replacement)

            select("Legacy")
            with mux["grpc"]["tunnel"](client_mixed, tcp_port, b"before reload") as stream:
                assert request(ctl, "PUT", "/configs?force=true", {"payload": server(change)})[0] == 204
                active(remote, "new", REPLACEMENT_UUID)
                closed(first)
                stream.sendall(b"after reload")
                assert mux["read"](stream, 12) == b"after reload"
            traffic("Replacement", replacement, "new")

            patch(binary_config)
            active(remote, "bytes", "second\ufffd\ufffd\ufffd")
            traffic("Binary", replacement, "bytes")
            patch(binary_config)
            active(remote, "bytes", "second\ufffd\ufffd\ufffd")
            assert request(ctl, "PATCH", "/configs", {"mode": "rule"})[0] == 204
            active()
            closed(replacement)

            patch(f"//{without_user}")
            active(without_user)
            traffic("Empty", empty, "")
            patch(None)
            active()
            closed(empty)

            patch("relative/path")
            active("")
            patch(f"vmess://user:invalid%ZZ@{without_user}")
            active()
            closed(empty)

            patch(change)
            active(remote, "new", REPLACEMENT_UUID)
            patch(profile(f"{LOOPBACK}:{occupied}", "busy", REPLACEMENT_UUID.encode()))
            active()
            closed(replacement)

            if binary != original:
                patch(profile(f"{LOOPBACK}:{spare},{LOOPBACK}:{occupied}", "busy", REPLACEMENT_UUID.encode()))
                closed(spare)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: vmess-config TCP/UDP, PATCH, reload and exact status passed", flush=True)
    return snapshots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        ports = free_ports(9)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), named["framing"]["TcpEcho"])))
        origin = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        occupied = stack.enter_context(socket.create_server((LOOPBACK, 0))).getsockname()[1]
        endpoints = ports, tcp, origin, occupied
        expected = verify(original, original, *endpoints)
        for binary in (args.build, args.front_door):
            if binary:
                result = verify(str(Path(binary).resolve()), original, *endpoints)
                assert result == expected, list(zip(result, expected))


if __name__ == "__main__":
    main()
