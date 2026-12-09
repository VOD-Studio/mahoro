#!/usr/bin/env python3
"""Compare Trojan and VMess outbounds and named listeners over JLS with pinned mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
snell = runpy.run_path(str(CASES / "snell-jls-parity.py"))
restls = runpy.run_path(str(CASES / "trojan-restls-parity.py"))
trojan = restls["trojan"]
LOOPBACK, GREETING, PAYLOAD, daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    snell[name] for name in (
        "LOOPBACK", "GREETING", "PAYLOAD", "daemon", "free_ports", "proxy_client", "read",
        "request", "serving", "snapshot",
    )
)
udp = snell["udp"]
RATE = snell["FALLBACK_RATE"]
INNER = "loopback-trojan-password"
VMESS_UUID = "62072a54-1446-4d88-b4ac-f12e7cfedaf3"
OUTER = {"username": "outside", "password": "loopback-jls-password"}
CARRIERS = (("TCP", "tcp"), ("WebSocket", "ws"), ("HTTPUpgrade", "httpupgrade"), ("gRPC", "grpc"))
JLS_FINGERPRINTS = {"TCP": "firefox", "WebSocket": "chrome120", "HTTPUpgrade": "safari16", "gRPC": "chrome"}
ALPN_WIRE = {"TCP": "000c02683208687474702f312e31", "WebSocket": "000908687474702f312e31",
             "HTTPUpgrade": "000908687474702f312e31", "gRPC": "0003026832"}


def check_vmess_configs(binary):
    node = {"name": "Local", "type": "vmess", "server": LOOPBACK, "port": 33445, "alterId": 0,
            "uuid": VMESS_UUID, "cipher": "aes-128-gcm", "tls": True,
            "servername": "localhost", "jls-opts": OUTER}
    cases = (
        ({}, True),
        ({"tls": False}, False),
        ({"shadow-tls-opts": {"version": 2, "password": "fixture"}}, False),
        ({"jls-opts": {}}, False),
        ({"jls-opts": {"username": ""}}, False),
        ({"tls": False, "jls-opts": {"username": "", "password": ""}}, True),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-jls-config-") as home:
        path = Path(home, "config.yaml")
        for changes, valid in cases:
            path.write_text(json.dumps({"proxies": [node | changes]}))
            result = subprocess.run([binary, "-d", home, "-f", str(path), "-t"],
                                    capture_output=True, timeout=5, text=True)
            assert (result.returncode == 0) == valid, (binary, changes, result.stdout, result.stderr)
    print(f"{binary}: {len(cases)} VMess JLS config validation cases passed", flush=True)


def verify(client, server, cover, tcp_port, udp_port, *, reference_client, protocol, fingerprints=False):
    ctl, mixed, client_ctl, client_mixed, conflict, no_users, *ports = free_ports(6 + len(CARRIERS))
    vmess = protocol == "vmess"
    fields = {"uuid": VMESS_UUID} if vmess else {"password": INNER}
    base = {"type": protocol, "listen": LOOPBACK, "users": [{"username": "inside", **fields}]}
    if vmess:
        base["users"][0]["alterId"] = 1
    layer = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}", "sni": "localhost",
             "users": [OUTER], "proxy": "Cover", "rate-limit": RATE}
    listeners, proxies = [], []
    for (name, network), port in zip(CARRIERS, ports, strict=True):
        listener = base | {"name": name, "port": port, "jls-config": layer}
        proxy = {"name": name, "type": protocol, "server": LOOPBACK, "port": port,
                 "udp": True, **fields, "jls-opts": OUTER}
        if vmess:
            proxy.update({"tls": True, "cipher": "aes-128-gcm", "servername": "localhost",
                          "alterId": int(network in ("tcp", "httpupgrade"))})
        else:
            proxy["sni"] = "localhost"
        if network == "tcp":
            if not fingerprints:
                proxy["alpn"] = ["http/1.1"]
            listener["jls-config"] = layer | {"alpn": ["http/1.1"]}
        if network in ("ws", "httpupgrade"):
            listener["ws-path"] = "/" + protocol
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/" + protocol, "v2ray-http-upgrade": network == "httpupgrade"}
            if vmess:
                proxy["ws-opts"].update({"max-early-data": 8, "early-data-header-name": "Sec-WebSocket-Protocol",
                                         "v2ray-http-upgrade-fast-open": network == "httpupgrade"})
            if vmess and network == "ws":
                del proxy["servername"]
                proxy["ws-opts"]["headers"] = {"Host": "localhost"}
        if network == "grpc":
            listener["grpc-service-name"] = "Bridge"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Bridge"}
            if reference_client:
                # The pinned Gun transport reads ALPN from uTLS, whose state type it supports.
                proxy["client-fingerprint"] = "chrome120"
        if fingerprints:
            proxy["client-fingerprint"] = JLS_FINGERPRINTS[name]
            if network != "tcp":
                proxy["alpn"] = ["h2"] if network in ("ws", "httpupgrade") else ["http/1.1"]
        listeners.append(listener)
        proxies.append(proxy)
    listeners.extend([
        base | {"name": "Conflict", "port": conflict, "jls-config": layer,
                "certificate": "cover.pem", "private-key": "cover.key"},
        base | {"name": "NoUsers", "port": no_users, "jls-config": layer | {"users": []}},
    ])
    wrong_inner = {"uuid": "654b2ec0-9de5-4969-a188-b68df2f90878"} if vmess else {"password": "wrong"}
    proxies.extend([
        proxies[0] | {"name": "WrongOuterPassword", "jls-opts": OUTER | {"password": "wrong"}},
        proxies[0] | {"name": "WrongInnerPassword"} | wrong_inner,
    ])
    server_config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies:
  - {{name: Cover, type: direct}}
  - {{name: Relay, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: Datagram, type: direct}}
rules: ['AND,((IN-USER,inside),(DST-PORT,{tcp_port})),Relay',
        'AND,((IN-USER,inside),(DST-PORT,{udp_port})),Datagram', 'MATCH,REJECT']
"""
    cert, key = cover.identity
    fixtures = {"cover.pem": cert.read_bytes(), "cover.key": key.read_bytes()}
    hellos = {}
    with tempfile.TemporaryDirectory(prefix=f"mahoro-{protocol}-jls-") as home, ExitStack() as taps:
        captures = capture_jls(taps, proxies[:len(CARRIERS)]) if fingerprints else {}
        client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([proxy['name'] for proxy in proxies])}}}]
rules: ['MATCH,Choose']
"""
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, server_config, ctl, mixed, fixtures, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for name, _ in CARRIERS:
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with ExitStack() as flows:
                    stream = flows.enter_context(proxy_client(client_mixed, tcp_port, "socks5"))
                    if vmess:
                        stream.sendall(PAYLOAD)
                    assert read(stream, len(GREETING)) == GREETING
                    if not vmess:
                        stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    sock = udp["start_client"](flows, seconds=5)
                    udp["exchange"](sock, client_mixed, udp["target"](LOOPBACK, udp_port), b"jls udp")
                    ingress = {row["metadata"]["network"]: row for row in snapshot(ctl)["connections"]
                               if row["metadata"]["inboundName"] == name}
                    assert set(ingress) == {"tcp", "udp"}, ingress
                    for transport, row in ingress.items():
                        assert row["metadata"]["type"] == protocol.capitalize() and row["metadata"]["inboundUser"] == "inside", row
                        assert row["chains"] == ["Relay" if transport == "tcp" else "Datagram"], row
                if fingerprints:
                    hello, _ = captures[name].hellos.get(timeout=5)
                    extensions = dict(hello[-1])
                    assert extensions[16] == ALPN_WIRE[name], (name, extensions)
                    if name in ("WebSocket", "HTTPUpgrade"):
                        assert 0x4469 not in extensions and 0x44CD not in extensions, extensions
                    hellos[name] = hello
                print(f"{client} -> {server}: {protocol} JLS {name} TCP and UDP passed", flush=True)

            for name in ("WrongInnerPassword", "WrongOuterPassword"):
                cover.client_hello.clear()
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with proxy_client(client_mixed, tcp_port, "socks5") as denied:
                    denied.sendall(b"rejected credentials")
                    trojan["expect_closed"](denied)
                if name == "WrongOuterPassword":
                    assert cover.client_hello.wait(2), "outer authentication error did not route fallback"
            for port in (conflict, no_users):
                trojan["tunnel"]["closed"](port)
            print(f"{server}: {protocol} and JLS credentials and listener security validation passed", flush=True)

            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, ports[0]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="localhost") as stream):
                payload = b"ordinary TLS through the JLS listener" * 1536
                start = time.monotonic()
                stream.sendall(payload)
                assert read(stream, len(payload)) == payload
                assert time.monotonic() - start >= 0.65
            print(f"{server}: {protocol} JLS TLS fallback and rate limit passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    return hellos


def capture_jls(stack, proxies):
    tls = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
    captures = {}
    for proxy in proxies:
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), tls["Capture"])
        capture.daemon_threads = True
        capture.upstream = (LOOPBACK, proxy["port"])
        capture.fingerprint = proxy["client-fingerprint"]
        capture.hellos, capture.alerts = queue.Queue(), None
        proxy["port"] = stack.enter_context(serving(capture))
        captures[proxy["name"]] = capture
    return captures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("trojan", "vmess"), default="trojan")
    parser.add_argument("--fingerprints", action="store_true", help="compare authenticated browser ClientHellos")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    if args.protocol == "vmess":
        for binary in (args.original, args.build, args.front_door):
            if binary:
                check_vmess_configs(str(Path(binary).resolve()))
    with ExitStack() as stack:
        tls = snell["tls"]
        certificate = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        cover = tls["handshake_server"](stack, stack.enter_context(certificate("localhost")), handler=snell["Cover"])
        cover.client_hello = threading.Event()
        cover.context.set_servername_callback(lambda *_: cover.client_hello.set())
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["restls"]["ConnectEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        options = {"protocol": args.protocol, "fingerprints": args.fingerprints}
        expected = verify(original, original, cover, tcp, datagram, reference_client=True, **options)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                actual = verify(original, binary, cover, tcp, datagram, reference_client=True, **options)
                assert actual == expected, (actual, expected)
                actual = verify(binary, original, cover, tcp, datagram, reference_client=False, **options)
                assert actual == expected, (actual, expected)
        if args.build:
            build = str(Path(args.build).resolve())
            actual = verify(build, build, cover, tcp, datagram, reference_client=False, **options)
            assert actual == expected, (actual, expected)


if __name__ == "__main__":
    main()
