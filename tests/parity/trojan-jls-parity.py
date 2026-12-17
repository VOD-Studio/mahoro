#!/usr/bin/env python3
"""Compare Trojan, VMess and VLESS outbounds and named listeners over JLS with pinned mihomo."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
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
V2RAY_UUID = "62072a54-1446-4d88-b4ac-f12e7cfedaf3"
OUTER = {"username": "outside", "password": "loopback-jls-password"}
CARRIERS = (("TCP", "tcp"), ("WebSocket", "ws"), ("HTTPUpgrade", "httpupgrade"), ("gRPC", "grpc"))
JLS_FINGERPRINTS = {"TCP": "firefox", "WebSocket": "chrome120", "HTTPUpgrade": "safari16", "gRPC": "chrome"}
ALPN_WIRE = {"TCP": "000c02683208687474702f312e31", "WebSocket": "000908687474702f312e31",
             "HTTPUpgrade": "000908687474702f312e31", "gRPC": "0003026832"}


def check_v2ray_configs(binary, protocol):
    node = {"name": "Local", "type": protocol, "server": LOOPBACK, "port": 33445,
            "uuid": V2RAY_UUID, "tls": True,
            "servername": "localhost", "jls-opts": OUTER}
    if protocol == "vmess":
        node.update({"alterId": 0, "cipher": "aes-128-gcm"})
    cases = (
        ({}, True),
        ({"tls": False}, False),
        ({"shadow-tls-opts": {"version": 2, "password": "fixture"}}, False),
        ({"jls-opts": {}}, False),
        ({"jls-opts": {"username": ""}}, False),
        ({"tls": False, "jls-opts": {"username": "", "password": ""}}, True),
    )
    if protocol == "vless":
        cases += (
            ({"jls-opts": {"username": "", "password": "test"}}, False),
            ({"jls-opts": {"username": "test", "password": ""}}, False),
            ({"jls-opts": "invalid"}, False),
            ({"reality-opts": {"public-key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}, False),
            ({"restls-opts": {"version-hint": "tls13", "password": "test"}}, False),
        )
    with tempfile.TemporaryDirectory(prefix=f"mahoro-{protocol}-jls-config-") as home:
        path = Path(home, "config.yaml")
        for changes, valid in cases:
            path.write_text(json.dumps({"proxies": [node | changes]}))
            result = subprocess.run([binary, "-d", home, "-f", str(path), "-t"],
                                    capture_output=True, timeout=5, text=True)
            assert (result.returncode == 0) == valid, (binary, changes, result.stdout, result.stderr)
    print(f"{binary}: {len(cases)} {protocol} JLS config validation cases passed", flush=True)


def verify(client, server, cover, tcp_port, udp_port, *, reference_client, protocol, fingerprints=False):
    ctl, mixed, client_ctl, client_mixed, conflict, no_users, *ports = free_ports(6 + len(CARRIERS))
    vmess = protocol == "vmess"
    v2ray = protocol in ("vmess", "vless")
    fields = {"uuid": V2RAY_UUID} if v2ray else {"password": INNER}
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
        if v2ray:
            proxy.update({"tls": True, "servername": "localhost"})
        else:
            proxy["sni"] = "localhost"
        if vmess:
            proxy.update({"cipher": "aes-128-gcm", "alterId": int(network in ("tcp", "httpupgrade"))})
        if protocol == "vless":
            proxy["packet-encoding"] = "packetaddr" if network == "ws" else "xudp"
        if network == "tcp":
            if not fingerprints:
                proxy["alpn"] = ["http/1.1"]
            listener["jls-config"] = layer | {"alpn": ["http/1.1"]}
        if network in ("ws", "httpupgrade"):
            listener["ws-path"] = "/" + protocol
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/" + protocol, "v2ray-http-upgrade": network == "httpupgrade"}
            if v2ray:
                proxy["ws-opts"].update({"max-early-data": 8, "early-data-header-name": "Sec-WebSocket-Protocol",
                                         "v2ray-http-upgrade-fast-open": network == "httpupgrade"})
            if v2ray and network == "ws":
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
    wrong_inner = {"uuid": "654b2ec0-9de5-4969-a188-b68df2f90878"} if v2ray else {"password": "wrong"}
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
                    if v2ray:
                        stream.sendall(PAYLOAD)
                    assert read(stream, len(GREETING)) == GREETING
                    if not v2ray:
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
        captures[proxy["name"]], proxy["port"] = tls["capture_client_hello"](
            stack, proxy["port"], proxy["client-fingerprint"],
        )
    return captures


@contextmanager
def jls_relay(executable, port, cover_port, alpn, read_event, *, options=()):
    with subprocess.Popen([str(executable), *options, f"{LOOPBACK}:{port}", f"{LOOPBACK}:{cover_port}", alpn],
                          stdout=subprocess.PIPE, bufsize=0) as process:
        try:
            ready = read_event(process)
            assert ready["event"] == "ready", ready
            yield ready["port"]
        finally:
            process.terminate()
            process.wait(timeout=5)


def verify_v2ray_http(original, candidates, cover_port, udp_port, protocol):
    http1 = runpy.run_path(str(CASES / "proxy-http1-parity.py"))
    http2 = http1["parity"]
    framing, fixture = http2["shared"], http2[protocol]
    with tempfile.TemporaryDirectory(prefix=f"mahoro-{protocol}-jls-http-") as home, ExitStack() as stack:
        executables = [Path(home, name) for name in ("jls-relay", "proxy-http2-relay")]
        for executable in executables:
            subprocess.run(["go", "build", "-mod=readonly", "-o", executable,
                            CASES.parent / "fixtures" / (executable.name + ".go")],
                           cwd=http2["REFERENCE"], check=True, timeout=60)
        ctl, mixed, inbound = free_ports(3)
        server_config = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        server_config += fixture["listener"](protocol, inbound)
        stack.enter_context(daemon(original, server_config, ctl, mixed))
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        expected = None
        for binary in (original, *candidates):
            ctl, mixed = free_ports(2)
            fallback = Path(home, "fallback")
            with ExitStack() as relays:
                http1_relay = http1["HttpRelay"](inbound)
                http1_port = relays.enter_context(serving(http1_relay))
                http2_relay, http2_port = relays.enter_context(http2["relay"](executables[1], inbound, False))
                proxies = []
                for network, port, alpn, profile in (
                    ("http", http1_port, "http/1.1", "firefox"),
                    ("h2", http2_port, "h2", "chrome"),
                ):
                    jls_port = relays.enter_context(jls_relay(executables[0], port, cover_port, alpn, http2["read_event"]))
                    node = {"name": network, "network": network, "type": protocol, "server": LOOPBACK,
                            "port": jls_port, "uuid": fixture["UUID"], "udp": True, "tls": True,
                            "servername": "localhost", "jls-opts": OUTER, "alpn": ["http/1.1"],
                            "client-fingerprint": profile}
                    if protocol == "vmess":
                        node.update({"alterId": 0, "cipher": "aes-128-gcm"})
                    proxies.append(node)
                captures = capture_jls(relays, proxies)
                config = json.dumps({"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                                     "proxies": proxies, "rules": ["MATCH,Choose"], "proxy-groups": [
                                         {"name": "Choose", "type": "select", "proxies": ["http", "h2"]}]})
                hellos = {}
                with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
                    for name in ("http", "h2"):
                        assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                        framing["tcp_roundtrip"](mixed, tcp_port)
                        # Pinned VLESS can race to open two PUT requests for one UDP stream.
                        verify_udp = protocol == "vmess" or name != "h2" or binary != original
                        if verify_udp:
                            framing["udp_roundtrip"](ctl, mixed, udp_port)
                        for _ in range(2 if verify_udp else 1):
                            if name == "http":
                                http1["verify_request"](http1_relay, protocol, False, "GET", ["/"], [LOOPBACK],
                                                        {"User-Agent": ["Go-http-client/1.1"]})
                            else:
                                http2["check_request"](http2_relay, ["www.example.com"], "/", False)
                        hello, _ = captures[name].hellos.get(timeout=5)
                        assert dict(hello[-1])[16] == ALPN_WIRE["WebSocket" if name == "http" else "gRPC"], hello
                        hellos[name] = hello
            assert not fallback.exists() or not fallback.read_bytes(), binary
            if expected is None:
                expected = hellos
            assert hellos == expected, (binary, hellos, expected)
            print(f"{binary}: {protocol} JLS HTTP/1.1 and HTTP/2 passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("trojan", "vmess", "vless"), default="trojan")
    parser.add_argument("--fingerprints", action="store_true", help="compare authenticated browser ClientHellos")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    if args.protocol in ("vmess", "vless"):
        for binary in (args.original, args.build, args.front_door):
            if binary:
                check_v2ray_configs(str(Path(binary).resolve()), args.protocol)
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
        if args.protocol in ("vmess", "vless") and args.fingerprints:
            candidates = [str(Path(path).resolve()) for path in (args.build, args.front_door) if path]
            verify_v2ray_http(original, candidates, cover.server_address[1], datagram, args.protocol)


if __name__ == "__main__":
    main()
