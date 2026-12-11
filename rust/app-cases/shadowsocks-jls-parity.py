#!/usr/bin/env python3
"""Compare Shadowsocks outbounds and named JLS listeners with pinned mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
obfs = runpy.run_path(str(CASES / "shadowsocks-simple-obfs-parity.py"))
jls = runpy.run_path(str(CASES / "snell-jls-parity.py"))
restls = runpy.run_path(str(CASES / "snell-restls-parity.py"))
daemon, free_ports, request, serving, proxy_client, read = (
    obfs[name] for name in ("daemon", "free_ports", "request", "serving", "proxy_client", "read")
)
LOOPBACK, GREETING, PAYLOAD = (obfs[name] for name in ("LOOPBACK", "GREETING", "PAYLOAD"))
udp = obfs["udp"]
socks = obfs["socks"]
OUTER = {"username": "outer", "password": "ss-jls-test-password"}
ALPN = ["http/1.1"]
METHODS = (
    ("Classic", "aes-128-gcm", "classic-password", ""),
    ("Stream", "aes-128-cfb", "stream-password", ""),
    ("Plain", "none", "unused-password", ""),
    ("ClassicUser", "aes-128-gcm", "", "classic-user-password"),
    ("SS2022", "2022-blake3-aes-128-gcm", udp["PSK16"], udp["USER16"]),
)
FINGERPRINTS = {"Classic": "firefox", "Stream": "chrome120", "Plain": "safari16",
                "ClassicUser": "firefox120", "SS2022": "chrome"}


def select(control, name):
    assert request(control, "PUT", "/proxies/Choose", {"name": name})[0] == 204


def expect_session(control, listener, network, user, chain):
    entries = udp["snapshot"](control)["connections"] or []
    for row in entries:
        metadata = row["metadata"]
        observed = (metadata["inboundName"], metadata["network"], metadata["inboundUser"])
        if observed == (listener, network, user):
            assert metadata["type"] == "ShadowSocks" and row["chains"] == [chain], row
            return
    raise AssertionError((listener, network, user, chain, entries))


def verify(client, server, cover, tcp_port, udp_port, *, fingerprints=False):
    ctl, mixed, client_ctl, client_mixed, invalid_port, *ports = free_ports(5 + 2 * len(METHODS))
    layer = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}",
             "sni": "localhost", "users": [OUTER], "proxy": "Cover", "alpn": ALPN,
             "rate-limit": jls["FALLBACK_RATE"]}
    listeners, proxies = [], []
    tcp_ports, stream_ports = ports[:len(METHODS)], ports[len(METHODS):]
    for (name, cipher, password, inner), port, stream_port in zip(METHODS, tcp_ports, stream_ports, strict=True):
        listener = {"type": "shadowsocks", "name": name, "listen": LOOPBACK, "port": port,
                    "cipher": cipher, "password": password, "udp": True, "jls-config": layer}
        client_password = password
        if inner:
            listener["users"] = {"inner": inner}
            client_password = f"{password}:{inner}" if password else inner
        listeners.extend((listener, listener | {"name": f"{name}-Uot", "port": stream_port, "udp": False}))
        node = {"name": name, "type": "ss", "server": LOOPBACK, "port": port,
                "cipher": cipher, "password": client_password, "udp": True, "plugin": "jls",
                "plugin-opts": OUTER | {"host": "localhost"}}
        if name in ("Stream", "Plain"):
            node["plugin-opts"]["alpn"] = ALPN
        if fingerprints:
            node["client-fingerprint"] = FINGERPRINTS[name]
        proxies.append(node)
        proxies.extend(node | {"name": f"{name}-Uot{version}", "port": stream_port,
                               "udp-over-tcp": True, "udp-over-tcp-version": version}
                       for version in (1, 2))
    listeners.append(listeners[0] | {"name": "NoUsers", "port": invalid_port, "udp": False,
                                     "jls-config": layer | {"users": []}})
    proxies.append(proxies[0] | {"name": "WrongOuter", "plugin-opts": proxies[0]["plugin-opts"] | {"password": "wrong"}})
    classic_user = next(node for node in proxies if node["name"] == "ClassicUser")
    proxies.append(classic_user | {"name": "WrongInner", "password": "wrong"})
    server_config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies:
  - {{name: Cover, type: direct}}
  - {{name: OuterTcp, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: InnerTcp, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: OuterUdp, type: direct}}
  - {{name: InnerUdp, type: direct}}
  - {{name: AnonymousUdp, type: direct}}
rules: ['AND,((IN-USER,outer),(DST-PORT,{tcp_port})),OuterTcp',
        'AND,((IN-USER,inner),(DST-PORT,{tcp_port})),InnerTcp',
        'AND,((IN-USER,outer),(DST-PORT,{udp_port})),OuterUdp',
        'AND,((IN-USER,inner),(DST-PORT,{udp_port})),InnerUdp',
        'AND,((NETWORK,udp),(DST-PORT,{udp_port})),AnonymousUdp', 'MATCH,REJECT']
"""
    udp_target = socks["target"](LOOPBACK, udp_port)
    hellos = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowsocks-jls-") as home, ExitStack() as taps:
        captures = {}
        if fingerprints:
            probe = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
            for proxy in proxies:
                if "udp-over-tcp-version" in proxy:
                    captures[proxy["name"]], proxy["port"] = probe["capture_client_hello"](
                        taps, proxy["port"], proxy["client-fingerprint"],
                    )
        client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([proxy['name'] for proxy in proxies])}}}]
rules: ['MATCH,Choose']
"""
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, server_config, ctl, mixed, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for name, _, _, inner in METHODS:
                user = "inner" if inner else "outer"
                select(client_ctl, name)
                with proxy_client(client_mixed, tcp_port, "socks5") as stream:
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    expect_session(ctl, name, "tcp", user, user.capitalize() + "Tcp")
                for version in (None, 1, 2):
                    if version:
                        variant = f"{name}-Uot{version}"
                        select(client_ctl, variant)
                    udp_user = user if version or inner else ""
                    with ExitStack() as flows:
                        sock = socks["start_client"](flows, seconds=5)
                        socks["exchange"](sock, client_mixed, udp_target, b"jls shadowsocks datagram")
                        listener = f"{name}-Uot" if version else name
                        expect_session(ctl, listener, "udp", udp_user, (udp_user or "anonymous").capitalize() + "Udp")
                    if version and fingerprints:
                        hello, _ = captures[variant].hellos.get(timeout=5)
                        if name in ("Stream", "Plain"):
                            assert dict(hello[-1])[16] == "000908687474702f312e31", (variant, hello)
                        hellos[variant] = hello
                print(f"{client} -> {server}: Shadowsocks JLS {name} TCP, UDP and UoT passed", flush=True)

            for name in ("WrongInner", "WrongOuter"):
                cover.client_hello.clear()
                select(client_ctl, name)
                obfs["named"]["denied_tcp"](client_mixed, tcp_port)
                if name == "WrongOuter":
                    assert cover.client_hello.wait(2), "outer authentication failure did not route fallback"
            with ExitStack() as flows:
                sock = socks["start_client"](flows, seconds=5)
                socks["exchange"](sock, client_mixed, udp_target, b"independent UDP without JLS credentials")
                expect_session(ctl, "Classic", "udp", "", "AnonymousUdp")
            with socket.socket() as check:
                assert check.connect_ex((LOOPBACK, invalid_port)) != 0
            print(f"{server}: Shadowsocks and JLS credentials, UDP independence and listener validation passed", flush=True)

            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, ports[0]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="localhost") as stream):
                data = b"fallback through the Shadowsocks JLS listener" * 1024
                start = time.monotonic()
                stream.sendall(data)
                assert read(stream, len(data)) == data
                assert time.monotonic() - start >= 0.6
            print(f"{server}: Shadowsocks JLS routed TLS fallback and rate limit passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    return hellos


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--fingerprints", action="store_true", help="compare authenticated browser ClientHellos")
    parser.add_argument("--inbound-only", action="store_true", help="use only the pinned outbound")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tls = jls["tls"]
        certificate = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        cover = tls["handshake_server"](stack, identity, handler=jls["Cover"])
        cover.client_hello = threading.Event()
        cover.context.set_servername_callback(lambda *_: cover.client_hello.set())
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["ConnectEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        options = {"fingerprints": args.fingerprints}
        expected = verify(original, original, cover, tcp, datagram, **options)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                actual = verify(original, binary, cover, tcp, datagram, **options)
                assert actual == expected, (actual, expected)
                if not args.inbound_only:
                    actual = verify(binary, original, cover, tcp, datagram, **options)
                    assert actual == expected, (actual, expected)
        if args.build and not args.inbound_only:
            build = str(Path(args.build).resolve())
            actual = verify(build, build, cover, tcp, datagram, **options)
            assert actual == expected, (actual, expected)


if __name__ == "__main__":
    main()
