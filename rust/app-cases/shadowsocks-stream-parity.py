#!/usr/bin/env python3
"""Compare legacy stream ciphers and embedded AEAD aliases against mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


cases = Path(__file__).resolve().parent
tcp = runpy.run_path(str(cases / "shadowsocks-tcp-parity.py"))
fixtures = runpy.run_path(str(cases / "shadowsocks-2022-udp-inbound-parity.py"))
classic = fixtures["classic"]
socks = fixtures["socks"]
daemon, free_ports, request, serving, proxy_client, read = (
    tcp[name] for name in ("daemon", "free_ports", "request", "serving", "proxy_client", "read")
)
target, start_client, capture, wire_exchange = (
    fixtures[name] for name in ("target", "start_client", "capture", "exchange")
)
select, session = classic["select"], classic["session"]
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
METHODS = (
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20", "chacha20-ietf", "xchacha20",
)
AEAD_METHODS = (
    ("aes-128-gcm", "AEAD_AES_128_GCM", "aes-128-gcm"),
    ("aes-192-gcm", "AEAD_AES_192_GCM", "aes-192-gcm"),
    ("aes-256-gcm", "AEAD_AES_256_GCM", "aes-256-gcm"),
    ("aes-128-ccm", "AEAD_AES_128_CCM", "aes-128-ccm"),
    ("aes-192-ccm", "AEAD_AES_192_CCM", "aes-192-ccm"),
    ("aes-256-ccm", "AEAD_AES_256_CCM", "aes-256-ccm"),
    ("chacha8-ietf-poly1305", "AEAD_CHACHA8_POLY1305", "chacha8-ietf-poly1305"),
    ("chacha20-ietf-poly1305", "AEAD_CHACHA20_POLY1305", "chacha20-ietf-poly1305"),
    ("xchacha8-ietf-poly1305", "AEAD_XCHACHA8_POLY1305", "xchacha20-ietf-poly1305"),
    ("xchacha20-ietf-poly1305", "AEAD_XCHACHA20_POLY1305", "xchacha20-ietf-poly1305"),
)


def verify(relay_binary, client_binary, endpoint, destinations, methods, proxy_type="ss"):
    ctl, mixed, client_ctl, client_mixed, other, bad, hop_ctl, hop, *ports = free_ports(8 + len(methods))
    base = {"type": "shadowsocks", "listen": LOOPBACK, "proxy": "Relay"}
    listeners = []
    proxies = []
    for index, ((listener_cipher, method), port) in enumerate(zip(methods, ports, strict=True)):
        name = f"ss-{index}"
        listen_port = f"{port}/{other}" if index == 0 else port
        password = "42" if proxy_type == "ssr" and index == 1 else f"stream-{index}"
        listeners.append(base | {"name": name, "port": listen_port, "cipher": listener_cipher,
                                 "password": password})
        proxy = {"name": name, "type": proxy_type, "server": LOOPBACK, "port": port,
                 "cipher": method, "password": password, "udp": True}
        if proxy_type == "ssr":
            proxy.update(protocol="origin", obfs="plain")
            if index == 1:
                proxy["password"] = 42
        proxies.append(proxy)
    listeners.append(base | {"name": "UnsupportedUsers", "port": bad, "cipher": methods[0][0],
                             "users": {"account": "password"}})
    proxies.append(proxies[0] | {"name": "reloaded", "password": "changed"})
    if proxy_type == "ssr":
        proxies.append({"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop, "udp": True})
        proxies.append(proxies[0] | {"name": "ssr-via-hop", "dialer-proxy": "Hop"})

    def relay_config(entries):
        return f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
proxies: [{{name: Relay, type: direct}}]
rules: ["MATCH,REJECT"]
listeners: {json.dumps(entries)}
"""

    with (tempfile.TemporaryDirectory(prefix="mahoro-shadowsocks-stream-") as directory,
          ExitStack() as stack):
        wire = start_client(stack)
        proxies.append(proxies[0] | {"name": "wire", "port": wire.getsockname()[1]})
        names = [proxy["name"] for proxy in proxies]
        def client_config(nodes):
            return f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(nodes)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]
rules: ["MATCH,Choose"]
"""
        fallback = Path(directory, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(relay_binary, relay_config(listeners), ctl, mixed, env=env))
        if proxy_type == "ssr":
            hop_config = f"mixed-port: {hop}\nmode: direct\nlog-level: warning\n"
            stack.enter_context(daemon(relay_binary, hop_config, hop_ctl, hop, env=env))
        stack.enter_context(daemon(client_binary, client_config(proxies), client_ctl, client_mixed, env=env))
        classic["tunnel"]["closed"](bad)

        first, second, ipv6 = destinations
        for index, ((listener_cipher, method), port) in enumerate(zip(methods, ports, strict=True)):
            name = f"ss-{index}"
            select(client_ctl, name)
            status, _, detail = request(client_ctl, "GET", f"/proxies/{name}")
            label = "ShadowsocksR" if proxy_type == "ssr" else "Shadowsocks"
            assert status == 200 and detail["type"] == label and detail["udp"], detail
            with proxy_client(client_mixed, endpoint, "socks5") as client, ExitStack() as streams:
                assert read(client, len(GREETING)) == GREETING
                entry = session(ctl, name, "tcp", "", "Relay", "", inbound_port=port)
                client.sendall(PAYLOAD)
                assert read(client, len(PAYLOAD)) == PAYLOAD
                resumed = session(ctl, name, "tcp", "", "Relay", "", inbound_port=port)
                assert resumed["id"] == entry["id"], resumed

                udp = start_client(streams)
                source = socks["exchange"](udp, client_mixed, first, b"packet")
                assert socks["exchange"](udp, client_mixed, second, b"") == source
                assert socks["exchange"](udp, client_mixed, ipv6, b"ipv6") == source
                entry = session(ctl, name, "udp", "", "Relay", "", inbound_port=port)
                assert (entry["upload"], entry["download"]) == (10, 16), entry
                client.shutdown(socket.SHUT_WR)
                assert not client.recv(1)
            print(f"{relay_binary} via {client_binary}: {listener_cipher} / {method} TCP and UDP passed",
                  flush=True)

        if proxy_type == "ssr":
            addr = f"{LOOPBACK}:{ports[0]}"
            for fields, message in (
                ({"cipher": "aes-128-gcm"}, "aes-128-gcm is not none or a supported stream cipher in ssr"),
                ({"cipher": "DUMMY"}, "DUMMY is not none or a supported stream cipher in ssr"),
                ({"cipher": "NONE"}, f"ssr {addr} cipher: NONE initialize error: cipher not supported"),
                ({"cipher": "2022-blake3-aes-128-gcm"},
                 f"ssr {addr} cipher: 2022-blake3-aes-128-gcm initialize error: cipher not supported"),
                ({"obfs": "unknown"}, f"ssr {addr} initialize obfs error: Obfs unknown not supported"),
                ({"protocol": "unknown"}, f"ssr {addr} initialize protocol error: protocol unknown not supported"),
            ):
                config = client_config([proxies[0] | fields, *proxies[1:]])
                status, _, body = request(client_ctl, "PUT", "/configs", {"payload": config})
                assert status == 400 and body["message"].endswith(message), (fields, status, body)

            select(client_ctl, "ssr-via-hop")
            with proxy_client(client_mixed, endpoint, "socks5") as client, ExitStack() as packets:
                assert read(client, len(GREETING)) == GREETING
                classic["tcp_echo"](client, b"SSR through a named SOCKS5 transport")
                udp = start_client(packets)
                socks["exchange"](udp, client_mixed, first, b"chained UDP")

        select(client_ctl, "wire")
        with ExitStack() as udp:
            client, ingress, changed_peer = (start_client(udp) for _ in range(3))
            source = None
            for peer, port, payload in (
                (ingress, ports[0], b"first"),
                (ingress, other, b"same peer, different listener"),
                (changed_peer, other, b"different peer"),
            ):
                upstream = capture(client, client_mixed, wire, first, payload)
                upstream_source = wire_exchange(
                    client, client_mixed, wire, peer, upstream, first, payload, port, port,
                )
                if source is None:
                    source = upstream_source
                else:
                    assert (upstream_source == source) == (peer == ingress), upstream_source

        select(client_ctl, "ss-0")
        with proxy_client(client_mixed, endpoint, "socks5") as retained:
            assert read(retained, len(GREETING)) == GREETING
            changed = [listeners[0] | {"password": "changed"}, *listeners[1:]]
            assert request(ctl, "PUT", "/configs", {"payload": relay_config(changed)})[0] == 204
            classic["tcp_echo"](retained, b"stream established before reload")
            select(client_ctl, "reloaded")
            with proxy_client(client_mixed, endpoint, "socks5") as fresh:
                assert read(fresh, len(GREETING)) == GREETING
                classic["tcp_echo"](fresh, b"stream established after reload")
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    variants = parser.add_mutually_exclusive_group()
    variants.add_argument("--embedded-aead", action="store_true")
    variants.add_argument("--ssr", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    if args.ssr:
        methods = [(method, method.upper() if index % 2 == 0 else method)
                   for index, method in enumerate(METHODS)]
        methods += [("DUMMY", "none"), ("DUMMY", "dummy")]
    elif args.embedded_aead:
        methods = [(alias, outbound) for method, registry, outbound in AEAD_METHODS
                   for alias in (method.upper(), registry)]
    else:
        methods = [(method.upper() if index % 2 == 0 else method, method)
                   for index, method in enumerate(METHODS)]
    with ExitStack() as stack:
        endpoint = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
        udp = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
               for _ in range(2)]
        ipv6 = stack.enter_context(serving(socks["EchoV6"](("::1", 0), socks["Echo"])))
        destinations = [*(target(LOOPBACK, port) for port in udp), target("::1", ipv6)]
        proxy_type = "ssr" if args.ssr else "ss"
        verify(original, original, endpoint, destinations, methods, proxy_type)
        for candidate in (args.build, args.front_door):
            if candidate:
                candidate = str(Path(candidate).resolve())
                verify(candidate, original, endpoint, destinations, methods, proxy_type)
                verify(original, candidate, endpoint, destinations, methods, proxy_type)


if __name__ == "__main__":
    main()
