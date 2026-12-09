#!/usr/bin/env python3
"""Compare Snell over JLS in both directions with live mihomo."""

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
tcp = runpy.run_path(str(CASES / "snell-tcp-parity.py"))
reuse = runpy.run_path(str(CASES / "snell-reuse-parity.py"))
udp = runpy.run_path(str(CASES / "socks-udp-parity.py"))
tls = runpy.run_path(str(CASES / "trojan-shadowtls-v2-parity.py"))
daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "snapshot")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
PSK = "snell-jls-loopback-fixture"
FALLBACK_RATE = 512_000


class Cover(tls["TLSEcho"]):
    def handle(self):
        try:
            super().handle()
        except ssl.SSLError as error:
            if error.reason not in {"SSLV3_ALERT_BAD_CERTIFICATE", "TLSV1_ALERT_UNKNOWN_CA",
                                    "UNEXPECTED_EOF_WHILE_READING"}:
                raise


def verify(client, server, cover, tcp_port, udp_port, *, reference_client=False, fingerprints=False):
    ctl, mixed, client_ctl, client_mixed, port_a, port_b = free_ports(6)
    users = [{"username": name, "password": f"fixture-{name}"} for name in ("alice", "bob")]
    cases = [
        ("V3", 3, port_a, users[0], "localhost", "firefox" if fingerprints else None),
        ("V6", 6, port_b, users[1], "relay.test", "chrome120"),
    ]
    listeners, proxies = [], []
    for name, version, port, user, sni, fingerprint in cases:
        settings = {"type": "snell", "name": name, "port": port, "psk": PSK,
                    "version": version, "udp": True}
        jls = {"enable": True, "dest": f"localhost:{cover.server_address[1]}",
               "users": users, "proxy": "Cover"}
        if version == 6:
            jls.update({"sni": sni, "alpn": ["http/1.1"], "rate-limit": FALLBACK_RATE})
        obfs = user | {"mode": "jls", "host": sni}
        if version == 6:
            obfs["alpn"] = ["http/1.1"]
        proxy = settings | {"server": LOOPBACK, "obfs-opts": obfs, "reuse": version == 6}
        if fingerprint and (reference_client or fingerprints):
            proxy["client-fingerprint"] = fingerprint
        listeners.append(settings | {"listen": LOOPBACK, "jls-config": jls})
        proxies.append(proxy)
    proxies.append(proxies[0] | {
        "name": "WrongPassword", "obfs-opts": proxies[0]["obfs-opts"] | {"password": "wrong-password"}
    })
    relay_config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
hosts: {{localhost: {LOOPBACK}}}
proxies: [{{name: Cover, type: direct}}, {{name: Alice, type: direct}}, {{name: Bob, type: direct}}]
rules: ['IN-USER,alice,Alice', 'IN-USER,bob,Bob', 'MATCH,REJECT']
listeners: {json.dumps(listeners)}
"""
    hellos = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-snell-jls-") as home, ExitStack() as taps:
        captures = {}
        if fingerprints:
            probe = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
            for proxy in proxies[:len(cases)]:
                captures[proxy["name"]], proxy["port"] = probe["capture_client_hello"](
                    taps, proxy["port"], proxy["client-fingerprint"],
                )
        client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: [V3, V6, WrongPassword]}}]
rules: ['MATCH,Choose']
"""
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, relay_config, ctl, mixed, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for name, version, _, user, _, _ in cases:
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with ExitStack() as flows:
                    stream = flows.enter_context(proxy_client(client_mixed, tcp_port, "socks5"))
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    sock = udp["start_client"](flows, seconds=5)
                    udp["exchange"](sock, client_mixed, udp["target"](LOOPBACK, udp_port), b"jls datagram")
                    ingress = {row["metadata"]["network"]: row for row in snapshot(ctl)["connections"]
                               if row["metadata"]["inboundName"] == name}
                    assert set(ingress) == {"tcp", "udp"}, ingress
                    for network, row in ingress.items():
                        metadata = row["metadata"]
                        assert metadata["type"] == "Snell", row
                        assert metadata["inboundUser"] == user["username"], row
                        assert metadata["destinationPort"] == str(tcp_port if network == "tcp" else udp_port), row
                        assert row["chains"] == [user["username"].capitalize()], row
                    if version == 6:
                        carrier_port = ingress["tcp"]["metadata"]["sourcePort"]
                        client_port = str(stream.getsockname()[1])
                        reuse["finish"](stream)
                        reuse["wait_for_close"](client_ctl, client_port)
                        with proxy_client(client_mixed, tcp_port, "socks5") as reused:
                            reuse["exchange"](reused, b"reused through JLS")
                            assert reuse["ingress"](ctl, name, tcp_port) == carrier_port
                            reuse["finish"](reused)
                if fingerprints:
                    hello, _ = captures[name].hellos.get(timeout=5)
                    extensions = dict(hello[-1])
                    expected_alpn = "000908687474702f312e31" if version == 6 else "000c02683208687474702f312e31"
                    assert extensions[16] == expected_alpn, (name, extensions)
                    hellos[name] = hello
                print(f"{client} -> {server}: {name} authenticated TCP and UDP passed", flush=True)

            assert request(client_ctl, "PUT", "/proxies/Choose", {"name": "WrongPassword"})[0] == 204
            cover.client_hello.clear()
            with proxy_client(client_mixed, tcp_port, "socks5") as rejected:
                assert rejected.recv(1) == b""
            assert cover.client_hello.wait(2), "wrong JLS credential did not reach the TLS upstream"
            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, port_b), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="relay.test") as stream):
                payload = b"ordinary TLS over the JLS listener" * 1536
                start = time.monotonic()
                stream.sendall(payload)
                assert read(stream, len(payload)) == payload
                assert time.monotonic() - start >= 0.65, "fallback data exceeded the configured bit rate"
            print(f"{client} -> {server}: wrong credential rejected, TLS fallback and rate limit passed",
                  flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    return hellos


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--fingerprints", action="store_true", help="compare authenticated browser ClientHellos")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        cover = tls["handshake_server"](stack, identity, handler=Cover)
        cover.client_hello = threading.Event()
        cover.context.set_servername_callback(lambda *_: cover.client_hello.set())
        echo_tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["tcp"]["Echo"])))
        echo_udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        case = (cover, echo_tcp, echo_udp)
        options = {"fingerprints": args.fingerprints}
        expected = verify(original, original, *case, reference_client=True, **options)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                actual = verify(original, binary, *case, reference_client=True, **options)
                assert actual == expected, (actual, expected)
                for server in (original, binary):
                    actual = verify(binary, server, *case, **options)
                    assert actual == expected, (actual, expected)


if __name__ == "__main__":
    main()
