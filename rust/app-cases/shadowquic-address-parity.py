#!/usr/bin/env python3
"""Replay ShadowQUIC address-family preference and proxy-server DNS on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import time

CASES = Path(__file__).resolve().parent
wire = runpy.run_path(str(CASES / "shadowquic-outbound-parity.py"))
dns = runpy.run_path(str(CASES / "direct-dns-parity.py"))
daemon, exchange_tcp, free_ports, request, serving, socks, tunnel = (
    wire[name] for name in ("daemon", "exchange_tcp", "free_ports", "request", "serving", "socks", "tunnel")
)
LOOPBACK, USER, PASSWORD = (wire[name] for name in ("LOOPBACK", "USER", "PASSWORD"))
HOST = "shadowquic-relay.test"


def verify(binary, original, relay, tcp, udp, upstreams, via_proxy):
    resolver, proxy_resolver = upstreams
    local_dns = {
        "enable": True,
        "use-system-hosts": False,
        "nameserver": [f"{LOOPBACK}:{resolver.server_address[1]}"],
        "proxy-server-nameserver": [f"{LOOPBACK}:{proxy_resolver.server_address[1]}"],
    }
    profiles = (
        ("preferred IPv4", "ipv4-prefer", ["::1", LOOPBACK], False),
        ("preferred IPv6 fallback", "ipv6-prefer", ["::1", LOOPBACK], False),
        ("dual-stack race", "", ["::1", LOOPBACK], False),
        ("single-family race", "ipv4", ["127.0.0.2", LOOPBACK], True),
        ("proxy-server DNS", "ipv4", [], False),
    )
    for version in ("v1", "v2"):
        for label, preference, hosts, concurrent in profiles:
            ctl, mixed = free_ports(2)
            proxy = {"name": "Peer", "type": "shadowquic", "server": HOST, "port": relay,
                     "quic-versions": [version], "sni": "localhost", "username": USER,
                     "password": PASSWORD, "ip-version": preference}
            config = {"ipv6": True, "tcp-concurrent": concurrent, "mixed-port": mixed,
                      "mode": "rule", "log-level": "warning", "rules": ["MATCH,Peer"],
                      "proxies": [proxy]}
            if hosts:
                config["hosts"] = {HOST: hosts}
            else:
                config["dns"] = local_dns
            with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-address-") as directory, ExitStack() as services:
                if via_proxy:
                    hop_ctl, hop_port = free_ports(2)
                    hop = {"ipv6": True, "mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
                    services.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_port))
                    assert request(hop_ctl, "PUT", "/configs", {"payload": json.dumps(hop)})[0] == 204
                    config["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK,
                                              "port": hop_port, "udp": True})
                    proxy["dialer-proxy"] = "Hop"
                log = Path(directory, "fallback.log")
                services.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                              env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
                assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                start = time.monotonic()
                with tunnel(mixed, socks["target"](LOOPBACK, tcp)) as stream:
                    stream.settimeout(2)
                    exchange_tcp(stream, b"ShadowQUIC address fallback")
                    elapsed = time.monotonic() - start
                    client = socks["start_client"](services, seconds=2)
                    assert socks["exchange"](client, mixed, socks["target"](LOOPBACK, udp), b"UDP on the same carrier")
                    exchange_tcp(stream, b"still on the held stream")
                assert not log.exists() or not log.read_bytes(), log
            print(f"{binary}: {version} {label} via {'SOCKS5' if via_proxy else 'direct UDP'} ({elapsed:.2f}s)",
                  flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    original = str(Path(args.original).resolve(strict=True))
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    with ExitStack() as services:
        tcp = services.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["carrier"]["http"]["shared"]["TcpEcho"])))
        udp = services.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        upstreams = [socketserver.UDPServer((LOOPBACK, 0), dns["Upstream"]) for _ in range(2)]
        for upstream, answer in zip(upstreams, ("127.0.0.2", LOOPBACK)):
            upstream.answer = answer
            services.enter_context(serving(upstream))
        ctl, mixed, relay = free_ports(3)
        listener = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                    "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
                    "listeners": [{"name": "Relay", "type": "shadowquic", "listen": LOOPBACK,
                                   "port": relay, "quic-versions": ["v1", "v2"],
                                   "users": [{"username": USER, "password": PASSWORD}],
                                   "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}]}
        services.enter_context(daemon(original, json.dumps(listener), ctl, mixed))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(listener)})[0] == 204
        for binary in binaries:
            for via_proxy in (False, True):
                verify(binary, original, relay, tcp, udp, upstreams, via_proxy)


if __name__ == "__main__":
    main()
