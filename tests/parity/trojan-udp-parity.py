#!/usr/bin/env python3
"""Compare Trojan UDP egress against mihomo using authenticated local relays."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import time


root = Path(__file__).parent
socks = runpy.run_path(str(root / "socks-udp-parity.py"))
providers = runpy.run_path(str(root / "proxy-provider-parity.py"))
daemon = socks["daemon"]
request = socks["request"]
serving = socks["serving"]
free_ports = socks["free_ports"]
snapshot = socks["snapshot"]
connection = socks["connection"]
exchange = socks["exchange"]
no_reply = socks["no_reply"]
target = socks["target"]
start_client = socks["start_client"]
LOOPBACK = socks["LOOPBACK"]
Echo = socks["Echo"]
EchoV6 = socks["EchoV6"]
loopback_certificate = providers["loopback_certificate"]


class PlainEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data, self.client_address)


def listener(name, port, ws=False):
    config = f"""
  - name: {name}
    type: trojan
    listen: {LOOPBACK}
    port: {port}
    certificate: cert.pem
    private-key: key.pem
    users: [{{username: fixture, password: loopback-udp}}]
"""
    return config + ("    ws-path: /bridge\n" if ws else "")


def node(name, port, network, password="loopback-udp"):
    config = f"""
  - name: {name}
    type: trojan
    server: {LOOPBACK}
    port: {port}
    password: {password}
    udp: true
    skip-cert-verify: true
"""
    if network != "tls":
        config += "    network: ws\n    ws-opts:\n      path: /bridge\n"
    if network == "httpupgrade":
        config += "      v2ray-http-upgrade: true\n"
    return config


def verify(binary, original, cert, key, primary, split_echo, ipv6):
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_port, tls_port, ws_port = free_ports(8)
    relay = f"mixed-port: {relay_mixed}\nmode: direct\nlog-level: warning\nlisteners:"
    relay += listener("tls", tls_port) + listener("ws", ws_port, ws=True)
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
hosts:
  udp-target.test: {LOOPBACK}
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop_port}}}
"""
    config += node("tls", tls_port, "tls")
    config += node("websocket", ws_port, "ws")
    config += node("httpupgrade", ws_port, "httpupgrade")
    config += node("chained", tls_port, "tls") + "    dialer-proxy: hop\n"
    config += node("wrong-password", tls_port, "tls", "invalid")
    config += """
proxy-groups:
  - {name: Choose, type: select, proxies: [tls, websocket, httpupgrade, chained, wrong-password]}
rules: ["MATCH,Choose"]
"""
    hop = f"mixed-port: {hop_port}\nmode: direct\nlog-level: warning\n"
    with ExitStack() as stack:
        stack.enter_context(daemon(original, relay, relay_ctl, relay_mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }))
        stack.enter_context(daemon(original, hop, hop_ctl, hop_port))
        stack.enter_context(daemon(binary, config, ctl, mixed))

        for name in ("tls", "websocket", "httpupgrade", "chained"):
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            client = start_client(stack)
            dst = target(LOOPBACK, primary)
            source = exchange(client, mixed, dst, b"one")
            assert exchange(client, mixed, dst, b"") == source
            assert exchange(
                client, mixed, target("udp-target.test", primary), b"host", origin=dst,
            ) == source
            uploaded, downloaded = 7, 13
            if ipv6 is not None:
                assert exchange(client, mixed, target("::1", ipv6), b"v6") == source
                uploaded, downloaded = uploaded + 2, downloaded + 4

            address = target(LOOPBACK, split_echo)
            large = bytes(range(256)) * 43
            header = b"\0\0\0" + address
            client.sendto(header + large, (LOOPBACK, mixed))
            for part in (large[:8192], large[8192:]):
                reply, peer = client.recvfrom(65535)
                assert peer == (LOOPBACK, mixed)
                assert reply == header + part, (len(reply), len(part))
            uploaded += len(large)
            downloaded += len(large)

            entry = connection(ctl, client)
            assert entry["chains"] == [name, "Choose"], entry
            assert entry["metadata"]["remoteDestination"] == LOOPBACK, entry
            assert entry["rule"] == "Match", entry
            assert (entry["upload"], entry["download"]) == (uploaded, downloaded), entry

            inner = [
                row for row in snapshot(ctl)["connections"]
                if row["metadata"]["type"] == "Inner"
            ]
            if name == "chained":
                assert len(inner) == 1 and inner[0]["chains"] == ["hop"], inner
                assert inner[0]["metadata"]["network"] == "tcp", inner
                assert inner[0]["metadata"]["destinationPort"] == str(tls_port), inner
            else:
                assert not inner, inner

            assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
            connection(ctl, client, wanted=False)
            if inner:
                for _ in range(100):
                    if all(row["id"] != inner[0]["id"] for row in snapshot(ctl)["connections"] or []):
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError("the Trojan TCP transport was not closed")
            print(f"{binary}: Trojan UDP {name} parity assertions passed", flush=True)

        assert request(ctl, "PUT", "/proxies/Choose", {"name": "wrong-password"})[0] == 204
        client = start_client(stack, seconds=0.4)
        no_reply(client, mixed, b"\0\0\0" + target(LOOPBACK, primary) + b"bad-credentials")
        connection(ctl, client, wanted=False)
        print(f"{binary}: Trojan UDP authentication parity assertions passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert, key = stack.enter_context(loopback_certificate())
        primary = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        split_echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), PlainEcho)))
        try:
            ipv6 = stack.enter_context(serving(EchoV6(("::1", 0), Echo)))
        except OSError:
            ipv6 = None
        binaries = [original] if args.reference_only else [original, str(Path(args.build).resolve())]
        for binary in binaries:
            verify(binary, original, cert, key, primary, split_echo, ipv6)


if __name__ == "__main__":
    main()
