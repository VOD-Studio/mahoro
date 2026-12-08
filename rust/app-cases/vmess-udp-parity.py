#!/usr/bin/env python3
"""Compare the VMess AEAD UDP modes against a live mihomo relay."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import struct


helpers = runpy.run_path(str(Path(__file__).with_name("vless-udp-parity.py")))
socks = helpers["socks"]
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
UUID = helpers["UUID"]


def listener(name, port, options="", *, alter_id=0):
    return f"""
  - name: {name}
    type: vmess
    listen: {LOOPBACK}
    port: {port}
    users: [{{username: fixture, uuid: "{UUID}", alterId: {alter_id}}}]
{options}"""


def node(name, port, cipher, options="", *, alter_id=0):
    return f"""
  - name: {name}
    type: vmess
    server: {LOOPBACK}
    port: {port}
    uuid: "{UUID}"
    alterId: {alter_id}
    cipher: {cipher}
    udp: true
{options}"""


def verify(binary, original, primary, alternate, ipv6):
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_port, tcp_port, ws_port = free_ports(8)
    relay = f"mixed-port: {relay_mixed}\nmode: direct\nlog-level: warning\nlisteners:"
    relay += listener("tcprelay", tcp_port) + listener("wsrelay", ws_port, "    ws-path: /packet\n")
    hop = f"mixed-port: {hop_port}\nmode: direct\nlog-level: warning\n"
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
hosts:
  udp-target.test: {LOOPBACK}
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop_port}}}
"""
    cases = {
        "aes": "fixed",
        "chacha": "fixed",
        "none": "fixed",
        "websocket": "xudp",
        "packetaddr": "packetaddr",
        "chained": "xudp",
        "packet-chained": "packetaddr",
    }
    config += node("aes", tcp_port, "aes-128-gcm")
    config += node("chacha", tcp_port, "chacha20-poly1305")
    config += node("none", tcp_port, "none")
    config += node("websocket", ws_port, "aes-128-gcm", """    packet-encoding: xudp
    network: ws
    ws-opts: {path: /packet}
""")
    config += node("packetaddr", tcp_port, "none", "    packet-encoding: packetaddr\n")
    config += node("chained", tcp_port, "none", "    xudp: true\n    dialer-proxy: hop\n")
    config += node("packet-chained", tcp_port, "chacha20-poly1305",
                   "    packet-encoding: packet\n    dialer-proxy: hop\n")
    config += f"""
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(cases)}]}}
rules: ["MATCH,Choose"]
"""
    with ExitStack() as stack:
        stack.enter_context(daemon(original, relay, relay_ctl, relay_mixed))
        stack.enter_context(daemon(original, hop, hop_ctl, hop_port))
        stack.enter_context(daemon(binary, config, ctl, mixed))
        for name, mode in cases.items():
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            status, _, info = request(ctl, "GET", f"/proxies/{name}")
            assert status == 200 and info["xudp"] == (mode == "xudp"), info
            client = start_client(stack)
            first, second = target(LOOPBACK, primary), target(LOOPBACK, alternate)
            large = bytes(range(256)) * 31
            source = exchange(client, mixed, first, large)
            assert exchange(
                client, mixed, second, b"second", origin=first if mode == "fixed" else second,
            ) == source
            assert exchange(
                client, mixed, target("udp-target.test", primary), b"host", origin=first,
            ) == source
            uploaded, downloaded = len(large) + 10, len(large) + 16
            if mode == "fixed":
                header = b"\0\0\0" + first
                client.sendto(header + b"burst", (LOOPBACK, mixed))
                client.sendto(header + b"packet-two", (LOOPBACK, mixed))
                replies = [client.recvfrom(65535), client.recvfrom(65535)]
                assert all(peer == (LOOPBACK, mixed) for _, peer in replies), replies
                prefix = header + struct.pack("!H", source)
                assert {reply for reply, _ in replies} == {
                    prefix + b"burst", prefix + b"packet-two",
                }, replies
                uploaded += 15
                downloaded += 19
                if name != "none":
                    client.settimeout(0.2)
                    no_reply(client, mixed, header)
                    client.settimeout(2)
                    assert exchange(client, mixed, first, b"alive") == source
                    uploaded += 5
                    downloaded += 7
            if mode == "packetaddr":
                assert exchange(client, mixed, first, b"") == source
                uploaded += 4 * 7
                downloaded += 2
            if ipv6 is not None and mode != "fixed":
                assert exchange(client, mixed, target("::1", ipv6), b"v6") == source
                uploaded += 2 + (19 if mode == "packetaddr" else 0)
                downloaded += 4
            entry = connection(ctl, client)
            assert entry["chains"] == [name, "Choose"], entry
            assert entry["metadata"]["remoteDestination"] == LOOPBACK, entry
            assert (entry["upload"], entry["download"]) == (uploaded, downloaded), entry
            if "chained" in name:
                assert any(
                    row["chains"] == ["hop"] and row["metadata"]["type"] == "Inner"
                    and row["metadata"]["network"] == "tcp"
                    for row in snapshot(ctl)["connections"]
                )
            if name == "none":
                client.settimeout(0.2)
                no_reply(client, mixed, b"\0\0\0" + first)
                connection(ctl, client, wanted=False)
                client.settimeout(2)
                exchange(client, mixed, first, b"reopen")
                replacement = connection(ctl, client)
                assert replacement["id"] != entry["id"], replacement
                entry = replacement
            assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
            connection(ctl, client, wanted=False)
            print(f"{binary}: VMess UDP {name} parity assertions passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        primary = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        alternate = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        try:
            ipv6 = stack.enter_context(serving(EchoV6(("::1", 0), Echo)))
        except OSError:
            ipv6 = None
        binaries = [original] if args.reference_only else [original, str(Path(args.build).resolve())]
        for binary in binaries:
            verify(binary, original, primary, alternate, ipv6)


if __name__ == "__main__":
    main()
