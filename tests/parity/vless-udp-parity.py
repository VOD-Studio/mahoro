#!/usr/bin/env python3
"""Compare VLESS XUDP and packetaddr egress against a real mihomo relay."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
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
UUID = "4a07b40a-4d43-4136-a19a-e45d2271641a"


def listener(name, port, ws=False):
    config = f"""
  - name: {name}
    type: vless
    listen: {LOOPBACK}
    port: {port}
    allow-insecure: true
    users: [{{username: fixture, uuid: "{UUID}"}}]
"""
    return config + ("    ws-path: /packet\n" if ws else "")


def node(name, port, options=""):
    return f"""
  - name: {name}
    type: vless
    server: {LOOPBACK}
    port: {port}
    uuid: "{UUID}"
    udp: true
{options}"""


def verify(binary, original, primary, alternate, ipv6):
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_port, tcp_port, ws_port = free_ports(8)
    relay = f"mixed-port: {relay_mixed}\nmode: direct\nlog-level: warning\nlisteners:"
    relay += listener("tcprelay", tcp_port) + listener("wsrelay", ws_port, ws=True)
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
    config += node("default", tcp_port)
    config += node("websocket", ws_port, "    network: ws\n    ws-opts: {path: /packet}\n")
    config += node("packetaddr", tcp_port, "    packet-encoding: packetaddr\n")
    config += node("upgrade", ws_port, """    packet-encoding: packet
    network: ws
    ws-opts: {path: /packet, v2ray-http-upgrade: true}
""")
    config += node("chained", tcp_port, "    dialer-proxy: hop\n    packet-encoding: xudp\n")
    config += """
proxy-groups:
  - {name: Choose, type: select, proxies: [default, websocket, packetaddr, upgrade, chained]}
rules: ["MATCH,Choose"]
"""
    with ExitStack() as stack:
        stack.enter_context(daemon(original, relay, relay_ctl, relay_mixed))
        stack.enter_context(daemon(original, hop, hop_ctl, hop_port))
        stack.enter_context(daemon(binary, config, ctl, mixed))
        for name in ("default", "websocket", "packetaddr", "upgrade", "chained"):
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            uses_packetaddr = name in ("packetaddr", "upgrade")
            status, _, info = request(ctl, "GET", f"/proxies/{name}")
            assert status == 200 and info["xudp"] == (not uses_packetaddr), info
            client = start_client(stack)
            first, second = target(LOOPBACK, primary), target(LOOPBACK, alternate)
            large = bytes(range(256)) * 31
            source = exchange(client, mixed, first, large)
            assert exchange(client, mixed, second, b"second") == source
            assert exchange(
                client, mixed, target("udp-target.test", primary), b"host", origin=first,
            ) == source
            uploaded, downloaded = len(large) + 10, len(large) + 16
            if uses_packetaddr:
                assert exchange(client, mixed, first, b"") == source
                uploaded += 4 * 7
                downloaded += 2
            else:
                client.settimeout(0.2)
                no_reply(client, mixed, b"\0\0\0" + first)
                client.settimeout(2)
            if ipv6 is not None:
                assert exchange(client, mixed, target("::1", ipv6), b"v6") == source
                uploaded += 2 + (19 if uses_packetaddr else 0)
                downloaded += 4
            entry = connection(ctl, client)
            assert entry["chains"] == [name, "Choose"], entry
            assert entry["metadata"]["remoteDestination"] == LOOPBACK, entry
            assert (entry["upload"], entry["download"]) == (uploaded, downloaded), entry
            if name == "chained":
                assert any(
                    row["chains"] == ["hop"] and row["metadata"]["type"] == "Inner"
                    and row["metadata"]["network"] == "tcp"
                    for row in snapshot(ctl)["connections"]
                )
            assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
            connection(ctl, client, wanted=False)
            print(f"{binary}: VLESS UDP {name} parity assertions passed", flush=True)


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
