#!/usr/bin/env python3
"""Verify domain-encoded UDP sources, Fake-IP restoration and association reuse.

Build the loopback peer from the repo root with:
CGO_ENABLED=0 go -C reference/mihomo build -tags with_gvisor -o "$PWD/target/reply-peer" "$PWD/tests/fixtures/udp-reply-source.go"
"""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess


fake = runpy.run_path(str(Path(__file__).with_name("fakeip-udp-parity.py")))
socks, local, target = (fake[key] for key in ("socks", "LOOPBACK", "target"))
PROTOCOLS = ("ss", "uot1", "uot2", "mux", "xudp", "hysteria2", "shadowquic")


class Upstream(fake["Upstream"]):
    def handle(self):
        if self.request[0][12:].lower().startswith(b"\x05reply\x04test\0"):
            self.server.reply_queries += 1
        super().handle()


def proxy(kind, port):
    node = {"name": "Peer", "server": local, "port": port, "udp": True}
    if kind == "xudp":
        return node | {"type": "vless", "uuid": "4a07b40a-4d43-4136-a19a-e45d2271641a", "packet-encoding": "xudp"}
    node["password"] = "fixture"
    if kind in ("hysteria2", "shadowquic"):
        node.update(type=kind, sni="localhost")
        if kind == "shadowquic":
            node.update(username="local")
        else:
            node["skip-cert-verify"] = True
        return node
    node.update(type="ss", cipher="none")
    if kind == "mux":
        node["smux"] = {"enabled": True, "protocol": "smux"}
    elif kind.startswith("uot"):
        node.update({"udp-over-tcp": True, "udp-over-tcp-version": int(kind[-1])})
    return node


def verify(binary, peer, kind, dns):
    ctl, mixed, listen = socks["free_ports"](3)
    upstream = f"{local}:{dns.server_address[1]}"
    with subprocess.Popen([peer, kind], stdout=subprocess.PIPE, text=True) as process, ExitStack() as stack:
        try:
            port = int(process.stdout.readline().strip().removeprefix(f"{local}:"))
            config = json.dumps({
                "mixed-port": mixed, "ipv6": True, "log-level": "warning", "mode": "rule",
                "rules": ["MATCH,Peer"], "proxies": [proxy(kind, port)],
                "dns": {"enable": True, "listen": f"{local}:{listen}", "enhanced-mode": "fake-ip",
                        "fake-ip-range": "198.18.0.1/16", "nameserver": [upstream],
                        "default-nameserver": [upstream], "use-system-hosts": False},
            })
            stack.enter_context(socks["daemon"](binary, config, ctl, mixed))
            assert socks["request"](ctl, "PUT", "/configs", {"payload": config})[0] == 204
            client = socks["start_client"](stack)
            client.connect((local, mixed))
            initial = target("127.0.0.2", 14000)
            lease = fake["lease"](listen, "echo.test", 1)
            assert lease.startswith("198.18."), "expected a Fake-IP lease"
            second = target(lease, 14001)
            third = target("::1", 14002)
            association = None
            dns.reply_queries = 0
            for destination, label in ((initial, "ready"), (second, "binary"), (second, "literal4"),
                                       (third, "literal6"), (second, "hostname"), (third, "later")):
                # ShadowQUIC's SOCKS conversion only promotes binary addresses.
                fallback = label == "hostname" or kind == "shadowquic" and label.startswith("literal")
                source = initial if fallback else destination
                client.send(b"\0\0\0" + destination + label.encode())
                try:
                    packet = client.recv(128)
                except TimeoutError:
                    raise AssertionError((kind, label, "no UDP reply", dns.reply_queries)) from None
                assert dns.reply_queries == 0, (kind, "reply-triggered DNS query")
                if not packet.startswith(b"\0\0\0" + source):
                    endpoints = {initial: "initial", second: "Fake-IP", third: "IPv6"}
                    observed = next((name for addr, name in endpoints.items()
                                     if packet.startswith(b"\0\0\0" + addr)), "unexpected endpoint")
                    raise AssertionError((kind, label, "expected", endpoints[source], "got", observed))
                assert packet[3 + len(source):] == label.encode(), (kind, label, "wrong payload")
                current = socks["connection"](ctl, client)["id"]
                if association is None:
                    association = current
                assert current == association, (kind, label, "replaced association")
        finally:
            process.terminate()
    print(f"{binary}: {kind} binary, literal IPv4/IPv6, hostname, later packet and Fake-IP sources passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--peer", default="target/reply-peer")
    parser.add_argument("--protocol", choices=PROTOCOLS)
    args = parser.parse_args()
    dns = socketserver.UDPServer((local, 0), Upstream)
    with socks["serving"](dns):
        for binary in filter(None, (args.original, args.build)):
            for kind in ((args.protocol,) if args.protocol else PROTOCOLS):
                verify(str(Path(binary).resolve()), args.peer, kind, dns)


if __name__ == "__main__":
    main()
