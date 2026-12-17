#!/usr/bin/env python3
"""Route DNS over QUIC through a local SOCKS5 UDP relay."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import select
import socket
import socketserver
import tempfile


doq = runpy.run_path(str(Path(__file__).with_name("dns-quic-parity.py")))
socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, request, LOOPBACK, ANSWER = (
    doq[name] for name in ("daemon", "free_ports", "request", "LOOPBACK", "ANSWER")
)
read, target, serving = (socks[name] for name in ("read", "target", "serving"))


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        control = self.request
        control.settimeout(5)
        version, size = read(control, 2)
        assert version == 5 and 0 in read(control, size)
        control.sendall(b"\x05\x00")
        assert read(control, 3) == b"\x05\x03\x00"
        header = read(control, 1)
        address_length = {1: 4, 4: 16}[header[0]]
        read(control, address_length + 2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((LOOPBACK, 0))
            self.server.associations.append(udp.getsockname()[1])
            control.sendall(b"\x05\x00\x00" + target(*udp.getsockname()))
            self.forward(control, udp)

    def forward(self, control, udp):
        upstream = self.server.upstream
        header = b"\x00\x00\x00" + target(*upstream)
        client = None
        while True:
            ready, _, _ = select.select([control, udp], [], [], 6)
            if not ready or control in ready:
                return
            wire, source = udp.recvfrom(65535)
            if source == upstream:
                assert client is not None
                udp.sendto(header + wire, client)
            else:
                assert wire.startswith(header), wire[:len(header)].hex()
                client = source
                self.server.forwarded.append((udp.getsockname()[1], len(wire) - len(header)))
                udp.sendto(wire[len(header):], upstream)


def exercise(binary, relay, doq_port, events, certificate):
    ctl, mixed = free_ports(2)
    endpoint = f"quic://{LOOPBACK}:{doq_port}"
    relay_port = relay.server_address[1]
    forwarded = relay.forwarded
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
proxies:
  - {{name: Relay, type: socks5, server: {LOOPBACK}, port: {relay_port}, udp: true}}
rules:
  - 'NETWORK,UDP,Relay'
  - 'MATCH,REJECT'
dns:
  enable: true
  nameserver: ['{endpoint}']
  default-nameserver: ['{endpoint}']
  proxy-server-nameserver: ['{endpoint}']
  nameserver-policy:
    '+.routed.test': ['{endpoint}#Relay']
"""
    config += doq["tls"]["tls_config"](certificate)
    with daemon(binary, config, ctl, mixed):
        before = len(forwarded)
        doq["expect_answer"](ctl, "direct.test", ANSWER)
        assert len(forwarded) == before, forwarded

        doq["expect_answer"](ctl, "one.routed.test", ANSWER)
        doq["expect_answer"](ctl, "two.routed.test", ANSWER)
        sent = forwarded[before:]
        assert len(sent) >= 2 and len({port for port, _ in sent}) == 1, sent

        route_all = config.replace("  enable: true\n", "  enable: true\n  respect-rules: true\n")
        doq["replace"](ctl, route_all)
        before = len(forwarded)
        doq["expect_answer"](ctl, "rules.test", ANSWER)
        assert len(forwarded) > before, forwarded

        reject = route_all.replace("'NETWORK,UDP,Relay'", "'NETWORK,UDP,REJECT'")
        doq["replace"](ctl, reject)
        before = len(relay.associations)
        start = len(events)
        doq["expect_error"](ctl, "rejected.test")
        assert len(relay.associations) == before, relay.associations
        assert not any(event.get("label") == "rejected" for event in events[start:]), events
    print(f"{binary}: DoQ explicit routing, connection reuse, respect-rules and reject passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-doq-routing-"))
        executable = doq["go_server"](tmp)
        cert, key = stack.enter_context(doq["tls"]["providers"]["loopback_certificate"]())
        port, events = stack.enter_context(doq["server"](executable, cert, key))
        relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay)
        relay.upstream = LOOPBACK, port
        relay.associations = []
        relay.forwarded = []
        stack.enter_context(serving(relay))
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), relay, port, events, cert.read_text())
        assert not [event for event in events if event["event"] == "error"], events


if __name__ == "__main__":
    main()
