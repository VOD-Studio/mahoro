#!/usr/bin/env python3
"""Measure the effective UDP payload limit on ordinary named Kcptun traffic."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import socketserver


named = runpy.run_path(str(Path(__file__).resolve().with_name("shadowsocks-kcptun-inbound-parity.py")))
LOOPBACK = named["LOOPBACK"]
GCM = named["AES_GCM_OPTIONS"]
socks = named["socks"]
PROFILES = (
    ("default", GCM, 1350),
    ("gcm-fec-below-minimum", GCM | {"mtu": 85}, 1400),
    ("gcm-fec-minimum", GCM | {"mtu": 86}, 86),
    ("gcm-no-fec-below-minimum", GCM | {"mtu": 77, "datashard": -1, "parityshard": -1}, 1400),
    ("gcm-no-fec-minimum", GCM | {"mtu": 78, "datashard": -1, "parityshard": -1}, 78),
    ("negative", GCM | {"mtu": -1, "crypt": "aes-128"}, 1400),
    ("above-maximum", GCM | {"mtu": 1600}, 1500),
)


def measure_udp(server_port, maxima):
    upstream = LOOPBACK, server_port
    client = None

    class Relay(socketserver.BaseRequestHandler):
        def handle(self):
            nonlocal client
            packet, udp = self.request
            if self.client_address == upstream:
                assert client is not None
                maxima[1] = max(maxima[1], len(packet))
                target = client
            else:
                assert client is None or client == self.client_address
                client = self.client_address
                maxima[0] = max(maxima[0], len(packet))
                target = upstream
            udp.sendto(packet, target)

    return named["serving"](socketserver.UDPServer((LOOPBACK, 0), Relay))


def verify(server, client, endpoints, version, profile):
    label, options, expected = profile
    tcp, udp, health = endpoints
    maxima = [0, 0]
    with named["setup"](server, client, health, options, version,
                        udp_relay=lambda port: measure_udp(port, maxima)) as (
        ctl, _, mixed, port, _
    ), ExitStack() as stack:
        stream = stack.enter_context(named["proxy_client"](mixed, tcp, "socks5"))
        named["exchange"](stream, bytes(range(256)) * 32)
        udp_client = socks["start_client"](stack, seconds=5)
        target = socks["target"](LOOPBACK, udp)
        first = socks["exchange"](udp_client, mixed, target, b"effective Kcptun UDP MTU")
        assert first == socks["exchange"](udp_client, mixed, target, bytes(range(256))), label
        flows = named["wait_rows"](ctl, port, lambda rows: len(rows) == 2)
        assert {item["metadata"]["network"] for item in flows} == {"tcp", "udp"}, flows
        assert len({item["metadata"]["sourcePort"] for item in flows}) == 1, flows
        assert maxima == [expected, expected], (label, expected, maxima)
    print(f"{Path(server).name} <- {Path(client).name} {label}: "
          f"{maxima[0]}/{maxima[1]} byte UDP payloads, exact TCP and UoT v{version}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    original = str(args.original.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with ExitStack() as stack:
        tcp_echo = named["outbound"]["TcpEcho"]
        endpoints = (
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
            stack.enter_context(named["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"]))),
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
        )
        for profile in PROFILES:
            verify(original, original, endpoints, 1, profile)
        for binary in (args.build, args.front_door):
            if binary:
                candidate = str(binary.resolve())
                for profile in PROFILES:
                    verify(candidate, original, endpoints, 1, profile)
                    verify(original, candidate, endpoints, 2, profile)


if __name__ == "__main__":
    main()
