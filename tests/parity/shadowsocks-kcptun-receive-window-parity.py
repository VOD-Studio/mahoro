#!/usr/bin/env python3
"""Compare named Kcptun receive-window boundaries and advertised credit."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile
import time

CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "shadowsocks-kcptun-inbound-parity.py"))
outbound = named["outbound"]
socks = named["socks"]
LOOPBACK = named["LOOPBACK"]
AES_GCM = named["AES_GCM_OPTIONS"]
KCP_PUSH = "81"


def role_options(options, receive_window, inbound):
    tuned = options | {"rcvwnd": receive_window}
    if receive_window > 0xffffffff:
        tuned |= {"mode": "custom", "sndwnd": (1 << 32) + 128, "nodelay": 1 << 32,
                  "interval": 10, "resend": 1 << 31, "nc": 1 << 32}
    return (tuned, options) if inbound else (options, tuned)


def verify_transfer(server, client, endpoints, inbound, window):
    tcp, udp, health = endpoints
    server_options, client_options = role_options(AES_GCM | {"smuxver": 2}, window, inbound)
    version = 1 if inbound else 2
    with named["setup"](server, client, health, server_options, version, client_options=client_options) as (
        ctl, _, mixed, port, _
    ), ExitStack() as stack:
        stream = stack.enter_context(named["proxy_client"](mixed, tcp, "socks5"))
        named["exchange"](stream, b"receive-window TCP " + bytes(range(256)))
        udp_client = socks["start_client"](stack, seconds=5)
        target = socks["target"](LOOPBACK, udp)
        source = socks["exchange"](udp_client, mixed, target, b"receive-window UoT")
        assert source == socks["exchange"](udp_client, mixed, target, bytes(range(26)))
        flows = named["wait_rows"](ctl, port, lambda rows: len(rows) == 2)
        assert {row["metadata"]["network"] for row in flows} == {"tcp", "udp"}, flows
        assert len({row["metadata"]["sourcePort"] for row in flows}) == 1, flows
    role = "inbound" if inbound else "outbound"
    print(f"{Path(server).name} <- {Path(client).name} {role} rcvwnd={window}, "
          f"exact authenticated TCP and UoT v{version}", flush=True)


def first_push(log, direction):
    deadline = time.monotonic() + 4
    while True:
        for row in log.read_text().splitlines()[1:]:
            side, command, credit, una = row.split()
            if side == direction and command == KCP_PUSH:
                return int(credit), int(una)
        assert time.monotonic() < deadline, log.read_text()
        time.sleep(0.02)


def verify_credit(server, client, endpoints, relay, log, inbound, window, expected):
    tcp, _, health = endpoints
    raw = AES_GCM | {"datashard": -1, "parityshard": -1, "nocomp": True}
    server_options, client_options = role_options(raw, window, inbound)
    with named["setup"](server, client, health, server_options, 2, client_options=client_options,
                        udp_relay=lambda port: outbound["kcp_peer"](relay, port, {"window": True}, log)) as (
        _, _, mixed, _, _
    ):
        with socket.create_connection((LOOPBACK, mixed), timeout=2) as stream:
            stream.sendall(b"\x05\x01\x00")
            assert socks["read"](stream, 2) == b"\x05\x00"
            connect = b"\x05\x01\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", tcp)
            stream.sendall(connect + b"ordinary localhost window capture")
            # The 65,536 profile can advertise zero while empty. Only wait for
            # its authenticated KCP header, leaving the app response unread.
            credit, una = first_push(log, "server" if inbound else "client")
        assert credit == expected and (una > 0 if inbound else una == 0), log.read_text()
    role = "inbound" if inbound else "outbound"
    print(f"{Path(server).name} <- {Path(client).name} {role} rcvwnd={window}, "
          f"first PUSH credit={credit}, UNA={una}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--relay", type=Path, required=True)
    args = parser.parse_args()
    original = str(args.original.resolve())
    relay = str(args.relay.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kcptun-receive-window-")))
        tcp_echo = outbound["TcpEcho"]
        endpoints = (
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
            stack.enter_context(named["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"]))),
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
        )
        for executable in (args.original, args.build, args.front_door):
            if executable:
                binary = str(executable.resolve())
                for inbound, server, client in ((True, binary, original), (False, original, binary)):
                    for window in (65535, 65537, 65538, 1048583, 2147483647, 4295032834):
                        verify_transfer(server, client, endpoints, inbound, window)
                    for window in (65535, 65536, 65538, 131072, 1048583, 2147483647, 2147483648, 4295032834):
                        verify_credit(server, client, endpoints, relay, work / "relay.log", inbound,
                                      window, window & 0xffff)
                    # Above half the sequence space kcp-go ignores sequence zero.
                    # A client still sends an initial PUSH carrying its exact credit.
                    if not inbound:
                        verify_credit(server, client, endpoints, relay, work / "relay.log", inbound,
                                      4294967295, 65535)
                        verify_credit(server, client, endpoints, relay, work / "relay.log", inbound,
                                      4294967296, 0)


if __name__ == "__main__":
    main()
