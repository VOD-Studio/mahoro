#!/usr/bin/env python3
"""Compare named Kcptun listener IPv4 TOS and IPv6 Traffic Class on loopback."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
from queue import Queue
import runpy
import select
import socket
import socketserver
import sys
import tempfile
from threading import Event, Thread

CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "shadowsocks-kcptun-inbound-parity.py"))
LOOPBACK = named["LOOPBACK"]


@contextmanager
def relay(address, family):
    if family == socket.AF_INET:
        level, enable, control_type = socket.IPPROTO_IP, socket.IP_RECVTOS, socket.IP_TOS
    else:
        level, enable, control_type = socket.IPPROTO_IPV6, socket.IPV6_RECVTCLASS, socket.IPV6_TCLASS
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        with socket.socket(family, socket.SOCK_DGRAM) as server:
            client.bind((LOOPBACK, 0))
            server.setsockopt(level, enable, 1)
            server.connect(address)
            observed = Queue()
            stop = Event()

            def forward():
                client_address = None
                while not stop.is_set():
                    ready, _, _ = select.select((client, server), (), (), 0.1)
                    for sock in ready:
                        if sock is client:
                            packet, client_address = client.recvfrom(2048)
                            server.send(packet)
                        else:
                            packet, fields, _, _ = server.recvmsg(2048, socket.CMSG_SPACE(4))
                            for layer, field, value in fields:
                                if (layer, field) == (level, control_type):
                                    observed.put(int.from_bytes(value, sys.byteorder))
                            if client_address is not None:
                                client.sendto(packet, client_address)

            thread = Thread(target=forward, daemon=True)
            thread.start()
            try:
                yield client.getsockname()[1], observed
            finally:
                stop.set()
                thread.join(timeout=1)
                assert not thread.is_alive()


def verify(binary, original, endpoints, family, host, configured, expected):
    echo, health = endpoints
    server_ctl, server_mixed, client_ctl, client_mixed = named["free_ports"](4)
    with socket.socket(family, socket.SOCK_DGRAM) as reserved:
        reserved.bind((host, 0))
        port = reserved.getsockname()[1]
    options = {"key": named["KEY"], "crypt": "aes-128-gcm"}
    listener_options = options if configured is None else options | {"dscp": configured}
    listener = named["listener"](port, listener_options) | {"listen": host}
    server = {"mixed-port": server_mixed, "mode": "direct", "listeners": [listener]}
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="kcptun-dscp-"))
        fallback = Path(directory, "fallback.log")
        stack.enter_context(named["daemon"](binary, json.dumps(server), server_ctl, server_mixed,
                                           env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        named["ready"](server_mixed, health)
        relay_port, observed = stack.enter_context(relay((host, port), family))
        proxy = named["node"]("Kcptun", relay_port, options)
        client = {"mixed-port": client_mixed, "mode": "rule", "proxies": [proxy],
                  "rules": [f"DST-PORT,{health},DIRECT", "MATCH,Kcptun"]}
        stack.enter_context(named["daemon"](original, json.dumps(client), client_ctl, client_mixed))
        named["ready"](client_mixed, health)
        with named["proxy_client"](client_mixed, echo, "socks5") as stream:
            named["exchange"](stream, b"named Kcptun Traffic Class")
        values = [observed.get(timeout=1)]
        while not observed.empty():
            values.append(observed.get_nowait())
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        print(f"{Path(binary).name}: listen {host!r}, dscp {configured}, Traffic Class {values[0]}",
              flush=True)
        assert set(values) == {expected}, (binary, host, configured, expected, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    original = str(args.original.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with ExitStack() as stack:
        endpoints = tuple(
            stack.enter_context(named["serving"](
                socketserver.ThreadingTCPServer((LOOPBACK, 0), named["outbound"]["TcpEcho"])))
            for _ in range(2)
        )
        for executable in (args.original, args.build, args.front_door):
            if executable:
                binary = str(executable.resolve())
                for family, host, marked in ((socket.AF_INET, LOOPBACK, 52), (socket.AF_INET6, "::1", 13)):
                    verify(binary, original, endpoints, family, host, None, 0)
                    verify(binary, original, endpoints, family, host, 13, marked)


if __name__ == "__main__":
    main()
