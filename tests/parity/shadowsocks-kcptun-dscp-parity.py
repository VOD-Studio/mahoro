#!/usr/bin/env python3
"""Compare named Kcptun IPv4 TOS and IPv6 Traffic Class on loopback."""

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
def relay(address, host, family, outgoing):
    if family == socket.AF_INET:
        level, enable, control_type = socket.IPPROTO_IP, socket.IP_RECVTOS, socket.IP_TOS
    else:
        level, enable, control_type = socket.IPPROTO_IPV6, socket.IPV6_RECVTCLASS, socket.IPV6_TCLASS
    client_family, server_family = (family, socket.AF_INET) if outgoing else (socket.AF_INET, family)
    with socket.socket(client_family, socket.SOCK_DGRAM) as client:
        with socket.socket(server_family, socket.SOCK_DGRAM) as server:
            client.bind((host if outgoing else LOOPBACK, 0))
            measured = client if outgoing else server
            measured.setsockopt(level, enable, 1)
            server.connect(address)
            observed = Queue()
            stop = Event()

            def forward():
                client_address = None
                while not stop.is_set():
                    ready, _, _ = select.select((client, server), (), (), 0.1)
                    for sock in ready:
                        packet, fields, _, source = sock.recvmsg(2048, socket.CMSG_SPACE(4))
                        for layer, field, value in fields:
                            if (layer, field) == (level, control_type):
                                observed.put(int.from_bytes(value, sys.byteorder))
                        if sock is client:
                            client_address = source
                            server.send(packet)
                        elif client_address is not None:
                            client.sendto(packet, client_address)

            thread = Thread(target=forward, daemon=True)
            thread.start()
            try:
                yield client.getsockname()[1], observed
            finally:
                stop.set()
                thread.join(timeout=1)
                assert not thread.is_alive()


def verify(binary, original, endpoints, family, host, configured, expected, outgoing, *, listen=None):
    echo, health = endpoints
    server_ctl, server_mixed, client_ctl, client_mixed = named["free_ports"](4)
    backend = LOOPBACK if outgoing else host
    listener_host = listen or backend
    listener_family = socket.AF_INET6 if ":" in listener_host else socket.AF_INET
    with socket.socket(listener_family, socket.SOCK_DGRAM) as reserved:
        reserved.bind((listener_host, 0))
        port = reserved.getsockname()[1]
    options = {"key": named["KEY"], "crypt": "aes-128-gcm"}
    marked = options if configured is None else options | {"dscp": configured}
    listener = named["listener"](port, options if outgoing else marked) | {"listen": listener_host}
    server = {"mixed-port": server_mixed, "mode": "direct", "listeners": [listener]}
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="kcptun-dscp-"))
        fallback = Path(directory, "fallback.log")
        server_binary = original if outgoing else binary
        stack.enter_context(named["daemon"](server_binary, json.dumps(server), server_ctl, server_mixed,
                                           env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        named["ready"](server_mixed, health)
        relay_port, observed = stack.enter_context(relay((backend, port), host, family, outgoing))
        proxy = named["node"]("Kcptun", relay_port, marked if outgoing else options)
        proxy["server"] = host if outgoing else LOOPBACK
        client = {"ipv6": True, "mixed-port": client_mixed, "mode": "rule", "proxies": [proxy],
                  "rules": [f"DST-PORT,{health},DIRECT", "MATCH,Kcptun"]}
        client_binary = binary if outgoing else original
        stack.enter_context(named["daemon"](client_binary, json.dumps(client), client_ctl, client_mixed,
                                           env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        named["ready"](client_mixed, health)
        with named["proxy_client"](client_mixed, echo, "socks5") as stream:
            named["exchange"](stream, b"named Kcptun Traffic Class")
        values = [observed.get(timeout=1)]
        while not observed.empty():
            values.append(observed.get_nowait())
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        role = "outbound" if outgoing else "inbound"
        endpoint = host if outgoing else listener_host
        print(f"{Path(binary).name} {role} {endpoint!r}, dscp {configured}, Traffic Class {values[0]}",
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
    profiles = (
        (socket.AF_INET, LOOPBACK, ((None, 0), (13, 52), (-1, 252), (255, 252), (269, 52))),
        (socket.AF_INET6, "::1", ((None, 0), (13, 13), (-1, 0), (255, 255), (269, 0))),
    )
    with ExitStack() as stack:
        endpoints = tuple(
            stack.enter_context(named["serving"](
                socketserver.ThreadingTCPServer((LOOPBACK, 0), named["outbound"]["TcpEcho"])))
            for _ in range(2)
        )
        for executable in (args.original, args.build, args.front_door):
            if executable:
                binary = str(executable.resolve())
                for outgoing in (False, True):
                    for family, host, cases in profiles:
                        for configured, expected in cases:
                            verify(binary, original, endpoints, family, host, configured, expected, outgoing)
                for configured, expected in ((None, 0), (13, 52)):
                    verify(binary, original, endpoints, socket.AF_INET, LOOPBACK, configured, expected,
                           False, listen="::ffff:127.0.0.1")


if __name__ == "__main__":
    main()
