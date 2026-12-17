#!/usr/bin/env python3
"""Verify inbound remote and local address metadata on real loopback relays."""

import argparse
from contextlib import ExitStack
import http.client
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


CASES = Path(__file__).resolve().parent
udp = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOOPBACK = udp["LOOPBACK"]
LONG_HOST = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 62])
PROBE = b"x"


class Gateway(socketserver.StreamRequestHandler):
    def handle(self):
        verb, destination, _ = self.rfile.readline().split()
        assert verb == b"CONNECT"
        http.client.parse_headers(self.rfile)
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        assert self.rfile.read(len(PROBE)) == PROBE
        self.wfile.write(destination + b"\n")
        self.rfile.read(1)


def exercise(binary, relay, echo, fallback):
    ctl, mixed = udp["free_ports"](2)
    config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
hosts:
  origin.test: {LOOPBACK}
proxies:
  - {{name: Gateway, type: http, server: {LOOPBACK}, port: {relay}}}
rules: ['NETWORK,UDP,DIRECT', 'MATCH,Gateway']
"""
    with udp["daemon"](str(binary), config, ctl, mixed,
                       env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
        def verify(client, network, kind, host, port):
            _, _, snapshot = udp["request"](ctl, "GET", "/connections")
            record, = [
                item for item in snapshot["connections"]
                if item["metadata"]["sourcePort"] == str(client.getsockname()[1])
            ]
            meta = record["metadata"]
            name = "DEFAULT-SOCKS" if network == "udp" else "DEFAULT-MIXED"
            assert (
                meta["network"], meta["type"], meta["host"], meta["destinationPort"],
                meta["sourceIP"], meta["inboundIP"], meta["inboundPort"], meta["inboundName"],
            ) == (network, kind, host, str(port), LOOPBACK, LOOPBACK, str(mixed), name), meta

        for host in ("absolute.test...", LONG_HOST + "."):
            with socket.create_connection((LOOPBACK, mixed), timeout=3) as stream:
                stream.sendall(b"\x05\x01\x00")
                assert udp["read"](stream, 2) == b"\x05\x00"
                stream.sendall(b"\x05\x01\x00" + udp["target"](host, 2345))
                assert udp["read"](stream, 10)[:2] == b"\x05\x00"
                stream.sendall(PROBE)
                with stream.makefile("rb") as response:
                    destination = response.readline()
                    assert destination == f"{host.rstrip('.')}:2345\n".encode(), (host, destination)
                verify(stream, "tcp", "Socks5", host.rstrip("."), 2345)

        for host, recorded in (("connect.test", "connect.test"), (LOOPBACK, "")):
            with socket.create_connection((LOOPBACK, mixed), timeout=3) as stream:
                stream.sendall(f"CONNECT {host}. HTTP/1.1\r\nHost: {host}.\r\n\r\n".encode())
                with stream.makefile("rb") as response:
                    assert b" 200 " in response.readline()
                    http.client.parse_headers(response)
                    stream.sendall(PROBE)
                    assert response.readline() == f"{host}:80\n".encode()
                verify(stream, "tcp", "HTTPS", recorded, 80)

        with ExitStack() as stack:
            client = udp["start_client"](stack)
            udp["exchange"](client, mixed, udp["target"]("origin.test.", echo), b"hostname",
                            origin=udp["target"](LOOPBACK, echo))
            verify(client, "udp", "Socks5", "origin.test", echo)
    print(f"{binary}: inbound address metadata 5/5")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    options = parser.parse_args()
    with ExitStack() as stack:
        relay = stack.enter_context(udp["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), Gateway)))
        echo = stack.enter_context(udp["serving"](socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-inbound-address-")))
        fallback = home / "fallback.log"
        for arg in (options.original, options.build, options.front_door):
            if arg:
                exercise(Path(arg).resolve(), relay, echo, fallback)
        if options.front_door:
            assert not fallback.exists() or fallback.stat().st_size == 0


if __name__ == "__main__":
    main()
