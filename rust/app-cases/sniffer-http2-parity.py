#!/usr/bin/env python3
"""Compare cleartext HTTP/2 sniffing and byte preservation through a live tunnel."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


tcp = runpy.run_path(str(Path(__file__).with_name("sniffer-tcp-parity.py")))
controller = tcp["controller"]
socks = tcp["socks"]
LOOPBACK, OTHER = tcp["LOOPBACK"], tcp["OTHER"]
DOMAIN = "www.example.com"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags, stream, payload):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


def literal(index, value):
    return bytes((0x40 + index, len(value))) + value


def verify(binary, target_port):
    setting = frame(4, 0, 0, b"")
    authority = literal(1, DOMAIN.encode())
    # RFC 7541 request example with Huffman coding, including the indexed :authority name.
    huffman = bytes.fromhex("828684418cf1e3c2e5f23a6ba0ab90f4ff")
    base = PREFACE + setting
    headers = frame(1, 4, 1, huffman)
    split = (frame(1, 0, 1, huffman[:5]) + frame(9, 0, 1, huffman[5:9])
             + frame(9, 4, 1, huffman[9:]))
    padded = frame(1, 0x2c, 1, b"\x07" + b"\0" * 5 + huffman + b"\0" * 7)
    host = literal(38, DOMAIN.encode())
    never_indexed = b"\x10\x04host" + bytes((len(DOMAIN),)) + DOMAIN.encode()
    dynamic = literal(38, b"") + literal(62, DOMAIN.encode())
    precedence = literal(38, b"alternate.sniff.test") + authority
    large = frame(1, 4, 1, authority + b"\x82" * 4096)
    no_host_padded = frame(1, 12, 1, b"\x08\x82" + b"\0" * 8)
    cases = [
        ("split-preface", [base[:2], base[2:25], base[25:] + headers], b"", True),
        ("continuation", [base + split[:15], split[15:28], split[28:]], b"", True),
        ("padding-and-priority", [base + padded[:9], padded[9:13], padded[13:]], b"", True),
        ("literal-host", [base + frame(1, 4, 1, host)], b"", True),
        ("never-indexed-host", [base + frame(1, 4, 1, never_indexed)], b"", True),
        ("indexed-name", [base + frame(1, 4, 1, b"\x20\x3f\xe1\x1f" + dynamic)], b"", True),
        ("split-table-size", [
            base + frame(1, 0, 1, b"\x82\x3f") + frame(9, 4, 1, b"\xe1\x1f" + authority),
        ], b"", True),
        ("authority-precedence", [base + frame(1, 4, 1, precedence)], b"", True),
        ("normalize-authority", [base + frame(1, 4, 1, literal(1, b"WWW.EXAMPLE.COM.:80"))], b"", True),
        ("early-authority", [base + large[:9 + len(authority)]], large[9 + len(authority):], True),
        ("empty-padded", [base + no_host_padded[:-8]], no_host_padded[-8:], False),
        ("invalid-settings-stream", [PREFACE + frame(4, 0, 1, b"") + headers], b"", False),
        ("initial-frame-must-be-settings", [PREFACE + headers], b"", False),
        ("unexpected-continuation", [base + frame(9, 4, 1, huffman)], b"", False),
        ("wrong-continuation-stream", [
            base + frame(1, 0, 1, huffman[:5]) + frame(9, 4, 3, huffman[5:]),
        ], b"", False),
        ("interleaved-settings", [
            base + frame(1, 0, 1, huffman[:5]) + setting + frame(9, 4, 1, huffman[5:]),
        ], b"", False),
        ("ip-authority", [base + frame(1, 4, 1, literal(1, b"127.0.0.2:80"))], b"", False),
    ]
    for name, chunks, trailing, sniffed in cases:
        ctl, mixed = controller["free_ports"](2)
        config = f"""
mixed-port: {mixed}
log-level: warning
hosts:
  {DOMAIN}: {OTHER}
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [{target_port}]
rules:
  - DOMAIN,{DOMAIN},DIRECT
  - MATCH,DIRECT
"""
        try:
            with tempfile.TemporaryDirectory(prefix="mahoro-sniffer-http2-") as directory:
                fallback = Path(directory, "fallback.log")
                env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
                with controller["daemon"](binary, config, ctl, mixed, env=env):
                    exchange(ctl, mixed, target_port, chunks, trailing, sniffed)
                assert not fallback.exists() or not fallback.read_bytes(), binary
        except Exception as error:
            raise AssertionError(f"{binary}: {name}") from error
    print(f"{binary}: {len(cases)} HTTP/2 sniffing cases passed")


def exchange(ctl, mixed, target_port, chunks, trailing, sniffed):
    with socket.create_connection((LOOPBACK, mixed), timeout=3) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + socks["target"](LOOPBACK, target_port))
        assert socks["read"](client, 10).startswith(b"\x05\x00")
        for index, chunk in enumerate(chunks):
            if index:
                time.sleep(0.025)
            client.sendall(chunk)
        if trailing:
            client.settimeout(0.75)
        address = socket.inet_ntoa(socks["read"](client, 4))
        assert address == (OTHER if sniffed else LOOPBACK), address
        if trailing:
            client.settimeout(3)
            client.sendall(trailing)
        wire = b"".join(chunks) + trailing
        assert socks["read"](client, len(wire)) == wire
        status, _, snapshot = controller["request"](ctl, "GET", "/connections")
        source_port = str(client.getsockname()[1])
        connection, = [
            item for item in snapshot["connections"]
            if item["metadata"]["sourcePort"] == source_port
        ]
        assert status == 200 and connection["rulePayload"] == (DOMAIN if sniffed else ""), connection


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        serving = controller["serving"]
        echo = tcp["Echo"]
        port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo)))
        stack.enter_context(serving(socketserver.ThreadingTCPServer((OTHER, port), echo)))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), port)


if __name__ == "__main__":
    main()
