#!/usr/bin/env python3
"""Check opaque XUDP source IDs on the wire against the pinned Mihomo."""

import argparse
from contextlib import ExitStack, contextmanager
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import struct
import tempfile
from uuid import UUID


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = socks["LOOPBACK"]
USER = UUID("4a07b40a-4d43-4136-a19a-e45d2271641a")
U16 = struct.Struct("!H")


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(5)
        read = socks["read"]
        assert read(stream, 17) == b"\0" + USER.bytes
        read(stream, read(stream, 1)[0])
        assert read(stream, 1) == b"\x03", "VLESS command must be Mux"
        first = True
        while True:
            size = stream.recv(2)
            if not size:
                return
            if len(size) == 1:
                size += read(stream, 1)
            header = read(stream, U16.unpack(size)[0])
            payload = read(stream, U16.unpack(read(stream, 2))[0])
            status = b"\x01" if first else b"\x02"
            assert header[:5] == b"\0\0" + status + b"\x01\x02", header.hex()
            assert header[7:12] == b"\x01" + socket.inet_aton(LOOPBACK), header.hex()
            assert len(header) == (20 if first else 12), header.hex()
            self.server.frames.put((payload, header[12:]))

            reply_header = b"\0\0\x02\x01" + header[4:12]
            reply_payload = b"\0\0" + payload
            if first:
                stream.sendall(b"\0\0")  # VLESS response preface.
            stream.sendall(
                U16.pack(len(reply_header)) + reply_header
                + U16.pack(len(reply_payload)) + reply_payload
            )
            first = False


def config(listener, relay):
    return f"""
mixed-port: {listener}
log-level: warning
mode: rule
proxies:
  - name: xudp
    type: vless
    server: {LOOPBACK}
    port: {relay}
    uuid: "{USER}"
    udp: true
    packet-encoding: xudp
rules: ["MATCH,xudp"]
"""


def verify(binary, server, relay, env=None):
    control, mixed, first, second = socks["free_ports"](4)
    first = socks["target"](LOOPBACK, first)
    second = socks["target"](LOOPBACK, second)

    def send(client, listener, target, payload):
        socks["exchange"](client, listener, target, payload)
        seen, identifier = server.frames.get(timeout=2)
        assert seen == payload, (seen, payload)
        return identifier

    @contextmanager
    def start_loaded(control, mixed, runtime):
        current = config(mixed, relay)
        with socks["daemon"](binary, current, control, mixed, env=runtime):
            # A completed reload waits for the pinned tunnel to enable forwarding.
            result = socks["request"](control, "PUT", "/configs", {"payload": current})
            assert result[0] == 204, (binary, result)
            yield

    with tempfile.TemporaryDirectory(prefix="mahoro-xudp-id-") as directory:
        fallback = Path(directory, "fallback.jsonl")
        runtime = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), **(env or {})}
        with ExitStack() as stack:
            primary = socks["start_client"](stack)
            alternate = socks["start_client"](stack)
            with start_loaded(control, mixed, runtime):
                original = send(primary, mixed, first, b"first carrier")
                assert len(original) == 8 and original != bytes(8)
                assert send(primary, mixed, second, b"existing carrier") == b""
                other = send(alternate, mixed, first, b"different source")
                assert len(other) == 8 and other not in (bytes(8), original)

                row = socks["connection"](control, primary)
                assert socks["request"](control, "DELETE", "/connections/" + row["id"])[0] == 204
                socks["connection"](control, primary, wanted=False)
                assert send(primary, mixed, second, b"replacement carrier") == original

            control, mixed = socks["free_ports"](2)
            with start_loaded(control, mixed, runtime):
                fresh = send(primary, mixed, first, b"new process, same source")
                assert len(fresh) == 8 and fresh not in (bytes(8), original)
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    print(f"{binary}: XUDP NEW, KEEP, per-source carrier affinity and process seed passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay)
    server.frames = queue.Queue()
    with socks["serving"](server) as relay:
        verify(args.original, server, relay)
        verify(args.build, server, relay)
        if args.front_door:
            verify(args.front_door, server, relay)


if __name__ == "__main__":
    main()
