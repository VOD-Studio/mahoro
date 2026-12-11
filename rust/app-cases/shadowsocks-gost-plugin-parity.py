#!/usr/bin/env python3
"""Check the Shadowsocks GOST WebSocket plugin against the pinned Mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
from tempfile import TemporaryDirectory


CASES = Path(__file__).resolve().parent
gost = runpy.run_path(str(CASES / "gost-relay-parity.py"))
ws = runpy.run_path(str(CASES / "proxy-ws-early-data-parity.py"))
ss = runpy.run_path(str(CASES / "shadowsocks-udp-parity.py"))
daemon, free_ports, LOOPBACK, serving = (
    gost[name] for name in ("daemon", "free_ports", "LOOPBACK", "serving")
)
connect_socks, read, target = (gost[name] for name in ("connect_socks", "read", "target"))


class Upload:
    def __init__(self, writer):
        self.writer = writer
        self.buffer = bytearray()
        self.open = False

    def write(self, data):
        self.buffer.extend(data)

    async def drain(self):
        while len(self.buffer) >= 8:
            version, command, length, stream_id = struct.unpack_from("<BBHI", self.buffer)
            assert version == 1 and stream_id == 3, (version, command, stream_id)
            if len(self.buffer) < 8 + length:
                break
            if command == 0:
                assert not self.open and length == 0
                self.open = True
            elif command == 2:
                assert self.open and length
                self.writer.write(self.buffer[8:8 + length])
            else:
                assert command == 1 and length == 0 and self.open
                self.writer.write_eof()
            del self.buffer[:8 + length]
        await self.writer.drain()


class Download:
    def __init__(self, reader):
        self.reader = reader

    async def read(self, size):
        data = await self.reader.read(size - 8)
        if not data:
            return b""
        return struct.pack("<BBHI", 1, 2, len(data), 3) + data


class SmuxRelay(ws["RelayHandler"]):
    @staticmethod
    def wrap_backend(reader, writer):
        return Download(reader), Upload(writer)


def config(mixed, relay, options):
    node = {
        "name": "gost", "type": "ss", "server": LOOPBACK, "port": relay,
        "cipher": "aes-128-gcm", "password": "local-password", "udp": True,
        "udp-over-tcp": True, "udp-over-tcp-version": 2, "plugin": "gost-plugin",
        "plugin-opts": {"mode": "websocket", **options},
    }
    return f"""mixed-port: {mixed}
log-level: warning
proxies: {json.dumps([node])}
rules: ['MATCH,gost']
"""


def verify(binary, relay, tcp, udp, options, fallback):
    ctl, mixed = free_ports(2)
    config_text = config(mixed, relay.server_address[1], options)
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if fallback else None
    with daemon(binary, config_text, ctl, mixed, env=env):
        stream, _ = connect_socks(mixed, 1, target(LOOPBACK, tcp))
        with stream:
            stream.sendall(b"through GOST")
            assert read(stream, 12) == b"through GOST"

        control, peer = connect_socks(mixed, 3, target("0.0.0.0", 0))
        with control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams:
            datagrams.settimeout(4)
            datagrams.connect((LOOPBACK, peer[1]))
            address = target(LOOPBACK, udp)
            for packet in (b"datagram-1", b"datagram-2"):
                gost["dns"]["udp_send"](datagrams, address, packet)
                response = gost["dns"]["udp_recv"](datagrams, address)
                assert response[2:] == packet

    for _ in range(2):
        method, uri, protocol, headers, framed, sni, alpn, early, _ = relay.requests.get(timeout=4)
        assert (method, uri.path, uri.query, protocol, framed) == (
            "GET", "/gost", "cover=on", "HTTP/1.1", True,
        )
        hostname = options.get("headers", {}).get("Host", "bing.com")
        assert headers["host"] == hostname and not early, headers
        assert headers["x-fixture"] == "gost", headers
        if "ed=8" in options["path"]:
            early_data = ws["decode_data"](headers["sec-websocket-protocol"])
            assert early_data == struct.pack("<BBHI", 1, 0, 0, 3), early_data.hex()
        else:
            assert "sec-websocket-protocol" not in headers, headers
        expected_tls = (hostname, "http/1.1") if options.get("tls") else (None, None)
        assert (sni, alpn) == expected_tls, (sni, alpn)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", nargs="?", const="rust/app/target/debug/mihomo")
    args = parser.parse_args()
    with ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(TemporaryDirectory(prefix="mahoro-gost-ws-")))
        tls = ws["http"]["tls_context"](directory)
        fingerprint = subprocess.check_output([
            "openssl", "x509", "-in", directory / "cert.pem", "-noout", "-fingerprint", "-sha256",
        ], text=True).strip().split("=")[1]
        ctl, mixed, shadowsocks = free_ports(3)
        backend = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        backend += ss["listener"]("shadowsocks", "aes-128-gcm", "local-password", shadowsocks)
        cleanup.enter_context(daemon(str(Path(args.original).resolve()), backend, ctl, mixed))
        tcp = cleanup.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), ws["framing"]["TcpEcho"])))
        udp = cleanup.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), ss["Echo"])))
        for binary, fallback in ((args.original, None), (args.build, None),
                                 (args.front_door, directory / "fallback.log")):
            if not binary:
                continue
            binary = str(Path(binary).resolve())
            matrix = (
                (False, False, False), (False, True, False),
                (True, False, False), (True, True, False), (False, True, True),
            )
            for secure, mux, early_data in matrix:
                options = {"path": "/gost?cover=on", "headers": {"X-Fixture": "gost"},
                           "v2ray-http-upgrade": True}
                if early_data:
                    options["path"] += "&ed=8"
                if not mux:
                    options["mux"] = False
                if secure:
                    options.update(tls=True, fingerprint=fingerprint, host="cover.test")
                    options["headers"]["Host"] = "tunnel-sni.test"
                with ws["Relay"](shadowsocks, tls if secure else None, None) as relay:
                    if mux:
                        relay.RequestHandlerClass = SmuxRelay
                    with serving(relay):
                        verify(binary, relay, tcp, udp, options, fallback)
            if fallback:
                assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            print(f"{binary}: GOST plugin WebSocket/TLS and SMUX TCP/UDP parity {len(matrix)}/{len(matrix)}")


if __name__ == "__main__":
    main()
