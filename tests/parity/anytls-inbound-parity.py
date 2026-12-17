#!/usr/bin/env python3
"""Compare named AnyTLS inbounds using pinned Mihomo and an independent wire client."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile


CASES = Path(__file__).resolve().parent
outbound = runpy.run_path(str(CASES / "anytls-outbound-parity.py"))
LOOPBACK, daemon, free_ports, read, request, serving = (
    outbound[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "request", "serving")
)
PADDING = "stop=4\n0=9-9\n1=171-171,c,201-201\n2=100-100"
SETTINGS = 4
SYN, DATA, FIN, PADDING_UPDATE, SYN_ACK = 1, 2, 3, 6, 7
GREETING = outbound["tcp"]["GREETING"]


class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        payload, server = self.request
        server.sendto(payload, self.client_address)


def record(command, stream, body=b""):
    return struct.pack("!BIH", command, stream, len(body)) + body


def read_record(wire):
    command, stream, size = struct.unpack("!BIH", read(wire, 7))
    return command, stream, read(wire, size)


def address(host, port):
    encoded = host.encode()
    return b"\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)


def authentication(password, padding=5):
    return hashlib.sha256(password.encode()).digest() + struct.pack("!H", padding) + bytes(padding)


def open_stream(wire, stream, destination, payload=b"", password=None):
    prelude = b""
    if password is not None:
        prelude = authentication(password)
        prelude += record(SETTINGS, 0, b"v=2\npadding-md5=outdated")
    wire.sendall(prelude + record(SYN, stream) + record(DATA, stream, destination + payload))


def expect_data(wire, stream, data, initial=False):
    padding, acknowledged, actual = None, not initial, b""
    while len(actual) < len(data):
        command, received, body = read_record(wire)
        if command == PADDING_UPDATE:
            padding = body
        elif command == SYN_ACK and received == stream:
            assert not body, body
            acknowledged = True
        elif command == DATA and received == stream:
            assert acknowledged
            actual += body
        elif command in (FIN, 5) and received in (0, stream):
            raise AssertionError((command, received, body))
    assert actual == data, (len(actual), actual[:80], len(data), data[:80])
    return padding


def connect(port):
    return socket.create_connection((LOOPBACK, port), timeout=5)


def expect_closed(wire):
    try:
        assert wire.recv(1) == b""
    except ConnectionResetError:
        pass


def expect_rejected(port, password, destination):
    with connect(port) as wire:
        open_stream(wire, 1, destination, b"must not transit", password=password)
        expect_closed(wire)


def expect_authentication_boundaries(port, destination):
    prelude = authentication("before")
    oversized = authentication("before", 16 * 1024 - 34 + 1)
    rejected = [prelude[:31], prelude[:33], prelude[:-1], oversized]
    for incomplete in rejected:
        with connect(port) as wire:
            wire.sendall(incomplete)
            # The first read must contain the digest, length and all declared padding.
            expect_closed(wire)

    with connect(port) as wire:
        wire.sendall(prelude)
        wire.settimeout(0.15)
        try:
            response = wire.recv(1)
        except TimeoutError:
            pass
        else:
            raise AssertionError(("Unexpected AnyTLS response before the first session frame", response))
        wire.settimeout(5)
        wire.sendall(record(SETTINGS, 0, b"v=2\npadding-md5=outdated"))
        payload = b"session after authentication"
        open_stream(wire, 1, destination, payload)
        expect_data(wire, 1, GREETING + payload, initial=True)


def expect_metadata(controller, wire, inbound, user, network, port):
    status, _, result = request(controller, "GET", "/connections")
    assert status == 200
    rows = [row for row in result["connections"]
            if row["metadata"]["sourcePort"] == str(wire.getsockname()[1])
            and row["metadata"]["network"] == network]
    assert len(rows) == 1, rows
    row = rows[0]
    metadata = row["metadata"]
    assert (metadata["type"], metadata["inboundName"], metadata["inboundUser"], metadata["inboundPort"]) == (
        "AnyTLS", inbound, user, str(port),
    ), row
    assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser" and row["rulePayload"] == user, row


def exercise(binary, tcp_port, udp_port):
    controller, mixed, inbound = free_ports(3)
    name = "Local"
    listener = {"name": name, "type": "anytls", "listen": LOOPBACK, "port": inbound,
                "allow-insecure": True, "users": {"Alice": "before", "Bob": 750}, "padding-scheme": PADDING}
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
              "listeners": [listener], "rules": ["IN-USER,Alice,DIRECT", "IN-USER,Bob,DIRECT", "MATCH,REJECT"]}
    tcp_target = b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", tcp_port)
    udp_addr = socket.inet_aton(LOOPBACK) + struct.pack("!H", udp_port)
    with tempfile.TemporaryDirectory(prefix="mahoro-anytls-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), controller, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            # The controller can listen before the initial forwarding config is active.
            status, _, result = request(controller, "PUT", "/configs", {"payload": json.dumps(config)})
            assert status == 204, result
            expect_rejected(inbound, "wrong", tcp_target)
            expect_authentication_boundaries(inbound, tcp_target)
            with connect(inbound) as wire:
                open_stream(wire, 1, tcp_target, b"TCP before reload", password="before")
                assert expect_data(wire, 1, GREETING + b"TCP before reload", initial=True) == PADDING.encode()
                expect_metadata(controller, wire, name, "Alice", "tcp", inbound)

                # Legacy UDP framing encodes IPv4 as family 0. Connected v2 omits the frame address.
                for version, begin, frame_addr in (
                    ("", b"", b"\0" + udp_addr),
                    ("v2.", b"\x01\x01" + udp_addr, b""),
                ):
                    with connect(inbound) as datagram:
                        payload = b"UDP through AnyTLS"
                        frame = frame_addr + struct.pack("!H", len(payload)) + payload
                        target = address(f"sp.{version}udp-over-tcp.arpa", 0)
                        open_stream(datagram, 1, target, begin + frame, password="750")
                        expect_data(datagram, 1, frame, initial=True)
                        expect_metadata(controller, datagram, name, "Bob", "udp", inbound)

                config["listeners"] = [listener | {"users": {"Alice": "after", "Bob": 750}}]
                status, _, result = request(controller, "PUT", "/configs", {"payload": json.dumps(config)})
                assert status == 204, result
                wire.sendall(record(DATA, 1, b"retained stream"))
                expect_data(wire, 1, b"retained stream")
                open_stream(wire, 2, tcp_target, b"retained authenticated carrier")
                expect_data(wire, 2, GREETING + b"retained authenticated carrier", initial=True)
                expect_rejected(inbound, "before", tcp_target)
                with connect(inbound) as replacement:
                    open_stream(replacement, 1, tcp_target, b"fresh credentials", password="after")
                    expect_data(replacement, 1, GREETING + b"fresh credentials", initial=True)
                    expect_metadata(controller, replacement, name, "Alice", "tcp", inbound)
            assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: named users, padding negotiation, legacy and v2 UDP, rejection and reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--ech", action="store_true", help="include inbound ECH with ECH-enabled binaries")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        provider, tcp, udp = (outbound[name] for name in ("provider", "tcp", "udp"))
        cert, key = stack.enter_context(provider["loopback_certificate"](outbound["CERTIFICATE_NAME"]))
        modes, relay_files, client_files = outbound["tls_cases"](stack, original, (cert, key), True)
        if not args.ech:
            modes = [case for case in modes if case[0] != "ECH"]
        first, second = [stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
                         for _ in range(2)]
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        echo_v6 = stack.enter_context(serving(udp["EchoV6"](("::1", 0), udp["Echo"])))
        datagram_echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), DatagramEcho)))
        for path in (original, args.build, args.front_door):
            if path:
                binary = str(Path(path).resolve())
                exercise(binary, first, datagram_echo)
                print(f"Checking pinned Mihomo client against {binary}", flush=True)
                outbound["verify"](original, original, cert, key, first, second, echo, echo_v6,
                                   (modes, relay_files, client_files), relay_binary=binary)


if __name__ == "__main__":
    main()
