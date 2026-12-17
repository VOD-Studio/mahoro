#!/usr/bin/env python3
"""Compare named VLESS listeners with mihomo using raw TCP, UDP and Mux.Cool clients."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import struct
import tempfile
import uuid


CASES = Path(__file__).resolve().parent
mux = runpy.run_path(str(CASES / "trojan-vmess-mux-inbound-parity.py"))
trojan, sing, smux = (mux[name] for name in ("trojan", "sing", "smux"))
LOOPBACK, daemon, free_ports, read, request, serving, address = (
    mux[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "request", "serving", "mux_address")
)
TCP, UDP, MUX = 1, 2, 3
UUID = "4a07b40a-4d43-4136-a19a-e45d2271641a"
ALIAS = "named-vless-credential"


def request_header(credential, command, destination=b"", addons=b""):
    try:
        user_id = uuid.UUID(credential)
    except ValueError:
        user_id = uuid.uuid5(uuid.UUID(int=0), credential)
    return b"\0" + user_id.bytes + bytes([len(addons)]) + addons + bytes([command]) + destination


def handshake(wire, credential, command, destination=b"", addons=b""):
    wire.sendall(request_header(credential, command, destination, addons))


class Reply:
    def __init__(self, wire):
        self.wire = wire
        self.started = False

    def sendall(self, data):
        self.wire.sendall(data)

    def recv(self, size):
        if not self.started:
            assert read(self.wire, 2) == b"\0\0"
            self.started = True
        return self.wire.recv(size)


def expect_route(control, wire, name, network, port, user="mux"):
    row = trojan["connection"](control, wire, network, "Vless")
    metadata = row["metadata"]
    assert (metadata["inboundName"], metadata["inboundUser"], metadata["inboundPort"]) == (
        name, user, str(port),
    ), row
    assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row


def tcp_echo(wire, payload):
    wire.sendall(payload)
    assert read(wire, len(payload) + 1) == b"T" + payload


def udp_echo(wire, payload, tag, destination=b""):
    data = destination + payload
    wire.sendall(struct.pack("!H", len(data)) + data)
    length, = struct.unpack("!H", read(wire, 2))
    response = read(wire, length)
    assert response.startswith(destination), response
    body = response[len(destination):]
    assert body[:1] == tag and body[3:] == payload, body
    return body[1:3]


def exercise(binary, tcp, eof, greeting, udp, alternate, ipv6, cert, key):
    control, mixed, plain, secure, disabled = free_ports(5)
    local = {"type": "vless", "listen": LOOPBACK,
             "users": [{"username": "mux", "uuid": UUID}, {"username": "alias", "uuid": ALIAS}]}
    listeners = [local | {"name": "Plain", "port": plain, "allow-insecure": True},
                 local | {"name": "TLS", "port": secure, "certificate": "server.pem",
                          "private-key": "server.key", "decryption": "none"},
                 local | {"name": "Disabled", "port": disabled}]
    config = {"mixed-port": mixed, "mode": "rule", "find-process-mode": "off", "log-level": "warning",
              "ipv6": True, "hosts": {"mux-fixture.test": LOOPBACK}, "listeners": listeners,
              "rules": ["IN-USER,mux,DIRECT", "IN-USER,alias,DIRECT", "MATCH,REJECT"]}
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    tls = ssl.create_default_context(cafile=str(cert))
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), control, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            # The pinned controller can start responding before forwarding is enabled.
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            with trojan["connect"](plain) as wire:
                handshake(wire, UUID, TCP, address(LOOPBACK, tcp))
                reply = Reply(wire)
                tcp_echo(reply, b"authenticated plaintext")
                expect_route(control, wire, "Plain", "tcp", plain)
            print(f"{binary}: VLESS plaintext TCP passed", flush=True)

            with trojan["connect"](secure, tls) as wire:
                handshake(wire, ALIAS, TCP, address(LOOPBACK, tcp))
                tcp_echo(Reply(wire), b"mapped credential over TLS")
                expect_route(control, wire, "TLS", "tcp", secure, user="alias")
            print(f"{binary}: VLESS TLS and mapped UUID passed", flush=True)

            with trojan["connect"](plain) as wire:
                handshake(wire, UUID, TCP, address(LOOPBACK, eof))
                wire.sendall(b"reply after EOF")
                wire.shutdown(socket.SHUT_WR)
                assert read(Reply(wire), 15) == b"reply after EOF"
            print(f"{binary}: VLESS TCP half-close passed", flush=True)

            with trojan["connect"](plain) as wire:
                handshake(wire, UUID, UDP, address("mux-fixture.test", udp))
                reply = Reply(wire)
                source = udp_echo(reply, b"first", b"A")
                assert udp_echo(reply, bytes(range(251)) * 30, b"A") == source
                expect_route(control, wire, "Plain", "udp", plain)
            print(f"{binary}: VLESS fixed-destination UDP passed", flush=True)

            with trojan["connect"](plain) as wire:
                handshake(wire, UUID, UDP, address("sp.packet-addr.v2fly.arpa", 0))
                reply = Reply(wire)
                first = b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", udp)
                second = b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", alternate)
                assert udp_echo(reply, b"second", b"B", second) == udp_echo(reply, b"first", b"A", first)
            print(f"{binary}: VLESS packetaddr UDP passed", flush=True)

            with trojan["connect"](plain) as wire:
                handshake(wire, UUID, MUX)
                mux["verify"](mux["Session"](Reply(wire)), control, "Plain", wire.getsockname()[1],
                              tcp, eof, greeting, udp, alternate, ipv6, inbound_type="Vless")
            print(f"{binary}: VLESS Mux.Cool TCP and XUDP passed", flush=True)

            with trojan["connect"](plain) as wire:
                handshake(wire, UUID, TCP, address("sp.mux.sing-box.arpa", 444))
                wire.sendall(b"\0\0")
                session = smux["Session"](Reply(wire))
                sing["open_stream"](session, 3, 0, trojan["target"](LOOPBACK, tcp))
                session.send(smux["PSH"], 3, b"nested stream")
                assert session.receive_data(3, 15) == b"\0Tnested stream"
            print(f"{binary}: VLESS sing-mux passed", flush=True)

            for credential, addons in [("unknown", b""), (UUID, b"\x0a\x03bad")]:
                with trojan["connect"](plain) as wire:
                    handshake(wire, credential, TCP, address(LOOPBACK, tcp), addons)
                    trojan["expect_closed"](wire)
            try:
                with trojan["connect"](disabled):
                    raise AssertionError("listener accepted without TLS or allow-insecure")
            except ConnectionRefusedError:
                pass
            print(f"{binary}: VLESS invalid UUID, flow and insecure config rejected", flush=True)

            with trojan["connect"](plain) as held:
                handshake(held, UUID, TCP, address(LOOPBACK, tcp))
                reply = Reply(held)
                tcp_echo(reply, b"before reload")
                listeners[0]["users"] = [{"username": "alias", "uuid": ALIAS}]
                assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                tcp_echo(reply, b"after reload")
                with trojan["connect"](plain) as wire:
                    handshake(wire, UUID, TCP, address(LOOPBACK, tcp))
                    trojan["expect_closed"](wire)
                with trojan["connect"](plain) as wire:
                    handshake(wire, ALIAS, TCP, address(LOOPBACK, tcp))
                    tcp_echo(Reply(wire), b"retained credential")
                    expect_route(control, wire, "Plain", "tcp", plain, user="alias")
            print(f"{binary}: VLESS credential reload passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tcp.tag = b"T"
        eof = socketserver.ThreadingTCPServer((LOOPBACK, 0), mux["EofEcho"])
        greeting = socketserver.ThreadingTCPServer((LOOPBACK, 0), mux["Greeting"])
        peers = [socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"]) for _ in range(2)]
        ipv6 = mux["Udp6Server"](("::1", 0), trojan["tunnel"]["UdpEcho"])
        for server, tag in zip([*peers, ipv6], (b"A", b"B", b"V"), strict=True):
            server.tag = tag
        ports = [stack.enter_context(serving(server)) for server in (tcp, eof, greeting, *peers, ipv6)]
        cert = trojan["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), *ports, *identity)


if __name__ == "__main__":
    main()
