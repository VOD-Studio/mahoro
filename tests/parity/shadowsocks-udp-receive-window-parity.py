#!/usr/bin/env python3
"""Compare Shadowsocks UDP receive limits with valid datagrams from local peers."""

import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile

udp_cases = runpy.run_path(str(Path(__file__).with_name("udp-receive-window-parity.py")))
daemon, fingerprint, free_ports, payload_bytes, serving, target = (
    udp_cases[key] for key in ("daemon", "fingerprint", "free_ports", "payload_bytes", "serving", "target")
)
request = udp_cases["socks"]["request"]
LOCAL = "127.0.0.1"
AEAD = "aes-128-gcm"
CURRENT = "2022-blake3-aes-128-gcm"
PASSWORD = "local-datagram-size-test"
PSK = base64.b64encode(bytes(range(16))).decode()


def plain_window(port, dest, limit):
    udp_cases["wait_for_udp"](port, dest)
    checks = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect((LOCAL, port))
        client.settimeout(3)
        for length in (0, limit - len(dest), limit - len(dest) + 1, 32769, 65000, 2):
            payload = payload_bytes(length)
            client.send(dest + payload)
            response = client.recv(128)
            assert response == dest + fingerprint(payload[:limit - len(dest)]), (
                port, length, limit, response.hex(),
            )
            checks.append([length, response[len(dest):].hex()])
    return checks


def cipher_windows(original, listeners, dest, limit):
    ctl, mixed = free_ports(2)
    with ExitStack() as stack:
        wire = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        wire.bind((LOCAL, 0))
        wire.settimeout(3)
        wire_port = wire.getsockname()[1]
        proxies = [{"name": name, "type": "ss", "server": LOCAL, "port": wire_port,
                    "cipher": method, "password": password, "udp": True}
                   for name, _, method, password in listeners]
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                  "proxies": proxies, "rules": ["MATCH,Choose"],
                  "proxy-groups": [{"name": "Choose", "type": "select",
                                    "proxies": [proxy["name"] for proxy in proxies]}]}
        stack.enter_context(daemon(original, json.dumps(config), ctl, mixed))
        header = b"\0\0\0" + dest
        checks = []
        for name, port, method, _ in listeners:
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
                  socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as inbound):
                sender.connect((LOCAL, mixed))
                sender.settimeout(3)
                inbound.connect((LOCAL, port))
                lengths = [0, limit // 2, limit - len(header), 1]
                if method == AEAD:
                    # A valid AES-128-GCM UDP frame has a 16-byte salt and a 16-byte tag.
                    boundary = limit - len(dest) - 32
                    lengths[2:2] = [boundary - 1, boundary, boundary + 1]
                for length in lengths:
                    payload = payload_bytes(length)
                    sender.send(header + payload)
                    encoded, source = wire.recvfrom(65535)
                    inbound.send(encoded)
                    if len(encoded) > limit:
                        inbound.settimeout(0.2)
                        try:
                            reply = inbound.recv(128)
                        except TimeoutError:
                            checks.append([name, length, "over-limit"])
                        else:
                            raise AssertionError((name, length, len(encoded), "unexpected reply", len(reply)))
                    else:
                        inbound.settimeout(3)
                        reply = inbound.recv(65535)
                        wire.sendto(reply, source)
                        assert sender.recv(128) == header + fingerprint(payload), (
                            name, length, len(encoded),
                        )
                        checks.append([name, length, "accepted"])
    return checks


def exercise(binary, original, limit):
    ctl, mixed, plain, aes, current, embedded = free_ports(6)
    with ExitStack() as stack:
        echo4 = stack.enter_context(serving(udp_cases["UdpServer"]((LOCAL, 0), udp_cases["DatagramPeer"])))
        echo6 = stack.enter_context(serving(udp_cases["UdpServerV6"](("::1", 0), udp_cases["DatagramPeer"])))
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ss-window-")))
        fallback = folder / "fallback.log"
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
            "rules": ["MATCH,DIRECT"], "ss-config": f"//DUMMY:@{LOCAL}:{embedded}",
            "listeners": [
                {"type": "shadowsocks", "name": name, "listen": LOCAL, "port": port,
                 "cipher": method, "password": password, "udp": True}
                for name, port, method, password in [
                    ("Plain", plain, "none", PASSWORD),
                    ("Classic", aes, AEAD, PASSWORD),
                    ("Current", current, CURRENT, PSK),
                ]
            ],
        }
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        checks = []
        for name, port in [("plain", plain), ("embedded", embedded)]:
            for dest in (target(LOCAL, echo4), target("::1", echo6)):
                checks.extend([[name, len(dest), *result] for result in plain_window(port, dest, limit)])
        checks.extend(cipher_windows(original, [("Classic", aes, AEAD, PASSWORD),
                                                 ("Current", current, CURRENT, PSK)],
                                     target(LOCAL, echo4), limit))
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        observed = exercise(str(Path(binary).resolve()), original, args.limit)
        if expected is None:
            expected = observed
        else:
            assert observed == expected, (binary, expected, observed)
        print(f"{binary}: {len(observed)} Shadowsocks UDP receive window checks passed", flush=True)


if __name__ == "__main__":
    main()
