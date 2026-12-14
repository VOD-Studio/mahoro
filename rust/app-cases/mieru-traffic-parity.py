#!/usr/bin/env python3
"""Check Mieru traffic settings against both roles of the pinned Mihomo daemon."""

import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile

shared = runpy.run_path(str(Path(__file__).with_name("mieru-outbound-parity.py")))
daemon, free_ports, serving, reload, socks_tcp, roundtrip, proxy = (
    shared[name] for name in ("daemon", "free_ports", "serving", "reload", "socks_tcp", "roundtrip", "proxy")
)
LOCAL, CARRIER, USER, PASSWORD, OUTBOUND, INBOUND = (
    shared[name] for name in ("LOCAL", "CARRIER", "USER", "PASSWORD", "OUTBOUND", "INBOUND")
)
CLIENT_PREFIX, SERVER_PREFIX = b"test-client", b"test-server"


def profile(mode, rotation, prefix, padding=0):
    """Encode explicit fields from the pinned TrafficPattern schema."""
    def field(number, data):
        return bytes([number * 8 + 2, len(data)]) + data

    def varint(value):
        return bytes([value]) if value < 128 else bytes([value & 127 | 128, value >> 7])

    fragment = field(3, bytes([8, 1, 16, 1]))
    nonce = field(4, bytes([8, 3, 16, 1]) + field(5, prefix.hex().encode()))
    pad = field(5, bytes([8, padding, 16, padding]))
    encoding = field(6, bytes([8, mode, 16]) + varint(rotation))
    return base64.b64encode(fragment + nonce + pad + encoding).decode()


def listener(port):
    return {
        "name": INBOUND, "type": "mieru", "listen": CARRIER, "port": port,
        "transport": "TCP", "users": {USER: PASSWORD}, "user-hint-is-mandatory": True,
    }


def check_config(flavor, binary):
    cases = [
        ("", ""),
        ("CgA=", ""),  # Wrong type for an optional integer is treated as an unknown field.
        (profile(2, 240, CLIENT_PREFIX), ""),
        ("ab\n!", "illegal base64 data at input byte 3"),
        ("////", "cannot parse invalid wire-format data"),
        ("IgMqAf8=", "string field contains invalid UTF-8"),
        ("GgIQZQ==", "TCPFragment maxSleepMs 101 exceeds maximum value 100"),
        ("IgQqAmoz", "encoding/hex: invalid byte: U+006A"),
        ("MgIIBQ==", "LowEntropyPattern mode 5 is invalid"),
        (profile(1, 17, CLIENT_PREFIX), "LowEntropyPattern maskRotation 17 is invalid"),
        (profile(1, 15, b"prefix-too-long"), "decoded length 15 exceeds maximum 12 bytes"),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-traffic-config-") as home:
        config = Path(home, "profile.yaml")
        fallback = Path(home, "fallback")
        for key, entry in [("listeners", listener(30121)), ("proxies", proxy(30121))]:
            for pattern, diagnostic in cases:
                config.write_text(json.dumps({key: [entry | {"traffic-pattern": pattern}]}))
                result = subprocess.run(
                    [binary, "-d", home, "-f", str(config), "-t"],
                    env=os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
                    capture_output=True, text=True, timeout=8,
                )
                assert result.returncode == int(bool(diagnostic)) and diagnostic in result.stdout + result.stderr, (
                    key, pattern, diagnostic, result,
                )
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{flavor}: {len(cases) * 2} traffic-pattern validation and dispatch checks", flush=True)


class Relay(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6
    daemon_threads = True


class Observe(socketserver.BaseRequestHandler):
    def handle(self):
        prefix = [bytearray(), bytearray()]
        total = [0, 0]
        self.server.transfers.append((prefix, total))
        with socket.create_connection(self.server.peer, timeout=8) as peer:
            sockets = self.request, peer
            try:
                while True:
                    ready = select.select(sockets, [], [], 12)[0]
                    if not ready:
                        return
                    for source in ready:
                        chunk = source.recv(65536)
                        if not chunk:
                            return
                        i = sockets.index(source)
                        prefix[i].extend(chunk[:24 - len(prefix[i])])
                        total[i] += len(chunk)
                        sockets[1 - i].sendall(chunk)
            except (ConnectionError, TimeoutError):
                return


def check_transfer(client, server, echo, mode, response_mode, rotation, no_wait):
    client_ctl, mixed, server_ctl, server_mixed, port = free_ports(5)
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-traffic-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        relay = Relay((CARRIER, 0), Observe)
        relay.transfers = []
        relay.peer = CARRIER, port
        observed = stack.enter_context(serving(relay))
        inbound = listener(port) | {"traffic-pattern": profile(response_mode, rotation, SERVER_PREFIX, 9)}
        outbound = proxy(observed) | {
            "traffic-pattern": profile(mode, rotation, CLIENT_PREFIX),
            "handshake-mode": "HANDSHAKE_NO_WAIT" if no_wait else "HANDSHAKE_STANDARD",
        }
        common = {"mode": "rule", "log-level": "warning", "ipv6": True}
        backend = common | {
            "mixed-port": server_mixed, "listeners": [inbound],
            "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
        }
        frontend = common | {
            "mixed-port": mixed, "proxies": [outbound], "rules": [f"MATCH,{OUTBOUND}"],
        }
        for binary, config, ctl in [(server, backend, server_ctl), (client, frontend, client_ctl)]:
            stack.enter_context(daemon(binary, json.dumps(config), ctl, config["mixed-port"], env=env))
            reload(ctl, config)
        payload = bytes(range(256)) * 640
        with socks_tcp(mixed, LOCAL, echo) as stream:
            roundtrip(stream, payload)
            (prefix, total), = relay.transfers
            # An ordinary client never negotiates the server's low-entropy option.
            for direction, (expected_prefix, effective_mode) in enumerate([
                (CLIENT_PREFIX, mode), (SERVER_PREFIX, response_mode if mode else 0)
            ]):
                assert prefix[direction].startswith(expected_prefix), prefix
                encoded = len(payload) * 8 // (3 + effective_mode) if effective_mode else len(payload)
                assert encoded <= total[direction] <= encoded + 16384, (mode, response_mode, total)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    paths = {"go": args.original, "native": args.build, "front": args.front_door}
    binaries = {name: str(Path(path).resolve()) for name, path in paths.items() if path}
    for name, binary in binaries.items():
        check_config(name, binary)
    cases = [(1, 4, 0, False), (2, 3, 7, True), (3, 2, 16, False), (4, 1, 240, True),
             (0, 1, 15, False), (1, 0, 64, True)]
    with serving(shared["vision"]["ThreadedTCPServer"]((LOCAL, 0), shared["vision"]["PlainEcho"])) as echo:
        for client, server in [(c, s) for c in binaries for s in binaries if "go" in (c, s)]:
            for case in cases:
                check_transfer(binaries[client], binaries[server], echo, *case)
            print(f"{client} -> {server}: {len(cases)} profiled TCP sessions, 160 KiB each way,"
                  " user hints, nonce prefixes and negotiated wire sizes", flush=True)


if __name__ == "__main__":
    main()
