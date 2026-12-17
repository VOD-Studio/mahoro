#!/usr/bin/env python3
"""Compare TCP prefetch, half-close, reload and active socket deletion over a loopback proxy."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import random
import runpy
import socket
import struct
import sys
import tempfile
import time

CASES = Path(__file__).resolve().parent
SOCKS = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOCAL, read, request, target = (SOCKS[key] for key in ("LOOPBACK", "read", "request", "target"))
REMOTE = 13080
GREETING = b"server first\x00\xff"


def connect(stack, protocol, mixed, listener, initial=b""):
    client = stack.enter_context(socket.create_connection((LOCAL, mixed), timeout=4))
    if protocol == "socks5":
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + target(LOCAL, REMOTE) + initial)
        prefix = read(client, 4)
        assert prefix[:3] == b"\x05\0\0", prefix
        read(client, {1: 6, 4: 18}[prefix[3]])
    elif protocol == "socks4":
        client.sendall(b"\x04\x01" + struct.pack("!H", REMOTE) + socket.inet_aton(LOCAL) + b"user\0" + initial)
        assert read(client, 8)[:2] == b"\x00\x5a"
    else:
        address = f"{LOCAL}:{REMOTE}"
        client.sendall(f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n".encode() + initial)
        response = bytearray()
        while not response.endswith(b"\r\n\r\n"):
            response.extend(read(client, 1))
            assert len(response) < 4096
        assert b" 200 " in response, response
    server = stack.enter_context(listener.accept()[0])
    server.settimeout(4)
    version, length = read(server, 2)
    assert version == 5 and 0 in read(server, length)
    server.sendall(b"\x05\0")
    assert read(server, 10) == b"\x05\x01\0" + target(LOCAL, REMOTE)
    return client, server


def release(client, server):
    start = time.monotonic()
    server.sendall(b"\x05\0\0" + target(LOCAL, REMOTE) + GREETING)
    assert read(client, len(GREETING)) == GREETING
    return time.monotonic() - start


def tracker(ctl, client):
    source = str(client.getsockname()[1])
    for _ in range(100):
        status, _, result = request(ctl, "GET", "/connections")
        assert status == 200
        rows = [row for row in (result["connections"] or []) if row["metadata"]["sourcePort"] == source]
        if rows:
            assert len(rows) == 1 and rows[0]["chains"] == ["Gate"], rows
            return rows[0]
        time.sleep(0.01)
    raise AssertionError("missing active TCP route")


def wait_gone(ctl, identifier):
    for _ in range(100):
        status, _, result = request(ctl, "GET", "/connections")
        assert status == 200
        if not any(row["id"] == identifier for row in (result["connections"] or [])):
            return
        time.sleep(0.01)
    raise AssertionError("closed TCP route still tracked")


def exercise(binary):
    ctl, mixed, replacement = SOCKS["free_ports"](3)
    rng = random.Random(17229)
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind((LOCAL, 0))
        listener.listen()
        listener.settimeout(4)
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-prefetch-")))
        fallback = home / "fallback.log"
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                  "proxies": [{"name": "Gate", "type": "socks5", "server": LOCAL, "port": listener.getsockname()[1]}],
                  "rules": ["MATCH,Gate"]}
        stack.enter_context(SOCKS["daemon"](binary, json.dumps(config), ctl, mixed, home=home,
                                           env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))

        def reload(port):
            config["mixed-port"] = port
            status, _, _ = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
            assert status == 204

        reload(mixed)
        for protocol in ("socks4", "socks5", "http"):
            waits = []
            # A single write combines the protocol handshake with application
            # data. Check the whole byte stream on both sides of the 4 KiB peek.
            for length in (0, 1, 4095, 4096, 4097, 65535, 131071):
                body = rng.randbytes(length)
                with ExitStack() as pair:
                    client, server = connect(pair, protocol, mixed, listener, body)
                    waits.append(release(client, server))
                    assert read(server, length) == body
                    client.shutdown(socket.SHUT_WR)
                    assert server.recv(1) == b""
                    reply = rng.randbytes(length + 1)
                    server.sendall(reply)
                    server.shutdown(socket.SHUT_WR)
                    assert read(client, len(reply)) == reply
                    assert client.recv(1) == b""
            # Complete the outbound handshake after the client has written
            # either before or after the 200 ms prefetch deadline.
            for delay in (0.04, 0.26):
                with ExitStack() as pair:
                    client, server = connect(pair, protocol, mixed, listener)
                    body = rng.randbytes(9327)
                    time.sleep(delay)
                    client.sendall(body)
                    waits.append(release(client, server))
                    assert read(server, len(body)) == body
                    server.shutdown(socket.SHUT_WR)
                    assert client.recv(1) == b""
                    client.sendall(b"after EOF")
                    client.shutdown(socket.SHUT_WR)
                    assert read(server, 9) == b"after EOF"
                    assert server.recv(1) == b""
            with ExitStack() as pair:
                client, server = connect(pair, protocol, mixed, listener)
                body = rng.randbytes(4097)
                client.sendall(body)
                client.shutdown(socket.SHUT_WR)
                waits.append(release(client, server))
                assert read(server, len(body)) == body
                assert server.recv(1) == b""
                server.sendall(b"late data")
                assert read(client, 9) == b"late data"
            # An abort on either side must stop the opposite copy and remove
            # the live connection, including while the other socket is idle.
            for upstream in (True, False):
                with ExitStack() as pair:
                    client, server = connect(pair, protocol, mixed, listener)
                    waits.append(release(client, server))
                    row = tracker(ctl, client)
                    abort, observer = (server, client) if upstream else (client, server)
                    linger = struct.pack("HH" if sys.platform == "win32" else "ii", 1, 0)
                    abort.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
                    abort.close()
                    try:
                        assert observer.recv(1) == b""
                    except ConnectionResetError:
                        pass
                    wait_gone(ctl, row["id"])
            with ExitStack() as pair:
                client, server = connect(pair, protocol, mixed, listener)
                waits.append(release(client, server))
                row = tracker(ctl, client)
                reload(replacement)
                mixed, replacement = replacement, mixed
                client.sendall(b"after reload")
                assert read(server, 12) == b"after reload"
                server.sendall(b"existing")
                assert read(client, 8) == b"existing"
                assert tracker(ctl, client)["id"] == row["id"]
                assert request(ctl, "DELETE", "/connections/" + row["id"])[0] == 204
                assert client.recv(1) == server.recv(1) == b""
                wait_gone(ctl, row["id"])
            print(f"{binary}: {protocol} prefetch, half-close, reset, reload and delete passed, "
                  f"max server greeting delay {max(waits) * 1000:.1f} ms", flush=True)
        assert not fallback.exists() or not fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    for binary in (args.original, args.build, args.front_door):
        if binary:
            exercise(str(Path(binary).resolve()))


if __name__ == "__main__":
    main()
