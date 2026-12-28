#!/usr/bin/env python3
"""Stop reading one UDP-over-TCP carrier, keep another alive and verify recovery (Linux)."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import time


CASES = Path(__file__).resolve().parent
uot = runpy.run_path(str(CASES / "trojan-uot-inbound-parity.py"))
bench = runpy.run_path(str(CASES / "benchmark-connection-memory.py"))
IP = uot["LOOPBACK"]


def observe(binary):
    ctl, mixed, port = uot["free_ports"](3)
    config = {"mixed-port": mixed, "log-level": "silent", "find-process-mode": "off",
              "mode": "rule", "rules": ["IN-USER,uot,DIRECT", "MATCH,REJECT"], "listeners": [
                  {"type": "trojan", "name": "Raw", "listen": IP, "port": port, "allow-insecure": True,
                   "users": [{"username": "uot", "password": "local"}]}]}
    with ExitStack() as stack:
        _, process = stack.enter_context(uot["daemon"](binary, json.dumps(config), ctl, mixed, with_process=True))
        peer = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        peer.bind((IP, 0))
        peer.settimeout(4)
        destination = uot["udp_address"](uot["target"](*peer.getsockname()))

        def connect():
            stream = stack.enter_context(socket.socket())
            stream.settimeout(4)
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            stream.connect((IP, port))
            uot["trojan"]["handshake"](stream, "local", uot["target"](uot["LEGACY"], 0))
            return stream

        def echo(stream, message):
            stream.sendall(uot["packet"](destination, message))
            actual, remote = peer.recvfrom(256)
            assert actual == message
            peer.sendto(message, remote)
            wire = uot["packet"](destination, message)
            assert uot["read"](stream, len(wire)) == wire
            return remote

        def snapshot():
            status, _, body = uot["request"](ctl, "GET", "/connections")
            assert status == 200
            return {item["id"]: item["download"] for item in body["connections"] or []}

        def route(stream):
            return uot["route"](ctl, stream.getsockname()[1], "Raw", port, peer.getsockname()[1])

        def measure(stage):
            sample = bench["sample"](process.pid, None)
            print(json.dumps({"stage": stage, "seconds": time.monotonic() - start, "pid": process.pid,
                              "sessions": len(snapshot()), "socket_fds": sample["socket_fds"],
                              "anonymous_bytes": sample["anonymous_bytes"]}), flush=True)

        start = time.monotonic()
        healthy = connect()
        echo(healthy, b"healthy")
        survivor = route(healthy)
        measure("control")
        stalled = connect()
        remote = echo(stalled, b"established")
        blocked = route(stalled)
        # Limit the producer, and establish that forwarding has actually stopped
        # rather than assuming a fixed host TCP send buffer size.
        payload = bytes(8192)
        previous = None
        for _ in range(48):
            for _ in range(32):
                peer.sendto(payload, remote)
                time.sleep(0.002)
            received = snapshot()[blocked]
            if received == previous and received > 128 * len(payload):
                break
            previous = received
        else:
            raise AssertionError("could not establish backpressure within the 12 MiB input bound")
        measure("blocked")
        blocked_at = time.monotonic()
        for t in (5, 20, 35, 50, 56):
            time.sleep(max(0, blocked_at + t - time.monotonic()))
            echo(healthy, bytes([t]))
            assert route(healthy) == survivor
            assert snapshot()[blocked] == received, "stalled peer advanced or was retired early"
        while blocked in snapshot():
            assert time.monotonic() < blocked_at + 64, "stalled route survived its idle deadline"
            time.sleep(0.05)
        measure("deadline")
        echo(healthy, b"still active")
        assert snapshot().keys() == {survivor}
        # No application reads on the stalled connection until now. Kernel
        # buffering must not hide a still-open server side or a stuck writer.
        drained = 0
        while data := stalled.recv(65536):
            drained += len(data)
            assert drained <= 13 * 1024 * 1024
        assert drained > 0
        again = connect()
        echo(again, b"recovered")
        assert route(again) not in (survivor, blocked)
        measure("recovered")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        parser.error("requires assertions and a private loopback-only network namespace")
    observe(args.build.resolve())
