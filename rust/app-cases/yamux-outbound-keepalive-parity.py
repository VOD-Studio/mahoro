#!/usr/bin/env python3
"""Compare outbound YAMux probes and reconnect after an unanswered idle PING."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from queue import Empty, Queue
import runpy
import socket
import socketserver
import struct
import tempfile
from threading import Event, Lock
from time import monotonic, sleep

CASES = Path(__file__).resolve().parent
mux = runpy.run_path(str(CASES / "sing-mux-outbound-parity.py"))
keepalive = runpy.run_path(str(CASES / "trojan-yamux-keepalive-parity.py"))
LOOPBACK, daemon, free_ports, read, serving = (
    mux[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "serving")
)
PING, SYN, ACK, ping = (keepalive[name] for name in ("PING", "SYN", "ACK", "ping"))
DATA, WINDOW = 0, 1
PAYLOAD = b"verify carrier"
DESTINATION = b"sp.mux.sing-box.arpa"
RELAY_TARGET = 12345


def frame(kind, flags, stream, length):
    return struct.pack("!BBHII", 0, kind, flags, stream, length)


class Carrier(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.lock:
            self.server.accepts += 1
            first = self.server.accepts == 1
        try:
            self.exchange(first)
        except Exception as error:
            self.server.results.put(error)

    def exchange(self, first):
        wire = self.request
        wire.settimeout(35)
        address = read(wire, 2)
        assert address == bytes([3, len(DESTINATION)]), address
        header = read(wire, len(DESTINATION) + 4)
        assert header == DESTINATION + b"\x01\xbc\x00\x01", header

        target = mux["helpers"]["target"](LOOPBACK, RELAY_TARGET)
        request = b"\x00\x00" + target + PAYLOAD
        received = bytearray()
        start = None
        checked_peer_ping = not first
        echoed = False
        ping_id = 0x10203040
        stream_id = None
        while True:
            version, kind, flags, stream, length = struct.unpack("!BBHII", read(wire, 12))
            assert version == 0, (version, kind, flags, stream, length)
            if kind == PING and flags == SYN:
                if start is None:
                    assert length == 0, length
                    start = monotonic()
                    wire.sendall(ping(ACK, length))
                    if first:
                        wire.sendall(ping(SYN, ping_id))
                    if not first and echoed:
                        self.finish_reconnect()
                        return
                else:
                    idle = monotonic()
                    assert first and echoed and checked_peer_ping and length == 1, (echoed, length)
                    assert 28 <= idle - start <= 33, idle - start
                    # Periodic RTT measurement can send this PING just before
                    # the idle timer joins it. Wait for both timers before
                    # sending the bad ACK, which counts as inbound activity.
                    sleep(1)
                    wire.sendall(ping(ACK, ping_id + 1))
                    wire.settimeout(13)
                    try:
                        assert wire.recv(1) == b""
                    except ConnectionResetError:
                        pass
                    failure = monotonic() - idle
                    assert 8 <= failure <= 12, failure
                    self.server.results.put((idle - start, failure))
                    return
                continue
            if kind == PING:
                assert first and flags == ACK and length == ping_id, (flags, length)
                checked_peer_ping = True
                continue
            if flags & SYN:
                assert stream == 1 and stream_id is None, (kind, stream, stream_id)
                stream_id = stream
                wire.sendall(frame(WINDOW, ACK, stream, 0))
            assert stream == stream_id, (stream, stream_id)
            if kind == DATA and length:
                received.extend(read(wire, length))
                assert request.startswith(received), received
                if received == request:
                    wire.sendall(frame(DATA, 0, stream, len(PAYLOAD) + 1) + b"\0" + PAYLOAD)
                    echoed = True
                    if not first and start is not None:
                        self.finish_reconnect()
                        return

    def finish_reconnect(self):
        self.server.results.put("reconnected")
        self.server.finished.wait(5)


@contextmanager
def tunnel(server, mixed):
    try:
        with mux["grpc"]["tunnel"](mixed, RELAY_TARGET, PAYLOAD) as stream:
            yield stream
    except (OSError, AssertionError) as error:
        try:
            result = server.results.get_nowait()
        except Empty:
            raise error from None
        if isinstance(result, Exception):
            raise result from error
        raise error


def make_carrier():
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Carrier)
    server.results = Queue()
    server.finished = Event()
    server.accepts = 0
    server.lock = Lock()
    return server


def verify(binary, server, port, ctl, mixed):
    proxy = {"name": "Probe", "type": "ss", "server": LOOPBACK, "port": port,
             "cipher": "none", "password": "fixture",
             "smux": {"enabled": True, "protocol": "yamux", "max-connections": 1}}
    with tempfile.TemporaryDirectory(prefix="mahoro-client-yamux-") as directory:
        fallback = Path(directory, "fallback.log")
        config = mux["config"](mixed, proxies=[proxy], rules=["MATCH,Probe"])
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            with tunnel(server, mixed) as stream:
                result = server.results.get(timeout=47)
                if isinstance(result, Exception):
                    raise result
                stream.settimeout(4)
                try:
                    assert stream.recv(1) == b""
                except ConnectionResetError:
                    pass
            with tunnel(server, mixed):
                reconnected = server.results.get(timeout=5)
                if isinstance(reconnected, Exception):
                    raise reconnected
                assert reconnected == "reconnected", reconnected
                server.finished.set()
            assert server.accepts == 2, server.accepts
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: outbound YAMux ping {result[0]:.2f}s, timeout {result[1]:.2f}s, reconnect passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    binaries = [str(Path(binary).resolve())
                for binary in (args.original, args.build, args.front_door) if binary]
    with ExitStack() as stack, ThreadPoolExecutor(max_workers=len(binaries)) as pool:
        carriers = [make_carrier() for _ in binaries]
        ports = [stack.enter_context(serving(server)) for server in carriers]
        listeners = iter(free_ports(len(binaries) * 2))
        futures = [
            pool.submit(verify, binary, server, port, next(listeners), next(listeners))
            for binary, server, port in zip(binaries, carriers, ports, strict=True)
        ]
        for future in futures:
            future.result()


if __name__ == "__main__":
    main()
