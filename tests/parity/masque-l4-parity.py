#!/usr/bin/env python3
"""Replay TCP through a local HTTP/3 MASQUE L4 relay."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import random
import runpy
import socket
import socketserver
import struct
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
REFERENCE = ROOT / "reference/mihomo"
h2 = runpy.run_path(str(CASES / "masque-h2-parity.py"))
routed = runpy.run_path(str(CASES / "dns-quic-routing-parity.py"))
dns = runpy.run_path(str(CASES / "dns-routing-parity.py"))
socks = h2["socks"]
daemon, free_ports, identity, open_tcp, read, request, serving = (
    h2[name] for name in ("daemon", "free_ports", "identity", "open_tcp", "read", "request", "serving")
)
LOOPBACK = "127.0.0.1"
PAYLOAD = random.Random(6523).randbytes(256 * 1024 + 3)


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


class DnsReply(socketserver.BaseRequestHandler):
    def handle(self):
        length, = struct.unpack("!H", read(self.request, 2))
        question = read(self.request, length)
        assert b"\x04echo\x06masque\x04test\0" in question, question.hex()
        reply = dns["response"](question, LOOPBACK)
        self.request.sendall(struct.pack("!H", len(reply)) + reply)


@contextmanager
def relay(probe, server, client, *, reset=0, gzip=0, sni=None):
    args = [probe, "-cert", server[0], "-key", server[1], "-client-spki", client[2],
            "-reset-port", str(reset), "-gzip-port", str(gzip)]
    if sni:
        args.extend(("-sni", sni))
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-l4-relay-") as directory:
        path = Path(directory, "events")
        with path.open("wb", buffering=0) as stream, tempfile.TemporaryFile() as logs:
            def events():
                return [json.loads(line) for line in path.read_text().splitlines()]

            with subprocess.Popen(args, stdout=stream, stderr=logs) as process:
                try:
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and process.poll() is None and not events():
                        time.sleep(0.02)
                    ready = events()[0]
                    assert ready["event"] == "ready", ready
                    yield ready["port"], events
                except BaseException:
                    print(path.read_text(), flush=True)
                    logs.seek(0)
                    print(logs.read().decode(errors="replace"), flush=True)
                    raise
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.wait(timeout=5)


def config(mixed, port, client, server, *, hop=None, **options):
    proxy = {"name": "Link", "type": "masque", "network": "h3-l4proxy", "server": LOOPBACK,
             "port": port, "private-key": client[3], "udp": True,
             "public-key": base64.b64encode(server[2].read_bytes()).decode()} | options
    proxies = [proxy]
    if hop:
        proxy["dialer-proxy"] = "Hop"
        proxies.append({"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop, "udp": True})
    return f"""mixed-port: {mixed}
ipv6: true
find-process-mode: off
log-level: warning
proxies: {json.dumps(proxies)}
rules: ["MATCH,Link"]
"""


def exchange(mixed, host, port, accepted=True):
    wire, status = open_tcp(mixed, host, port)
    with wire:
        if not accepted:
            if status == 0:
                try:
                    wire.sendall(b"rejected")
                    assert not wire.recv(1), (host, port)
                except ConnectionResetError:
                    pass
            return
        assert status == 0, (host, port, status)
        wire.sendall(PAYLOAD)
        assert read(wire, len(PAYLOAD)) == PAYLOAD, (host, port)
        wire.shutdown(socket.SHUT_WR)
        assert not wire.recv(1), (host, port)


def exercise(binary, probe, client, server, foreign, fallback):
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with ExitStack() as stack:
        def serve(factory, host, handler):
            service = stack.enter_context(factory((host, 0), handler))
            return stack.enter_context(serving(service))

        tcp4 = serve(socketserver.ThreadingTCPServer, LOOPBACK, TcpEcho)
        tcp6 = serve(h2["TcpV6"], "::1", TcpEcho)
        gzip = serve(socketserver.ThreadingTCPServer, LOOPBACK, TcpEcho)
        nameserver = serve(socketserver.ThreadingTCPServer, LOOPBACK, DnsReply)
        udp = serve(socketserver.UDPServer, LOOPBACK, socks["Echo"])
        control, mixed, denied, reset = free_ports(4)
        with relay(probe, server, client, reset=reset, gzip=gzip) as (port, events):
            gateway = stack.enter_context(socketserver.ThreadingTCPServer((LOOPBACK, 0), routed["Relay"]))
            gateway.upstream, gateway.associations, gateway.forwarded = (LOOPBACK, port), [], []
            hop = stack.enter_context(serving(gateway))
            body = config(mixed, port, client, server, hop=hop, **{
                "remote-dns-resolve": True, "dns": [f"tcp://{LOOPBACK}:{nameserver}"],
                "congestion-controller": "bbr_meta_v2", "cwnd": 32,
            })
            with daemon(binary, body, control, mixed, env=env):
                status, _, proxy = request(control, "GET", "/proxies/Link")
                assert (status, proxy["type"], proxy["udp"], proxy["dialer-proxy"]) == (200, "Masque", False, "Hop"), proxy
                with ThreadPoolExecutor(max_workers=3) as workers:
                    replies = [workers.submit(exchange, mixed, host, target) for host, target in (
                        (LOOPBACK, tcp4), ("::1", tcp6), ("echo.masque.test", tcp4),
                    )]
                    for reply in replies:
                        reply.result()
                exchange(mixed, LOOPBACK, gzip)
                exchange(mixed, LOOPBACK, denied, accepted=False)
                exchange(mixed, LOOPBACK, tcp4)
                connects = events()[1:]
                assert {event["conn"] for event in connects} == {1}, connects
                assert {event["target"] for event in connects} == {
                    f"{LOOPBACK}:{tcp4}", f"[::1]:{tcp6}", f"{LOOPBACK}:{gzip}",
                    f"{LOOPBACK}:{denied}", f"{LOOPBACK}:{nameserver}",
                }, connects
                assert len(gateway.associations) == 1 and gateway.forwarded, gateway.associations
                exchange(mixed, LOOPBACK, reset, accepted=False)
                # The Go client discards a closed carrier when the next stream fails to open.
                for _ in range(2):
                    try:
                        exchange(mixed, LOOPBACK, tcp4)
                        break
                    except (AssertionError, ConnectionResetError):
                        pass
                else:
                    raise AssertionError("failed to reopen the QUIC connection")
                connects = events()[1:]
                assert connects[-1] == {"conn": 2, "event": "connect", "target": f"{LOOPBACK}:{tcp4}"}, connects
                assert len(gateway.associations) == 2, gateway.associations
                # Rule mode skips adapters that do not support UDP and then selects DIRECT.
                udp_client = socks["start_client"](stack)
                socks["exchange"](udp_client, mixed, socks["target"](LOOPBACK, udp), b"direct UDP")
                assert socks["connection"](control, udp_client)["chains"] == ["DIRECT"]
                assert events()[1:] == connects, events()

        for pinned, expected_client, bypass, accepted in (
            (foreign, client, False, False), (foreign, client, True, True), (server, foreign, False, False),
        ):
            control, mixed = free_ports(2)
            with relay(probe, server, expected_client, sni="custom-masque.test") as (port, events):
                body = config(mixed, port, client, pinned, sni="custom-masque.test",
                              **{"skip-cert-verify": bypass})
                with daemon(binary, body, control, mixed, env=env):
                    exchange(mixed, LOOPBACK, tcp4, accepted=accepted)
                assert len(events()[1:]) == int(accepted), events()

    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: MASQUE HTTP/3 L4 TCP, UDP rule bypass, DNS, gzip, CONNECT status, pooling, reconnect and mTLS passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default=str(REFERENCE / "bin/mihomo"))
    parser.add_argument("--build", default=str(ROOT / "target/debug/mahoro"))
    parser.add_argument("--front-door")
    parser.add_argument("--curve", choices=("P-256", "P-384"), default="P-256")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-l4-") as directory:
        directory = Path(directory)
        probe = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", probe, CASES.parent / "fixtures/masque-l4-relay.go"],
                       cwd=REFERENCE, check=True, timeout=60)
        client = identity(directory, "client", args.curve)
        server = identity(directory, "relay-not-the-sni", args.curve)
        foreign = identity(directory, "other-key", "P-384" if args.curve == "P-256" else "P-256")
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), probe, client, server, foreign, directory / "fallback.jsonl")


if __name__ == "__main__":
    main()
