#!/usr/bin/env python3
"""Compare independent group probes and actual UDP exits on new associations."""

import argparse
from contextlib import ExitStack
import http.client
from pathlib import Path
from queue import Queue
import runpy
import socketserver
from threading import Event
from urllib.parse import urlencode


CASES = Path(__file__).parent
ctl = runpy.run_path(str(CASES / "proxy-provider-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOOPBACK = ctl["LOOPBACK"]
A = f"http://{LOOPBACK}/outer"
B = f"http://{LOOPBACK}/independent"
C = f"http://{LOOPBACK}/inner"


class RecordingPeer(socketserver.BaseRequestHandler):
    def handle(self):
        packet, relay = self.request
        self.server.received.put((self.server.name, packet))
        reply = packet[:10] + self.server.name.encode() + packet[10:]
        relay.sendto(reply, self.client_address)


class Relay(ctl["SocksRelay"]):
    def handle(self):
        if not self.read_greeting():
            return
        version, command, reserved, kind = self.rfile.read(4)
        assert (version, reserved) == (5, 0)
        size = self.rfile.read(1)[0] if kind == 3 else {1: 4, 4: 16}[kind]
        self.rfile.read(size + 2)
        self.wfile.write(b"\x05\x00\x00" + socks["target"](LOOPBACK, self.server.udp))
        if command == 3:
            self.rfile.read()
            return
        assert command == 1
        method, path, _ = self.rfile.readline().split()
        assert method == b"HEAD"
        http.client.parse_headers(self.rfile)
        if path == b"/outer":
            # Static groups probe immediately. Keep those requests in flight so no
            # sample for A exists while we vary the leaf and group independently.
            assert self.server.release.wait(20)
        elif path == b"/independent" and self.server.fail:
            # A transport failure changes global health; an unexpected HTTP
            # status changes only the URL-specific sample.
            return
        self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")


def exercise(binary, kind, peers, received):
    control, mixed, fallback, balanced, plain = ctl["free_ports"](5)
    release = Event()
    for peer in peers.values():
        peer.release = release
        peer.fail = False
    members = "Primary, Spare" if kind == "select" else "Primary"
    config = f"""
mixed-port: {mixed}
log-level: silent
find-process-mode: off
proxies:
  - {{name: Primary, type: socks5, server: {LOOPBACK}, port: {peers['Primary'].server_address[1]}, udp: true}}
  - {{name: Spare, type: socks5, server: {LOOPBACK}, port: {peers['Spare'].server_address[1]}, udp: true}}
proxy-groups:
  - {{name: Inner, type: {kind}, proxies: [{members}], url: "{C}"}}
  - {{name: Outer, type: fallback, proxies: [Inner, Spare], url: "{A}", timeout: 20000}}
  - {{name: Rotate, type: load-balance, strategy: round-robin, proxies: [Inner, Spare], url: "{A}", timeout: 20000}}
  - {{name: Plain, type: fallback, proxies: [Primary, Spare], url: "{A}", timeout: 20000}}
rules:
  - "DST-PORT,{fallback},Outer"
  - "DST-PORT,{balanced},Rotate"
  - "DST-PORT,{plain},Plain"
  - "MATCH,REJECT"
"""

    def state(name):
        code, _, proxy = ctl["request"](control, "GET", f"/proxies/{name}")
        assert code == 200
        return proxy

    def probe(name, url, healthy):
        peers["Primary"].fail = not healthy and url == B
        expected = 201 if not healthy and url == A else 204
        query = urlencode({"url": url, "timeout": 2000, "expected": expected})
        code, _, _ = ctl["request"](control, "GET", f"/proxies/{name}/delay?{query}")
        assert code == (503 if peers["Primary"].fail else 200), (name, url, code)
        assert state(name)["extra"][url]["alive"] is healthy

    mismatches = []
    sequence = 0

    def check(label, group, port, expected):
        nonlocal sequence
        sequence += 1
        # Keep every source port bound: neither daemon may reuse an earlier NAT entry.
        client = socks["start_client"](clients)
        header = b"\0\0\0" + socks["target"](LOOPBACK, port)
        payload = sequence.to_bytes(2, "big")
        client.sendto(header + payload, (LOOPBACK, mixed))
        reply, source = client.recvfrom(65535)
        exit_name, packet = received.get(timeout=2)
        assert packet == header + payload and source == (LOOPBACK, mixed)
        assert reply == header + exit_name.encode() + payload
        chain = socks["connection"](control, client)["chains"]
        assert chain[0] == exit_name and chain[-1] == group, (kind, label, group, exit_name, chain)
        if chain != [*expected, group]:
            mismatches.append((kind, label, group, expected, chain))

    def routes(label, nested, leaf, selected="Primary"):
        first = [selected, "Inner"] if nested else ["Spare"]
        check(label, "Outer", fallback, first)
        # A full round leaves the cursor at Inner whether it was skipped or used.
        check(label, "Rotate", balanced, first)
        check(label, "Rotate", balanced, ["Spare"])
        check(label, "Plain", plain, ["Primary" if leaf else "Spare"])

    with ctl["daemon"](binary, config, control, mixed), ExitStack() as clients:
        clients.callback(release.set)
        if kind != "select":
            ctl["wait_until"](lambda: state("Primary"), lambda p: C in p["extra"], "inner probe")
        probe("Primary", B, False)
        assert not state("Inner")["history"]
        routes("untested group, failed leaf", True, False)
        if kind == "select":
            for selected in ("Spare", "Primary"):
                code, _, _ = ctl["request"](control, "PUT", "/proxies/Inner", {"name": selected})
                assert code == 204
                routes(f"manual {selected}", True, False, selected)
        probe("Inner", B, True)
        routes("healthy group, failed leaf", True, False)
        probe("Primary", B, True)
        routes("recovered leaf", True, True)
        probe("Inner", B, False)
        assert A not in state("Inner")["extra"]
        routes("failed group, healthy leaf", False, True)

        release.set()
        for name, count in (("Inner", 2), ("Primary", 1)):
            ctl["wait_until"](lambda: state(name),
                              lambda p: len(p["extra"].get(A, {}).get("history", [])) == count,
                              f"{name} startup probes")
        routes("successful A", True, True)
        probe("Inner", B, False)
        routes("successful A, failed B", True, True)
        probe("Inner", A, False)
        routes("failed A, healthy group", False, True)
        probe("Inner", B, True)
        routes("failed A, successful B", False, True)
        probe("Primary", A, False)
        routes("failed leaf A", False, False)
    assert not mismatches, mismatches
    print(f"{binary}: nested {kind}: {sequence} fresh UDP associations passed")


def verify(binary):
    with ExitStack() as stack:
        peers = {}
        received = Queue()
        for name in ("Primary", "Spare"):
            udp = socketserver.UDPServer((LOOPBACK, 0), RecordingPeer)
            udp.name = name
            udp.received = received
            peer = socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay)
            peer.udp = stack.enter_context(ctl["serving"](udp))
            stack.enter_context(ctl["serving"](peer))
            peers[name] = peer
        for kind in ("select", "fallback", "load-balance", "url-test"):
            exercise(binary, kind, peers, received)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    verify(args.original)
    verify(args.build)
