#!/usr/bin/env python3
"""Compare QUIC sniffing, UDP routing, and datagram replay on loopback."""

import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time


tcp = runpy.run_path(str(Path(__file__).with_name("sniffer-tcp-parity.py")))
controller = tcp["controller"]
socks = tcp["socks"]
LOOPBACK, OTHER = tcp["LOOPBACK"], tcp["OTHER"]
DOMAIN, ORIGINAL = tcp["SNIFFED"], tcp["ORIGINAL"]


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        payload, listener = self.request
        address = socket.inet_aton(self.server.server_address[0])
        listener.sendto(address + payload, self.client_address)


def quic_packets():
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "sniffer-quic.go"
    hello = tcp["client_hello"]()[5:]
    output = subprocess.check_output(["go", "run", str(fixture), hello.hex()], timeout=60)
    return {
        name: [base64.b64decode(packet) for packet in packets]
        for name, packets in json.loads(output).items()
    }


def exchange(ctl, mixed, port, chunks, original, destination, rule, *, incomplete=False, fragmented=False,
             keep_open=None):
    with ExitStack() as stack:
        client = socks["start_client"](keep_open if keep_open is not None else stack, seconds=5)
        header = b"\0\0\0" + socks["target"](original, port)
        started = time.monotonic()
        for index, chunk in enumerate(chunks):
            if index and keep_open is not None:
                # Exercise replay, not the dispatcher's overload policy.
                time.sleep(0.001)
            if index and fragmented:
                # The outbound must be chosen only after the ClientHello is available.
                client.settimeout(0.04)
                try:
                    premature = client.recvfrom(65535)
                except TimeoutError:
                    pass
                else:
                    raise AssertionError(f"relayed before the ClientHello was assembled: {premature!r}")
                client.settimeout(5)
            client.sendto(header + chunk, (LOOPBACK, mixed))
        origin = original if original == LOOPBACK else destination
        expected = b"\0\0\0" + socks["target"](origin, port) + socket.inet_aton(destination)
        for chunk in chunks:
            wire, peer = client.recvfrom(65535)
            assert peer == (LOOPBACK, mixed), peer
            assert wire == expected + chunk, (wire[:14].hex(), expected.hex())
        if incomplete:
            assert 2.5 <= time.monotonic() - started < 4.8
        if keep_open is not None:
            client.sendto(header + b"after replay", (LOOPBACK, mixed))
            assert client.recvfrom(128) == (expected + b"after replay", (LOOPBACK, mixed))
        entry = socks["connection"](ctl, client)
        assert entry["rulePayload"] == rule, entry
        return entry["id"]


def retention(binary, port, packets):
    bench = runpy.run_path(str(Path(__file__).with_name("benchmark-connection-memory.py")))
    ctl, mixed = controller["free_ports"](2)
    config = {"mixed-port": mixed, "log-level": "warning", "find-process-mode": "off",
              "hosts": {DOMAIN: OTHER}, "sniffer": {"enable": True, "sniff": {"QUIC": {"ports": [port]}}},
              "rules": [f"DOMAIN,{DOMAIN},DIRECT", "MATCH,DIRECT"]}
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory())
        probe = bench["probe"]
        counter = stack.enter_context(probe["measure"](probe["build"](tmp)))
        _, proc = stack.enter_context(controller["daemon"](
            binary, json.dumps(config), ctl, mixed, env=counter.env, with_process=True))
        ids = set()

        def sample():
            code, _, data = controller["request"](ctl, "GET", "/connections")
            assert code == 200 and {c["id"] for c in data["connections"] or []} == ids
            time.sleep(0.05)  # Exclude the controller request from live heap.
            return bench["sample"](proc.pid, counter)

        def open_flow(chunks):
            tracker = exchange(ctl, mixed, port, chunks, LOOPBACK, OTHER, DOMAIN, keep_open=stack)
            assert tracker not in ids
            ids.add(tracker)

        idle = sample()
        open_flow(packets["split"])
        warm = sample()
        count = 12
        for _ in range(count):
            open_flow(packets["v1"])
        plain = sample()
        # Duplicate partial Initials model retransmissions before the final fragment.
        head, tail = packets["split"]
        for _ in range(count):
            open_flow([head] * 72 + [tail])
        replayed = sample()
        assert replayed["socket_fds"] == idle["socket_fds"] + len(ids)
        assert controller["request"](ctl, "DELETE", "/connections")[0] == 204
        ids.clear()
        drained = sample()
        assert drained["socket_fds"] == idle["socket_fds"]
        heap = "live_usable_bytes"
        plain_cost = (plain[heap] - warm[heap]) / count
        replay_cost = (replayed[heap] - plain[heap]) / count
        print(f"{binary}: live bytes/flow single={plain_cost:.0f}, replay={replay_cost:.0f}, "
              f"drained sockets={drained['socket_fds']}", flush=True)
        assert replay_cost <= plain_cost + 4096, "exhausted QUIC replay storage retained by live flows"


def verify(binary, port, packets):
    quic = f"  sniff:\n    QUIC:\n      ports: [{port}]"
    cases = [
        (name, quic, packets[name], LOOPBACK, OTHER, DOMAIN)
        for name in ("v1", "v2", "draft29", "split", "reordered", "coalesced", "unverified", "ack-ecn", "retry")
    ]
    cases += [
        ("incomplete", quic, packets["incomplete"], LOOPBACK, LOOPBACK, ""),
        ("bad-crypto", quic, packets["bad-crypto"], LOOPBACK, LOOPBACK, ""),
        ("non-quic", quic, [b"ordinary UDP"], LOOPBACK, LOOPBACK, ""),
        ("wrong-port", "  sniff:\n    QUIC:\n      ports: [0]", packets["v1"], LOOPBACK, LOOPBACK, ""),
        ("skip-domain", quic + f"\n  skip-domain: [{DOMAIN}]", packets["v1"], LOOPBACK, LOOPBACK, ""),
        ("skip-source", quic + "\n  skip-src-address: [127.0.0.0/8]", packets["v1"], LOOPBACK, LOOPBACK, ""),
        ("rule-only", quic + "\n      override-destination: false", packets["v1"], LOOPBACK, LOOPBACK, DOMAIN),
        ("domain-default", quic, packets["v1"], ORIGINAL, LOOPBACK, ""),
        ("force-domain", quic + f"\n  force-domain: [{ORIGINAL}]", packets["v1"], ORIGINAL, OTHER, DOMAIN),
    ]
    for name, config, chunks, origin, destination, rule in cases:
        ctl, mixed = controller["free_ports"](2)
        yaml = f"""
mixed-port: {mixed}
log-level: warning
hosts:
  {ORIGINAL}: {LOOPBACK}
  {DOMAIN}: {OTHER}
sniffer:
  enable: true
{config}
rules:
  - DOMAIN,{DOMAIN},DIRECT
  - MATCH,DIRECT
"""
        try:
            env = {}
            with controller["daemon"](binary, yaml, ctl, mixed, env=env):
                exchange(
                    ctl, mixed, port, chunks, origin, destination, rule,
                    incomplete=name == "incomplete", fragmented=len(chunks) > 1,
                )
        except Exception as error:
            raise AssertionError(f"{binary}: {name}") from error
    print(f"{binary}: {len(cases)} QUIC sniffing cases passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--retention", action="store_true", help="compare idle heap after replay on Linux/glibc")
    args = parser.parse_args()
    if args.retention and (not args.build or not __debug__):
        parser.error("--retention needs a build and assertions enabled")
    packets = quic_packets()
    with ExitStack() as stack:
        serving = controller["serving"]
        port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        stack.enter_context(serving(socketserver.UDPServer((OTHER, port), Echo)))
        for binary in (args.original, args.build):
            if binary:
                verify(str(Path(binary).resolve()), port, packets)
        if args.retention:
            retention(str(Path(args.build).resolve()), port, packets)


if __name__ == "__main__":
    main()
