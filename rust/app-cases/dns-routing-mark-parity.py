#!/usr/bin/env python3
"""Compare actual Linux marks on direct plain DNS and trusted DNS over QUIC."""

import argparse
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import shutil
import socketserver
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
plain = runpy.run_path(str(CASES / "dns-truncated-upstream-parity.py"))
quic = runpy.run_path(str(CASES / "dns-quic-parity.py"))
marks = runpy.run_path(str(CASES / "outbound-routing-mark-parity.py"))
LOOPBACK = plain["LOOPBACK"]
PRIVATE = "10.241.73.2"
INITIAL_MARK = 0x80006353
RELOAD_MARK = 0x6351


def plain_server(stack, address):
    tcp = socketserver.ThreadingTCPServer((address, 0), plain["TcpDns"])
    port = stack.enter_context(plain["serving"](tcp))
    udp = socketserver.UDPServer((address, port), plain["UdpDns"])
    tcp.answer = plain["COMPLETE"]
    tcp.queries = udp.queries = Counter()
    stack.enter_context(plain["serving"](udp))
    return port, tcp.queries


def install_observer(sockets):
    table = "mahoro_dns_mark"
    rules = []
    for name, address, port, transport in sockets:
        packet = f"ip daddr {address} {transport} dport {port}"
        if transport == "tcp":
            packet += " tcp flags & (syn | ack) == syn"
        elif name in ("doq", "doh3"):
            # Count QUIC client Initials. Old connection teardown packets can arrive after reload.
            packet += " udp length >= 1200 @th,64,8 & 0xf0 == 0xc0"
        rules.append(f'{packet} counter comment "{name}:total";')
        for mark in (0, INITIAL_MARK, RELOAD_MARK):
            rules.append(f'{packet} meta mark {mark:#x} counter comment "{name}:{mark:#x}";')
    lines = "\n".join(rules)
    subprocess.run(["nft", "-f", "-"], check=True, text=True, timeout=5,
                   input=f"table inet {table} {{\nchain observe {{\n"
                         f"type filter hook output priority filter; policy accept;\n{lines}\n}}\n}}\n")
    return table


def check_marks(binary, epoch, sockets, before, after, expected_mark):
    failures = []
    for name, address, _, _ in sockets:
        counts = {key.split(":")[1]: value - before[key] for key, value in after.items()
                  if key.startswith(f"{name}:")}
        total = counts.pop("total")
        seen = {key: count for key, count in counts.items() if count}
        expected = expected_mark if address == PRIVATE or name in ("doq", "doh3") else 0
        print(f"{binary}: {epoch} {name}: packets={total} marks={seen} expected={expected:#x}", flush=True)
        if not total or seen != {f"{expected:#x}": total}:
            failures.append((epoch, name, seen, expected))
    return failures


def quic_connection(events, label, *, http3=False):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        for event in events:
            if event.get("label") == label:
                if http3:
                    assert event["event"] == "http" and event["proto"] == 3, event
                    return event["remote"]
                assert event["event"] == "query", event
                return event["connection"]
        time.sleep(0.01)
    raise AssertionError(f"no QUIC query event for {label}: {events}")


def verify(binary, peer):
    controller, mixed = plain["free_ports"](2)
    with ExitStack() as stack:
        loopback_port, loopback_queries = plain_server(stack, LOOPBACK)
        private_port, private_queries = plain_server(stack, PRIVATE)
        cert, key = stack.enter_context(quic["tls"]["providers"]["loopback_certificate"]("peer.test"))
        doq_port, doq_events = stack.enter_context(quic["server"](peer, cert, key))
        h3_port, h3_events = stack.enter_context(quic["server"](peer, cert, key, protocol="h3"))
        sockets = [
            ("loopback-udp", LOOPBACK, loopback_port, "udp"),
            ("loopback-tcp", LOOPBACK, loopback_port, "tcp"),
            ("private-udp", PRIVATE, private_port, "udp"),
            ("private-tcp", PRIVATE, private_port, "tcp"),
            ("doq", LOOPBACK, doq_port, "udp"),
            ("doh3", LOOPBACK, h3_port, "udp"),
        ]
        table = install_observer(sockets)

        def configuration(mark):
            return json.dumps({
                "mixed-port": mixed,
                "routing-mark": mark if mark < 1 << 31 else mark - (1 << 32),
                "log-level": "warning",
                "find-process-mode": "off",
                "ipv6": False,
                "tls": {"custom-certifactes": [cert.read_text()]},
                "dns": {
                    "enable": True,
                    "use-system-hosts": False,
                    "nameserver": [f"udp://{LOOPBACK}:{loopback_port}"],
                    "default-nameserver": [f"udp://{LOOPBACK}:{loopback_port}"],
                    "nameserver-policy": {
                        "+.private-mark.test": f"udp://{PRIVATE}:{private_port}",
                        "+.doq-mark.test": f"quic://{LOOPBACK}:{doq_port}",
                        "+.doh3-mark.test": f"https://{LOOPBACK}:{h3_port}/custom/dns-query#h3=true",
                    },
                },
            })

        def probes(epoch, expected_mark):
            before = marks["counters"](table)
            plain["expect_answer"](controller, f"{epoch}.loopback-mark.test", plain["COMPLETE"])
            plain["expect_answer"](controller, f"{epoch}.private-mark.test", plain["COMPLETE"])
            for protocol in ("doq", "doh3"):
                quic["expect_answer"](controller, f"{epoch}.{protocol}-mark.test", quic["ANSWER"])
            after = marks["counters"](table)
            return check_marks(binary, epoch, sockets, before, after, expected_mark)

        stack.enter_context(plain["daemon"](binary, configuration(INITIAL_MARK), controller, mixed))
        failures = probes("initial", INITIAL_MARK)
        doq_warm = quic_connection(doq_events, "initial")
        h3_warm = quic_connection(h3_events, "initial", http3=True)
        quic["expect_answer"](controller, "warm.doq-mark.test", quic["ANSWER"])
        quic["expect_answer"](controller, "warm.doh3-mark.test", quic["ANSWER"])
        assert quic_connection(doq_events, "warm") == doq_warm, doq_events
        assert quic_connection(h3_events, "warm", http3=True) == h3_warm, h3_events

        quic["replace"](controller, configuration(RELOAD_MARK))
        failures += probes("reload", RELOAD_MARK)
        doq_reloaded = quic_connection(doq_events, "reload")
        h3_reloaded = quic_connection(h3_events, "reload", http3=True)
        assert doq_reloaded != doq_warm, doq_events
        assert h3_reloaded != h3_warm, h3_events
        assert loopback_queries == private_queries == {"udp": 2, "tcp": 2}, (loopback_queries, private_queries)
        assert not [event for event in doq_events + h3_events if event["event"] == "error"]

    print(f"{binary}: both QUIC transports reused warm connections and reconnected after PUT /configs", flush=True)
    if failures:
        print(f"{binary}: {len(failures)} DNS mark mismatches: {failures}", file=sys.stderr, flush=True)
    return bool(failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--quic-peer", help="use the existing doq-server fixture binary")
    parser.add_argument("--isolated", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux" or any(shutil.which(tool) is None for tool in ("unshare", "ip", "nft")):
        parser.error("requires Linux, unshare, ip and nft")
    namespace = os.readlink("/proc/self/ns/net")
    if args.isolated:
        assert args.quic_peer and namespace != args.isolated, "the fixture requires a private network namespace"
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
        subprocess.run(["ip", "address", "add", f"{PRIVATE}/32", "dev", "lo"], check=True, timeout=5)
        return verify(args.original, args.quic_peer)

    candidates = [(args.original, False)]
    if not args.reference_only:
        candidates.append((args.build, False))
        if args.front_door:
            candidates.append((args.front_door, True))
    failures = []
    with tempfile.TemporaryDirectory(prefix="mahoro-dns-mark-") as work:
        peer = str(Path(args.quic_peer).resolve()) if args.quic_peer else quic["go_server"](work)
        fallback = Path(work, "fallback.jsonl")
        for binary, front_door in candidates:
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else {}
            result = subprocess.run([
                "unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                "--isolated", namespace, "--original", str(Path(binary).resolve()), "--quic-peer", peer,
            ], env={**os.environ, **env}, timeout=35)
            if result.returncode:
                failures.append((binary, result.returncode))
            if front_door:
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    assert not failures, failures
    return 0


if __name__ == "__main__":
    sys.exit(main())
