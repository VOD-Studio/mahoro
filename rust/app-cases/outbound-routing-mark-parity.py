#!/usr/bin/env python3
"""Replay Linux DIRECT TCP routing marks against ordinary local echo targets."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile


ctl = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
PRIVATE = "10.241.73.2"
PAYLOAD = b"routing mark echo"
GLOBAL_MARK = 0x6351
PROXY_MARK = 0x6352
HIGH_MARK = 0x80006353
SIGNED_MARK = HIGH_MARK - (1 << 32)
LOOPBACK_CASES = [
    ("unmarked", 0, None),
    ("global positive", GLOBAL_MARK, None),
    ("per-proxy positive", 0, PROXY_MARK),
]
PRIVATE_CASES = LOOPBACK_CASES + [
    ("global signed high bit", SIGNED_MARK, None),
    ("per-proxy positive overrides global", GLOBAL_MARK, PROXY_MARK),
    ("per-proxy signed high bit overrides global", GLOBAL_MARK, SIGNED_MARK),
]


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        payload = self.rfile.read(len(PAYLOAD))
        if payload:
            self.wfile.write(payload)


def exchange(mixed, address, port):
    with socket.create_connection((LOOPBACK, mixed), timeout=4) as stream, stream.makefile("rb") as reader:
        stream.sendall(b"\x05\x01\x00")
        greeting = reader.read(2)
        assert greeting == b"\x05\x00", greeting
        destination = socket.inet_aton(address) + struct.pack("!H", port)
        stream.sendall(b"\x05\x01\x00\x01" + destination)
        response = reader.read(4)
        if response[:2] != b"\x05\x00":
            return f"SOCKS5 CONNECT reply {response.hex()}"
        reader.read({1: 6, 4: 18}[response[3]])
        stream.sendall(PAYLOAD)
        reply = reader.read(len(PAYLOAD))
        if reply == PAYLOAD:
            return "echo"
        return f"unexpected reply {reply!r}" if reply else "EOF after CONNECT"


def verify_case(binary, env, address, port, global_mark, proxy_mark):
    controller, mixed = ctl["free_ports"](2)
    config = {
        "mixed-port": mixed,
        "find-process-mode": "off",
        "log-level": "warning",
        "routing-mark": global_mark,
        "rules": ["MATCH,DIRECT"],
    }
    if proxy_mark is not None:
        config["proxies"] = [{"name": "Marked", "type": "direct", "routing-mark": proxy_mark}]
        config["rules"] = ["MATCH,Marked"]
    body = json.dumps(config)
    with ctl["daemon"](binary, body, controller, mixed, env=env):
        # Wait for the pinned daemon to finish enabling the tunnel at startup.
        status, _, response = ctl["request"](controller, "PUT", "/configs", {"payload": body})
        assert status == 204, (binary, status, response)
        return exchange(mixed, address, port)


def install_observer(address, port):
    packet = f"ip daddr {address} tcp dport {port} tcp flags & (syn | ack) == syn"
    rules = [f'{packet} counter comment "total";']
    for mark in (0, GLOBAL_MARK, PROXY_MARK, HIGH_MARK):
        rules.append(f'{packet} meta mark {mark:#x} counter comment "{mark:#x}";')
    rule_text = "\n".join(rules)
    table = f"mahoro_mark_{port}"
    subprocess.run(
        ["nft", "-f", "-"], check=True, text=True, timeout=5,
        input=f"table inet {table} {{\nchain observe {{\n"
              f"type filter hook output priority filter; policy accept;\n{rule_text}\n}}\n}}\n",
    )
    return table


def counters(table):
    result = subprocess.check_output(
        ["nft", "-j", "list", "chain", "inet", table, "observe"], text=True, timeout=5,
    )
    counts = {}
    for item in json.loads(result)["nftables"]:
        if rule := item.get("rule"):
            counts[rule["comment"]] = next(expr["counter"]["packets"] for expr in rule["expr"] if "counter" in expr)
    return counts


def verify(binary, address, cases, env, *, isolated):
    failures = []
    scope = "private netns" if isolated else "unprivileged"
    with ctl["serving"](socketserver.ThreadingTCPServer((address, 0), Echo)) as port:
        table = install_observer(address, port) if isolated else None
        for label, global_mark, proxy_mark in cases:
            before = counters(table) if table else None
            traffic = verify_case(binary, env, address, port, global_mark, proxy_mark)
            observed = f"{binary}: {scope} {address} {label}: {traffic}"
            success = traffic == "echo"
            if table:
                packets = {key: value - before[key] for key, value in counters(table).items()}
                total = packets.pop("total")
                expected = (proxy_mark or global_mark) & 0xFFFFFFFF if address == PRIVATE else 0
                marks = {mark: count for mark, count in packets.items() if count}
                observed += f", SYNs={total}, marks={marks}, expected={expected:#x}"
                success = success and total > 0 and marks == {f"{expected:#x}": total}
            print(observed, flush=True)
            if not success:
                failures.append((scope, address, label))
    return failures


def namespace():
    return os.readlink("/proc/self/ns/net")


def require_unprivileged(parser):
    status = Path("/proc/self/status").read_text().splitlines()
    effective = next(int(line.split()[1], 16) for line in status if line.startswith("CapEff:"))
    if os.geteuid() == 0 or effective & ((1 << 12) | (1 << 13)):
        parser.error("the loopback test requires an unprivileged user without CAP_NET_ADMIN or CAP_NET_RAW")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--loopback-only", action="store_true")
    parser.add_argument("--isolated", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("requires Linux")
    if args.isolated:
        assert namespace() != args.isolated, "nft observer requires a private network namespace"
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
        subprocess.run(["ip", "-4", "addr", "add", f"{PRIVATE}/32", "dev", "lo"], check=True, timeout=5)
        failures = verify(args.original, LOOPBACK, LOOPBACK_CASES, None, isolated=True)
        failures += verify(args.original, PRIVATE, PRIVATE_CASES, None, isolated=True)
        if failures:
            print(f"private namespace mismatches: {failures}", file=sys.stderr)
        return bool(failures)

    require_unprivileged(parser)
    if not args.loopback_only and any(shutil.which(tool) is None for tool in ("unshare", "ip", "nft")):
        parser.error("private observation requires unshare, ip and nft")
    candidates = [(args.original, False)]
    if not args.reference_only:
        candidates.append((args.build, False))
        if args.front_door:
            candidates.append((args.front_door, True))
    all_failures = []
    with tempfile.TemporaryDirectory(prefix="mahoro-outbound-mark-") as directory:
        fallback = Path(directory, "fallback.jsonl")
        for binary, front_door in candidates:
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else None
            failures = verify(binary, LOOPBACK, LOOPBACK_CASES, env, isolated=False)
            if not args.loopback_only:
                result = subprocess.run([
                    "unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                    "--original", str(Path(binary).resolve()), "--isolated", namespace(),
                ], env={**os.environ, **(env or {})}, timeout=90)
                if result.returncode:
                    failures.append(("private namespace", result.returncode))
            if front_door:
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
            if failures:
                all_failures.append((binary, failures))
    assert not all_failures, all_failures
    return 0


if __name__ == "__main__":
    sys.exit(main())
