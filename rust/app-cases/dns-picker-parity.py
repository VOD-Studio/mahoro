#!/usr/bin/env python3
"""Verify first successful upstream, cancellation and first-error DNS diagnostics."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import errno
import json
from pathlib import Path
import runpy
import socketserver
import struct
import threading
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
dns = runpy.run_path(str(CASES / "dns-routing-parity.py"))
daemon, free_ports, request, serving, LOOPBACK = (
    dns[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
FAST_A, SLOW_A = "192.0.2.31", "192.0.2.32"


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, reply = self.request
        name = wire[13:13 + wire[12]].decode()
        fast = self.server.fast
        if name == "first-answer":
            delay, code = (0.03, 0) if fast else (1.25, 0)
        elif name == "recover":
            delay, code = (0.03, 2) if fast else (0.2, 0)
        elif name == "first-refused":
            delay, code = (0.03, 5) if fast else (0.2, 2)
        elif name == "first-servfail":
            delay, code = (0.2, 5) if fast else (0.03, 2)
        elif name == "negative-answer":
            delay, code = (0.03, 3) if fast else (1.25, 0)
        else:
            return
        time.sleep(delay)
        if code == 0:
            answer = dns["response"](wire, FAST_A if fast else SLOW_A)
        else:
            question_end = wire.index(b"\0", 12) + 5
            answer = wire[:2] + struct.pack("!5H", 0x8180 | code, 1, 0, 0, 0) + wire[12:question_end]
        try:
            reply.sendto(answer, self.client_address)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise


class RetryUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, reply = self.request
        name = wire[13:13 + wire[12]].decode()
        with self.server.lock:
            self.server.seen[name] += 1
            count = self.server.seen[name]
        if name == "shared":
            self.server.shared.set()
            assert self.server.release.wait(5)
        if name == "retry" and count == 2:
            answer = dns["response"](wire, FAST_A)
        else:
            end = wire.index(b"\0", 12) + 5
            answer = wire[:2] + struct.pack("!5H", 0x8182, 1, 0, 0, 0) + wire[12:end]
        reply.sendto(answer, self.client_address)


class CountingUpstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, reply = self.request
        name = wire[13:13 + wire[12]].decode()
        with self.server.lock:
            self.server.seen[name] += 1
        # Keep all racers alive until the request fan-out can be observed.
        time.sleep(0.2)
        reply.sendto(dns["response"](wire, FAST_A), self.client_address)


def exercise_duplicates(binary):
    ctl, mixed = free_ports(2)
    server = socketserver.ThreadingUDPServer((LOOPBACK, 0), CountingUpstream)
    server.seen = Counter()
    server.lock = threading.Lock()
    addr = f"{LOOPBACK}:{server.server_address[1]}"
    cases = {
        "normalized": ([addr, f"udp://{addr}", f"UDP://{addr}/ignored?ignored"], 1),
        "params": ([f"{addr}#a=1&b=2", f"{addr}#b=2&a=1"], 1),
        "last": ([f"{addr}#a=old&a=new", f"{addr}#a=new"], 1),
        "escaped": ([f"{addr}#key=a%20b", f"{addr}#key=a b"], 1),
        "values": ([f"{addr}#a=1", f"{addr}#a=2"], 2),
        "tag": ([f"{addr}#DIRECT", addr, f"{addr}#D%49RECT"], 2),
        "ports": ([addr, f"{LOOPBACK}:0{server.server_address[1]}"], 2),
    }
    config = json.dumps({
        "mixed-port": mixed, "mode": "direct",
        "dns": {
            "enable": True, "nameserver": cases["normalized"][0],
            "default-nameserver": [addr],
            "nameserver-policy": {f"{name}.test": entries
                                  for name, (entries, _) in cases.items() if name != "normalized"},
        },
    })
    with serving(server), daemon(binary, config, ctl, mixed):
        for name in cases:
            status, _, body = request(ctl, "GET", f"/dns/query?name={name}.test&type=A")
            assert status == 200 and [record["data"] for record in body["Answer"]] == [FAST_A], body
        expected = {name: count for name, (_, count) in cases.items()}
        with server.lock:
            assert server.seen == expected, (binary, server.seen, expected)


def exercise_retries(binary):
    ctl, mixed = free_ports(2)
    server = socketserver.ThreadingUDPServer((LOOPBACK, 0), RetryUpstream)
    server.seen = Counter()
    server.lock = threading.Lock()
    server.shared = threading.Event()
    server.release = threading.Event()
    config = f"""
mixed-port: {mixed}
mode: direct
dns:
  enable: true
  nameserver: [{LOOPBACK}:{server.server_address[1]}]
  default-nameserver: [{LOOPBACK}:{server.server_address[1]}]
"""
    with serving(server), daemon(binary, config, ctl, mixed):
        def query(label):
            return request(ctl, "GET", f"/dns/query?name={label}.example.test&type=A")

        for label in ("retry", "always-fail"):
            assert query(label)[0] == 500
        # Observe the server before asking again. The retry is independent
        # of later clients and a successful retry populates the cache.
        for _ in range(100):
            with server.lock:
                if server.seen["retry"] == server.seen["always-fail"] == 2:
                    break
            time.sleep(0.02)
        else:
            raise AssertionError((binary, server.seen))
        status, _, body = query("retry")
        assert status == 200 and [record["data"] for record in body["Answer"]] == [FAST_A], body
        with ThreadPoolExecutor(max_workers=4) as workers:
            waiters = [workers.submit(query, "shared") for _ in range(4)]
            assert server.shared.wait(4)
            time.sleep(0.25)
            server.release.set()
            assert all(waiter.result()[0] == 500 for waiter in waiters)
        time.sleep(0.2)
        with server.lock:
            assert server.seen == {"retry": 2, "always-fail": 2, "shared": 1}, server.seen


def exercise(binary, endpoints):
    ctl, mixed = free_ports(2)
    first, second = (server.server_address[1] for server in endpoints)
    config = f"""
mixed-port: {mixed}
mode: direct
dns:
  enable: true
  nameserver: [{LOOPBACK}:{first}, {LOOPBACK}:{second}]
  default-nameserver: [{LOOPBACK}:{first}]
  nameserver-policy:
    '+.local-rcode.test': rcode://refused
"""
    with daemon(binary, config, ctl, mixed):
        for name, answer in (("first-answer", FAST_A), ("recover", SLOW_A)):
            start = time.monotonic()
            status, _, body = request(ctl, "GET", f"/dns/query?name={name}.test&type=A")
            assert status == 200 and [record["data"] for record in body["Answer"]] == [answer], body
            assert time.monotonic() - start < 1.0, (binary, name, "waited for slower upstream")
        for name, code in (("first-refused", "REFUSED"), ("first-servfail", "SERVFAIL")):
            status, _, body = request(ctl, "GET", f"/dns/query?name={name}.test&type=A")
            assert (status, body) == (500, {"message": f"all DNS requests failed, first error: server failure: {code}"}), (status, body)
        for name, code in (("negative-answer.test", 3), ("local-rcode.test", 5)):
            status, _, body = request(ctl, "GET", f"/dns/query?name={name}&type=A")
            assert status == 200 and body["Status"] == code, (status, body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ref", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--mahoro", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    with ExitStack() as stack:
        endpoints = []
        for fast in (True, False):
            server = socketserver.ThreadingUDPServer((LOOPBACK, 0), Upstream)
            server.fast = fast
            stack.enter_context(serving(server))
            endpoints.append(server)
        for name, binary in (("mihomo", args.ref), ("mahoro", args.mahoro),
                             ("front door", args.front_door)):
            if binary is not None:
                exercise(str(binary.resolve()), endpoints)
                exercise_retries(str(binary.resolve()))
                exercise_duplicates(str(binary.resolve()))
                print(f"{name} DNS upstream selection, retries and duplicates 16/16")


if __name__ == "__main__":
    main()
