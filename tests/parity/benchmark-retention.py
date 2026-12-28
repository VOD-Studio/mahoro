#!/usr/bin/env python3
"""Measure retained state under changing inputs and sustained traffic (isolated Linux loopback)."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
from http.server import ThreadingHTTPServer
from ipaddress import IPv4Address
import json
import math
import os
from pathlib import Path
import platform
import runpy
import socket
import statistics
import tempfile
import time
from urllib.parse import urlencode


CASES = Path(__file__).resolve().parent
bench = runpy.run_path(str(CASES / "benchmark-connection-memory.py"))
controller = bench["work"]["controller"]
request = controller["request"]
SCENARIOS = ("history", "restls", "dns", "traffic")


def start_daemon(stack, binary, counter, config, ctl, mixed):
    _, process = stack.enter_context(controller["daemon"](
        binary, json.dumps(config), ctl, mixed, env=counter.env if counter else None, with_process=True))
    return process


def timed(count, operation, counter):
    if counter:
        for i in range(count):
            operation(i)
        return {}
    samples = []
    for i in range(count):
        start = time.perf_counter_ns()
        operation(i)
        samples.append(time.perf_counter_ns() - start)
    samples.sort()
    return {"p50_ms": statistics.median(samples) / 1e6, "p95_ms": samples[math.ceil(.95 * count) - 1] / 1e6,
            "operations_per_s": count * 1e9 / sum(samples)}


def history(stack, binary, counter, args, row):
    ctl, mixed = controller["free_ports"](2)
    config = {"mixed-port": mixed, "log-level": "silent", "rules": ["MATCH,DIRECT"]}
    process = start_daemon(stack, binary, counter, config, ctl, mixed)
    limit = 16 if args.profile == "low-memory" else 64
    start = time.monotonic()
    for window in range(args.windows):
        total = (window + 1) * args.probes
        for index in range(total - args.probes, total):
            url = f"http://127.0.0.1:9/check/{index}"
            query = urlencode({"url": url, "timeout": 0})
            status, _, body = request(ctl, "GET", f"/proxies/DIRECT/delay?{query}")
            assert status == 504, (status, body)

        def snapshot(_):
            status, _, proxy = request(ctl, "GET", "/proxies/DIRECT", timeout=10)
            assert status == 200 and len(proxy["history"]) == min(10, total)
            assert not proxy["extra"][url]["alive"] and proxy["extra"][url]["history"][-1]["delay"] == 0
            return proxy["extra"]

        elapsed = timed(7, snapshot, counter)
        keys = snapshot(None)
        if row["name"] == "build":
            assert set(keys) == {f"http://127.0.0.1:9/check/{i}" for i in range(max(0, total - limit), total)}
        time.sleep(0.01)
        row["samples"].append({"elapsed_s": time.monotonic() - start, "timeouts": total, "keys": len(keys),
                               "snapshot": elapsed, **bench["sample"](process.pid, counter)})


def restls(stack, binary, counter, args, row):
    ctl, mixed, *ports = controller["free_ports"](4)
    layer = {"enable": True, "dest": "127.0.0.1:9", "password": "initial", "proxy": "DIRECT"}
    listener = {"type": "trojan", "name": "Rotating", "listen": "127.0.0.1", "port": ports[0],
                "users": [{"username": "inside", "password": "local"}], "res-tls": layer}
    config = {"mixed-port": mixed, "log-level": "silent", "listeners": [listener], "rules": ["MATCH,DIRECT"]}
    process = start_daemon(stack, binary, counter, config, ctl, mixed)
    start = time.monotonic()
    for window in range(args.windows):
        def reload(i):
            sequence = window * args.reloads + i + 1
            listener["port"] = ports[sequence % 2]
            layer["password"] = f"rotate-{sequence}"
            layer["restls-script"] = "310?50," * 256 + f"{sequence // 32768},{sequence % 32768}"
            status, _, body = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
            assert status == 204, (status, body)

        elapsed = timed(args.reloads, reload, counter)
        with socket.create_connection(("127.0.0.1", listener["port"]), timeout=2):
            pass
        time.sleep(0.01)
        row["samples"].append({"elapsed_s": time.monotonic() - start, "reloads": (window + 1) * args.reloads,
                               "reload": elapsed, **bench["sample"](process.pid, counter)})


def dns(stack, binary, counter, args, row):
    fixture = runpy.run_path(str(CASES / "dns-http-parity.py"))

    class Redirect(fixture["DnsHttp"]):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            if not self.path.startswith("/entry?"):
                return super().do_GET()
            self.server.sequence += 1
            ip = IPv4Address("127.32.0.0") + self.server.sequence
            self.send_response(302)
            self.send_header("Content-Length", "0")
            self.send_header("Location", f"http://{ip}:{self.server.server_port}/final?{self.path.partition('?')[2]}")
            self.end_headers()

    # One HTTP/1.1 server accepts every 127/8 destination. The only interface
    # in this namespace is lo. Each redirect needs a new upstream connection.
    server = ThreadingHTTPServer(("0.0.0.0", 0), Redirect)
    server.seen = {}
    server.sequence = 0
    port = stack.enter_context(controller["serving"](server))
    ctl, mixed = controller["free_ports"](2)
    url = f"http://127.0.0.1:{port}/entry"
    config = {"mixed-port": mixed, "log-level": "silent", "ipv6": False,
              "dns": {"enable": True, "use-system-hosts": False, "cache-max-size": 32,
                      "cache-algorithm": "lru", "nameserver": [url], "default-nameserver": [url]}}
    process = start_daemon(stack, binary, counter, config, ctl, mixed)
    row["idle"] = bench["sample"](process.pid, counter)
    start = time.monotonic()
    for window in range(args.windows):
        def query(index):
            name = f"q-{window * args.redirects + index}"
            fixture["expect_answer"](ctl, f"{name}.test", fixture["ANSWER"])
            assert server.seen.pop(name)[0] == "/final"

        elapsed = timed(args.redirects, query, counter)
        assert server.sequence == (window + 1) * args.redirects
        time.sleep(0.025)
        sample = bench["sample"](process.pid, counter)
        if row["name"] == "build":
            assert sample["socket_fds"] <= row["idle"]["socket_fds"] + 32, sample
        row["samples"].append({"elapsed_s": time.monotonic() - start, "destinations": server.sequence,
                               "query": elapsed, **sample})


def traffic(stack, binary, counter, args, row):
    home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-traffic-")))
    load = bench["work"]["Workload"](stack, home / "config.yaml", False)
    process, _ = stack.enter_context(bench["daemon"](binary, home, ["-f", load.path],
                                                     env=counter.env if counter else None))
    load.verify_sockets(process, wait=True)
    row["idle"] = bench["sample"](process.pid, counter)
    for i in range(args.flows):
        flow = load.flows[load.open("udp" if i % 2 else "tcp")]
        if flow.upstream:
            for sock in (flow.upstream, flow.client):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    load.verify_sockets(process)
    load.snapshot()
    flows = tuple(load.flows.values())
    start = time.monotonic()
    for _ in range(args.windows):
        elapsed = timed(len(flows) * args.passes, lambda i: load.exchange(flows[i % len(flows)]), counter)
        load.snapshot()
        load.verify_sockets(process)
        row["samples"].append({"elapsed_s": time.monotonic() - start, "exchanges": load.exchanges,
                               "exchange": elapsed, **bench["sample"](process.pid, counter)})
    row["totals"] = load.drain(process, False)
    time.sleep(0.05)
    row["remaining"] = load.verify_sockets(process)
    row["drained"] = bench["sample"](process.pid, counter)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--build", type=Path, default=Path("target/release/mahoro"))
    parser.add_argument("--profile", choices=("default", "low-memory"), default="default")
    parser.add_argument("--scenarios", choices=SCENARIOS, nargs="+", default=SCENARIOS)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--windows", type=int, default=12)
    parser.add_argument("--probes", type=int, default=128, help="distinct timed-out URLs per window")
    parser.add_argument("--reloads", type=int, default=16, help="unique listener scripts per window")
    parser.add_argument("--redirects", type=int, default=16, help="distinct HTTP DNS authorities per window")
    parser.add_argument("--flows", type=int, default=32, help="persistent mixed TCP/UDP connections")
    parser.add_argument("--passes", type=int, default=32, help="exchanges per persistent flow per window")
    parser.add_argument("--allocations", action="store_true", help="measure live glibc blocks instead of timing")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        parser.error("run in an isolated loopback network namespace, without -O")
    counts = (args.windows, args.rounds, args.probes, args.reloads, args.redirects, args.flows, args.passes)
    if min(counts) < 1 or args.flows % 2:
        parser.error("counts must be positive and --flows must be even")
    if "dns" in args.scenarios and args.windows * args.redirects >= 224 * 65536:
        parser.error("DNS redirects must stay in 127/8")
    binaries = {"baseline": args.baseline} if args.baseline else {}
    binaries["build"] = args.build
    result = {"status": "incomplete", "date": datetime.now(timezone.utc).isoformat(), "host": platform.platform(),
              "settings": {k: v for k, v in vars(args).items() if k not in ("baseline", "build", "json_out")},
              "sha256": {}, "runs": []}
    for name, path in binaries.items():
        with path.open("rb") as stream:
            os.fsync(stream.fileno())
            result["sha256"][name] = hashlib.file_digest(stream, "sha256").hexdigest()
    args.json_out.parent.mkdir(exist_ok=True, parents=True)

    def publish():
        args.json_out.write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")

    with tempfile.TemporaryDirectory() as tmp:
        library = bench["probe"]["build"](tmp) if args.allocations else None
        order = list(binaries)
        for number in range(args.rounds):
            for case in args.scenarios:
                for name in order:
                    row = {"name": name, "round": number, "scenario": case, "samples": []}
                    result["runs"].append(row)
                    try:
                        with ExitStack() as stack:
                            counter = stack.enter_context(bench["probe"]["measure"](library)) if library else None
                            {"history": history, "restls": restls, "dns": dns, "traffic": traffic}[case](
                                stack, binaries[name].resolve(), counter, args, row)
                    finally:
                        publish()
                    first, last = row["samples"][0], row["samples"][-1]
                    key = "live_usable_bytes" if library else "rss_bytes"
                    print(number + 1, name, case, key, first[key], "->", last[key], flush=True)
            order.reverse()
    result["status"] = "complete"
    publish()


if __name__ == "__main__":
    main()
