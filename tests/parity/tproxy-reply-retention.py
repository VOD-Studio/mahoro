#!/usr/bin/env python3
"""Measure a single Linux TPROXY session across 256 source ports and a listener replacement."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import tempfile
import time


CASES = Path(__file__).resolve().parent
proxy = runpy.run_path(str(CASES / "named-tproxy-parity.py"))
bench = runpy.run_path(str(CASES / "benchmark-connection-memory.py"))
request = proxy["request"]
target = proxy["tunnel"]["socks"]["target"]
COUNT = 256
FIRST = 32000


def origin_flow(stack, binary, count, env, *, pass_fds=(), trace=False):
    ctl, mixed, port, new_port = proxy["free_ports"](4)
    peer, client = [stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) for _ in range(2)]
    peer.bind((proxy["LOOPBACK"], 0))
    peer.settimeout(3)
    client.bind((proxy["PROXY_ADDRS"][0], 0))
    client.settimeout(3)
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
              "listeners": [{"type": "tproxy", "name": "Local", "port": port, "udp": True}],
              "proxies": [{"name": "Echo", "type": "ss", "cipher": "none", "server": proxy["LOOPBACK"],
                           "port": peer.getsockname()[1], "udp": True, "password": "test"}], "rules": ["MATCH,Echo"]}
    if trace:
        config["connection-trace"] = {"enable": True}
    home, proc = stack.enter_context(proxy["daemon"](binary.resolve(), json.dumps(config), ctl, mixed,
                                                     env=env, pass_fds=pass_fds, with_process=True))
    remote = proxy["ORIGIN_ADDRS"][0]
    match = f"ip daddr {remote} udp sport {client.getsockname()[1]} udp dport {FIRST}-{FIRST + count - 1}"
    mark = proxy["MARK"]
    proxy["redir"]["nft"](f"add rule inet mahoro_tproxy output {match} meta mark set {mark}\n"
                          f'add rule inet mahoro_tproxy input_hook iifname "lo" meta mark {mark} '
                          f"{match} tproxy ip to :{port} accept")
    return home, proc, ctl, peer, client, remote, config, port, new_port


def exercise(args, stack, output):
    stack.enter_context(proxy["isolated_origins"]())
    tmp = stack.enter_context(tempfile.TemporaryDirectory())
    counter = stack.enter_context(bench["probe"]["measure"](bench["probe"]["build"](tmp)))
    _, proc, ctl, peer, client, remote, config, port, new_port = origin_flow(stack, args.build, COUNT, counter.env)
    start = time.monotonic()
    exchanges = total = 0

    def measure(stage, sockets=None):
        deadline = time.monotonic() + 4
        sample = bench["sample"](proc.pid, counter)
        while sockets is not None and sample["socket_fds"] != sockets:
            assert time.monotonic() < deadline, (stage, sockets, sample)
            time.sleep(0.02)
            sample = bench["sample"](proc.pid, counter)
        sample.update(stage=stage, exchanges=exchanges, bytes_each_way=total, pid=proc.pid,
                      elapsed_s=time.monotonic() - start)
        print(json.dumps(sample), file=output, flush=True)
        os.fsync(output.fileno())
        return sample

    idle = measure("idle")
    relay = identifier = None
    for number in range(args.passes):
        for i in range(COUNT):
            address = remote, FIRST + i
            payload = exchanges.to_bytes(8, "big") if i % 3 else b""
            if args.interval:
                delay = start + (exchanges + 1) * args.interval - time.monotonic()
                assert delay >= -1, "missed pacing deadline"
                time.sleep(max(0, delay))
            client.sendto(payload, address)
            data, via = peer.recvfrom(256)
            assert data == target(*address) + payload, (i, data)
            relay = relay or via
            assert via == relay
            peer.sendto(data, via)
            assert client.recvfrom(64) == (payload, address)
            total += len(payload)
            exchanges += 1
            if exchanges == 1:
                first = measure("first")
        entry = proxy["connection"](ctl, client, "udp", "TProxy")
        identifier = identifier or entry["id"]
        assert (entry["id"], entry["upload"], entry["download"]) == (identifier, total, total)
        sample = measure("loaded", idle["socket_fds"] + COUNT + 1)
        # Allow tasks, map buckets and a per-worker scratch buffer, but not
        # one 8/16 KiB datagram window per parked reply reader.
        assert sample["live_usable_bytes"] - first["live_usable_bytes"] < COUNT * 4096, sample
        if number == 0:
            config["listeners"][0]["port"] = new_port
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            proxy["closed"](port)

    if args.expiry:
        time.sleep(59)
        assert proxy["connection"](ctl, client, "udp", "TProxy")["id"] == identifier
    else:
        assert request(ctl, "DELETE", f"/connections/{identifier}")[0] == 204
    drained = measure("drained", idle["socket_fds"])
    status, _, snapshot = request(ctl, "GET", "/connections")
    assert status == 200 and not snapshot["connections"]
    print(f"{proc.pid}: {exchanges} verified replies, {COUNT} ports, {drained['elapsed_s']:.2f}s, "
          f"{sample['socket_fds']} -> {drained['socket_fds']} sockets")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--jsonl", type=Path, required=True)
    parser.add_argument("--passes", type=int, default=2)
    parser.add_argument("--interval", type=float, default=0, help="seconds between replies")
    parser.add_argument("--expiry", action="store_true", help="wait for real UDP expiry instead of DELETE")
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        parser.error("run with assertions in a fresh loopback-only network namespace")
    if args.passes < 2 or not 0 <= args.interval < 55:
        parser.error("need at least two passes and a packet interval in [0,55) seconds")
    with ExitStack() as stack, args.jsonl.open("x") as output:
        exercise(args, stack, output)
