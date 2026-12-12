#!/usr/bin/env python3
"""Measure wide FEC groups on named Shadowsocks Kcptun loopback carriers."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "shadowsocks-kcptun-inbound-parity.py"))
outbound = named["outbound"]
socks = named["socks"]
LOOPBACK = named["LOOPBACK"]
OPTIONS = named["AES_GCM_OPTIONS"] | {"nocomp": True}
PROFILES = (
    (254, 3, 162, 1), (254, 3, 163, 2),
    (1022, 3, 98, 1), (1022, 3, 99, 2),
    (2045, 3, 98, 1), (2045, 3, 99, 2),
)


def check_groups(log, mtu, data_shards, parity_shards):
    group_size = data_shards + parity_shards
    codeword = mtu - 34
    aligned = codeword % 64 == 0
    directions = {"client": {}, "server": {}}
    lines = log.read_text().split("\n")
    for line in lines[1:-1]:
        direction, sequence, kind, width = line.split()
        directions[direction][int(sequence)] = (int(kind), int(width))

    completed = []
    for observed in directions.values():
        witnessed = 0
        for first in range(0, max(observed), group_size):
            originals = range(first, first + data_shards)
            if first + group_size not in observed or not all(seq in observed for seq in originals):
                continue
            assert all(observed[seq][0] == 0xf1 for seq in originals)
            maximum = max(observed[seq][1] for seq in originals)
            if maximum != codeword:
                continue
            parity = [observed[seq] for seq in range(first + data_shards, first + group_size) if seq in observed]
            assert not parity or parity == [(0xf2, codeword)] * parity_shards, parity
            if not aligned:
                assert not parity, (first, maximum, parity)
                witnessed += 1
            elif parity:
                witnessed += 1
        assert witnessed > 0, (mtu, len(observed), log.read_text()[-512:])
        completed.append(witnessed)
    return completed


def exercise(server, client, endpoints, relay, work, profile):
    data_shards, parity_shards, mtu, uot = profile
    tcp, udp, health = endpoints
    options = OPTIONS | {"mtu": mtu, "datashard": data_shards, "parityshard": parity_shards}
    # Send enough bytes for two groups of full data datagrams and the next group.
    repeats = (2 * data_shards * (mtu - 60) + 1024) // 256 + 1
    log = work / "packets.log"
    with named["setup"](server, client, health, options, uot,
                        udp_relay=lambda port: outbound["kcp_peer"](relay, port, {}, log)) as (
        ctl, _, mixed, port, _
    ), ExitStack() as stack:
        stream = stack.enter_context(named["proxy_client"](mixed, tcp, "socks5"))
        named["exchange"](stream, bytes(range(256)) * repeats)
        client_udp = socks["start_client"](stack, seconds=5)
        target = socks["target"](LOOPBACK, udp)
        first = socks["exchange"](client_udp, mixed, target, b"wide FEC UoT")
        assert first == socks["exchange"](client_udp, mixed, target, bytes(range(256)))
        flows = named["wait_rows"](ctl, port, lambda rows: len(rows) == 2)
        assert {item["metadata"]["network"] for item in flows} == {"tcp", "udp"}
        assert len({item["metadata"]["sourcePort"] for item in flows}) == 1
        groups = check_groups(log, mtu, data_shards, parity_shards)
    parity = "emitted" if (mtu - 34) % 64 == 0 else "reserved"
    print(f"{Path(server).name} <- {Path(client).name}: {data_shards}+{parity_shards} at MTU {mtu}, "
          f"{groups} observed groups with {parity} parity slots, exact TCP and UoT v{uot}", flush=True)


def reject_above_budget(binary, directory):
    port, = named["free_ports"](1)
    for mtu in (1500, 85):
        options = OPTIONS | {"datashard": 2045, "parityshard": 3, "mtu": mtu}
        cases = (
            ({"listeners": [named["listener"](port, options)]}, [],
             "Shadowsocks kcp-tun FEC shard count is unavailable"),
            ({"proxies": [named["node"]("Kcptun", port, options)]}, ["-t"],
             "Shadowsocks kcptun FEC shard count is unavailable"),
        )
        for config, mode, expected in cases:
            path = directory / "outside-budget.json"
            path.write_text(json.dumps(config))
            result = subprocess.run([binary, "-d", directory, "-f", path, *mode], check=False,
                                    capture_output=True, text=True, timeout=5)
            assert result.returncode and expected in result.stdout + result.stderr, result
        print(f"{Path(binary).name}: both roles reject 2045+3 at requested MTU {mtu}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--relay", type=Path)
    args = parser.parse_args()
    original = str(args.original.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with tempfile.TemporaryDirectory(prefix="kcptun-wide-fec-") as directory, ExitStack() as stack:
        work = Path(directory)
        relay = args.relay.resolve() if args.relay else work / "wide-fec-relay"
        if args.relay is None:
            subprocess.run(["go", "build", "-mod=readonly", "-o", relay,
                            CASES / "fixtures/shadowsocks-kcptun-wide-fec-relay.go"], check=True,
                           cwd=CASES.parent.parent / "reference/mihomo")
        tcp_echo = outbound["TcpEcho"]
        endpoints = (
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
            stack.enter_context(named["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"]))),
            stack.enter_context(named["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp_echo))),
        )
        for profile in PROFILES:
            exercise(original, original, endpoints, relay, work, profile)
        for executable in (args.build, args.front_door):
            if executable:
                candidate = str(executable.resolve())
                for profile in PROFILES:
                    exercise(candidate, original, endpoints, relay, work, profile)
                    exercise(original, candidate, endpoints, relay, work, profile)
        if args.build:
            reject_above_budget(str(args.build.resolve()), work)


if __name__ == "__main__":
    main()
