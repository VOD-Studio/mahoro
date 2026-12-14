#!/usr/bin/env python3
"""Compare signed Kcptun scavenge TTL on ordinary localhost streams."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import socketserver
import time

CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "shadowsocks-kcptun-inbound-parity.py"))
LOOPBACK = named["LOOPBACK"]


def verify(client, original, endpoints, auto_expire, ttl, expected):
    echo, health = endpoints
    options = named["AES_GCM_OPTIONS"] | {"autoexpire": auto_expire, "scavengettl": ttl}
    with named["setup"](original, client, health, options, 2) as (ctl, _, mixed, port, _):
        started = time.monotonic()
        with named["proxy_client"](mixed, echo, "socks5") as first:
            named["exchange"](first, b"scavenger first stream")
            row, = named["wait_rows"](ctl, port, lambda rows: len(rows) == 1)
            original_source = row["metadata"]["sourcePort"]
            time.sleep(max(0, 2 - (time.monotonic() - started)))
            named["exchange"](first, b"before first sweep")
            first.settimeout(9)
            assert first.recv(1) == b""
            elapsed = time.monotonic() - started
        assert expected - 0.3 <= elapsed < expected + 0.85, (client, ttl, elapsed)
        with named["proxy_client"](mixed, echo, "socks5") as second:
            named["exchange"](second, b"scavenger replacement")
            named["wait_rows"](ctl, port, lambda rows: any(
                row["metadata"]["sourcePort"] != original_source for row in rows))
            # A negative effective deadline still waits for the next sweep,
            # including when this session opened after a previous sweep.
            time.sleep(0.1)
            named["exchange"](second, b"replacement before the next sweep")
    print(f"{Path(client).name} autoexpire={auto_expire} scavengettl={ttl}: EOF at {elapsed:.3f}s, "
          "replacement used a distinct Kcptun carrier", flush=True)


def verify_pool(client, original, endpoints, connections, auto_expire, ttl, expected):
    echo, health = endpoints
    options = named["AES_GCM_OPTIONS"] | {
        "conn": connections, "autoexpire": auto_expire, "scavengettl": ttl}
    with named["setup"](original, client, health, options, 2) as (ctl, _, mixed, port, _), ExitStack() as stack:
        seen, ports, order = set(), {}, []
        for i in range(len(expected)):
            stream = stack.enter_context(named["proxy_client"](mixed, echo, "socks5"))
            named["exchange"](stream, b"new child " + bytes([i]))
            rows = named["wait_rows"](ctl, port, lambda rows: len(rows) == i + 1)
            new, = [row for row in rows if row["id"] not in seen]
            seen.add(new["id"])
            order.append(ports.setdefault(new["metadata"]["sourcePort"], len(ports)))
        assert order == expected, (options, order)
    print(f"{Path(client).name} conn={connections} autoexpire={auto_expire} "
          f"scavengettl={ttl}: observed carrier indices {order}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    original = str(args.original.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    with ExitStack() as stack:
        endpoints = tuple(
            stack.enter_context(named["serving"](
                socketserver.ThreadingTCPServer((LOOPBACK, 0), named["outbound"]["TcpEcho"])))
            for _ in range(2)
        )
        for candidate in (args.original, args.build, args.front_door):
            if candidate:
                client = str(candidate.resolve())
                # 2**55 seconds is zero after conversion to signed 64-bit nanoseconds.
                wrap = 1 << 55
                for profile in ((65537, 1 << 32, 1 << 32, [0, 0, 0]),
                                (65538, -1, 1 << 32, [0, 1, 0, 1, 0]),
                                (1, wrap, 30, [0, 1, 2]),
                                (1, wrap - 1, 30, [0, 1, 2]),
                                (1, wrap + 6, wrap - 3, [0, 0, 0])):
                    verify_pool(client, original, endpoints, *profile)
                for profile in ((6, -3, 5), (6, 1, 10), (6, -60, 5),
                                (wrap + 6, wrap - 3, 5), (wrap - 1, 8, 10)):
                    verify(client, original, endpoints, *profile)


if __name__ == "__main__":
    main()
