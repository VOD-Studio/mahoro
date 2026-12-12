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


def verify(client, original, endpoints, ttl, expected):
    echo, health = endpoints
    options = named["AES_GCM_OPTIONS"] | {"autoexpire": 6, "scavengettl": ttl}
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
    print(f"{Path(client).name} scavengettl={ttl}: EOF at {elapsed:.3f}s, "
          "replacement used a distinct Kcptun carrier", flush=True)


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
                for ttl, expected in ((-3, 5), (1, 10)):
                    verify(str(candidate.resolve()), original, endpoints, ttl, expected)


if __name__ == "__main__":
    main()
