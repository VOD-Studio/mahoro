#!/usr/bin/env python3
"""Check UDP carrier scheduling and live Mieru sessions across two key periods."""

from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import tempfile
import time

packet = runpy.run_path(str(Path(__file__).with_name("mieru-packet-parity.py")))
shared = packet["shared"]
daemon, free_ports, serving, reload, socks_tcp, roundtrip, proxy, tracked = (
    shared[name] for name in ("daemon", "free_ports", "serving", "reload", "socks_tcp", "roundtrip", "proxy", "tracked")
)
LOCAL, OUTBOUND, USER = (shared[name] for name in ("LOCAL", "OUTBOUND", "USER"))


def open_stream(stack, server_ctl, mixed, echo, expected):
    stream = stack.enter_context(socks_tcp(mixed, LOCAL, echo))
    roundtrip(stream, f"packet session {expected}".encode())
    connections = tracked(
        server_ctl, time.monotonic() + 5,
        lambda row: (row["metadata"]["inboundUser"] == USER
                     and row["metadata"]["destinationPort"] == str(echo)), expected,
    )
    return stream, {row["id"]: row["metadata"]["sourcePort"] for row in connections}


def main():
    binaries = shared["parse_binaries"](__doc__)
    vision = shared["vision"]
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-expiration-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        sessions = []
        for server_name, server in binaries.items():
            pair = packet["ports"]()
            server_ctl, server_mixed = free_ports(2)
            config = packet["backend"](server_mixed, pair)
            stack.enter_context(daemon(server, json.dumps(config), server_ctl, server_mixed, env=env))
            reload(server_ctl, config)
            for client_name, client in binaries.items():
                if "go" not in (server_name, client_name):
                    continue
                ctl, mixed = free_ports(2)
                echo = stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])))
                outbound = proxy(pair[0]) | {"transport": "UDP", "multiplexing": "MULTIPLEXING_HIGH"}
                frontend = packet["COMMON"] | {
                    "mixed-port": mixed, "proxies": [outbound], "rules": [f"MATCH,{OUTBOUND}"],
                }
                stack.enter_context(daemon(client, json.dumps(frontend), ctl, mixed, env=env))
                reload(ctl, frontend)
                first, rows = open_stream(stack, server_ctl, mixed, echo, 1)
                (session, old_port), = rows.items()
                sessions.append((f"{client_name} -> {server_name}", first, server_ctl, mixed, echo, session, old_port))
        # The pinned scheduler stops adding sessions after half a two-minute
        # key period. Keep the original socket busy to prevent port recycling.
        start = time.monotonic()
        time.sleep(63)
        for name, stream, ctl, mixed, echo, session, port in sessions:
            roundtrip(stream, b"survives scheduling deadline")
            for count in range(2, 7):
                _, rows = open_stream(stack, ctl, mixed, echo, count)
                assert rows.pop(session) == port and port not in rows.values(), (name, rows, port)
            print(f"{name}: five new streams avoided the expired carrier", flush=True)
        # After two full key periods the original key falls outside the
        # neighboring-epoch candidates for a fresh authentication.
        time.sleep(max(0, start + 245 - time.monotonic()))
        for name, stream, *_ in sessions:
            roundtrip(stream, b"existing session retains the original key")
            print(f"{name}: original packet session active after two key periods", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


if __name__ == "__main__":
    main()
