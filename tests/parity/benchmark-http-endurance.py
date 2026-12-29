#!/usr/bin/env python3
"""Keep one HTTP client alive across repeated origin churn and real idle expiry (Linux)."""

import argparse
from contextlib import ExitStack
import hashlib
import http.client
from pathlib import Path
import runpy
import select
import signal
import socket
import time


cases = Path(__file__).resolve().parent
endurance = runpy.run_path(str(cases / "benchmark-endurance.py"))
forward = runpy.run_path(str(cases / "http-forwarding-parity.py"))
bench, work = endurance["bench"], endurance["work"]
ORIGINS = 192
LIMIT = 100
WINDOW = 200


def exchange(client, reader, listener, route, peers, known=None):
    target = f"{work['IP']}:{listener.getsockname()[1]}"
    message = forward["message"](target, route)
    started = time.perf_counter_ns()
    client.sendall(message)
    peer = known if known is not None else peers.enter_context(listener.accept()[0])
    peer.settimeout(4)
    with peer.makefile("rb") as incoming:
        assert incoming.readline() == f"GET {route} HTTP/1.1\r\n".encode()
        assert http.client.parse_headers(incoming)["Host"] == target
    body = route.encode()
    sent = time.monotonic()
    peer.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    assert forward["response"](reader)[::2] == (200, body)
    return peer, sent, time.perf_counter_ns() - started


def cycle(folder, process, counter, client, reader, origins, state, boot):
    index = state["windows"] + 1
    begin = state["start_monotonic_s"] + (index - 1) * WINDOW
    live = {}
    latencies = []
    expiries = []
    # Promote origin 0 immediately before exceeding the global idle limit.
    retained = {0, *range(ORIGINS - LIMIT + 1, ORIGINS)}
    max_lag = 0.0

    def collect(offset):
        nonlocal max_lag
        deadline = begin + offset
        while (remaining := deadline - time.monotonic()) > 0:
            ready, _, _ = select.select(list(live), [], [], remaining)
            for peer in ready:
                assert peer.recv(1) == b"", "unexpected data after the request"
                origin, sent = live.pop(peer)
                if origin in retained:
                    age = time.monotonic() - sent
                    assert 89 <= age < 93, (origin, age)
                    expiries.append(age)
                peer.close()
        lag = time.monotonic() - deadline
        assert lag < 0.5, (index, offset, lag)
        max_lag = max(max_lag, lag)

    with ExitStack() as peers:
        for i, listener in enumerate(origins):
            collect(i * 0.04)
            peer, sent, ns = exchange(client, reader, listener, f"/{index}/{i}", peers)
            live[peer] = i, sent
            if i == 0:
                first = peer
            latencies.append(ns)
            if i == LIMIT - 1:
                peer, sent, ns = exchange(client, reader, origins[0], f"/{index}/reuse", peers, first)
                live[peer] = 0, sent
                latencies.append(ns)
        state["exchanges"] += len(latencies)
        # Keep disk I/O off the boundary. Recheck the drained process at the
        # actual deadline instead of extending the window by the sync time.
        for offset, stage in ((9, "loaded"), (87, "before_expiry"), (100, "expired"), (197, "drained")):
            collect(offset)
            expected = retained if offset < 90 else set()
            assert {origin for origin, _ in live.values()} == expected, (index, stage)
            row = endurance["sample"](process, counter)
            assert row["socket_fds"] == state["idle"]["socket_fds"] + 1 + len(expected), row
            elapsed = time.monotonic() - state["start_monotonic_s"]
            suspended = max(0, time.clock_gettime(time.CLOCK_BOOTTIME) - boot - elapsed)
            assert suspended < 1, suspended
            row.update(window=index, stage=stage, utc=endurance["utc"](), pid=process.pid,
                       elapsed_s=elapsed, suspended_s=suspended, exchanges=state["exchanges"],
                       max_lag_s=max_lag, origins=len(live))
            if stage == "loaded" and not counter:
                row.update(endurance["latency"](latencies))
            if not expected:
                assert len(expiries) == LIMIT
                row.update(min_idle_s=min(expiries), max_idle_s=max(expiries))
            before = time.monotonic()
            endurance["append"](folder / "windows.jsonl", row)
            state.update(current=row, max_append_s=max(state["max_append_s"], time.monotonic() - before))
            endurance["persist"](folder / "status.json", state)
        collect(WINDOW)
        assert endurance["sample"](process, counter)["socket_fds"] == state["idle"]["socket_fds"] + 1
        state["windows"] = index


def run(args, state):
    with ExitStack() as stack:
        home = args.output / "home"
        home.mkdir()
        counter = None
        if args.allocations:
            library = bench["probe"]["build"](args.output)
            counter = stack.enter_context(bench["probe"]["measure"](library))
        load = work["Workload"](stack, home / "config.yaml", False)
        process, _ = stack.enter_context(bench["daemon"](args.build.resolve(), home, ["-f", load.path],
                                                         env=counter.env if counter else None))
        load.verify_sockets(process, wait=True)
        state.update(pid=process.pid, idle=endurance["sample"](process, counter))
        origins = [stack.enter_context(socket.create_server((work["IP"], 0))) for _ in range(ORIGINS)]
        for listener in origins:
            listener.settimeout(4)
        with socket.create_connection((work["IP"], load.mixed), 4, source_address=(work["SOURCE"], 0)) as client, \
                client.makefile("rb") as reader:
            state.update(status="running", started_utc=endurance["utc"](), start_monotonic_s=time.monotonic())
            boot = time.clock_gettime(time.CLOCK_BOOTTIME)
            endurance["persist"](args.output / "status.json", state)
            for _ in range(args.cycles):
                cycle(args.output, process, counter, client, reader, origins, state, boot)
            elapsed = time.monotonic() - state["start_monotonic_s"]
            assert elapsed >= args.cycles * WINDOW
            assert time.clock_gettime(time.CLOCK_BOOTTIME) - boot - elapsed < 1
            state["elapsed_s"] = elapsed
        load.verify_sockets(process, wait=True)
        state["drained"] = endurance["sample"](process, counter)
        assert state["drained"]["socket_fds"] == state["idle"]["socket_fds"]
        assert state["exchanges"] == args.cycles * (ORIGINS + 1)
    state["exit_code"] = process.returncode
    if process.returncode not in (0, -signal.SIGTERM):
        raise RuntimeError(f"unexpected shutdown: {process.returncode}")
    state["status"] = "complete"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path("target/release/mahoro"))
    parser.add_argument("--output", type=Path, required=True, help="new run directory; never reused")
    parser.add_argument("--cycles", type=int, default=432, help="200-second windows, default 24 hours")
    parser.add_argument("--allocations", action="store_true", help="measure live glibc allocations instead of latency")
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        parser.error("requires assertions and a private network namespace with only loopback")
    if args.cycles < 1:
        parser.error("need a positive cycle count")
    with args.build.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    state = {"status": "starting", "sha256": digest, "window_s": WINDOW, "planned_windows": args.cycles,
             "windows": 0, "exchanges": 0, "allocations": args.allocations, "max_append_s": 0}
    signal.signal(signal.SIGTERM, endurance["interrupt"])
    try:
        run(args, state)
    except BaseException as error:
        state.update(status="failed", error=repr(error))
        raise
    finally:
        state["ended_utc"] = endurance["utc"]()
        endurance["persist"](args.output / "status.json", state)
    print(state["windows"], "windows,", state["exchanges"], "verified HTTP exchanges")


if __name__ == "__main__":
    main()
