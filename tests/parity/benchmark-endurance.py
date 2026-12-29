#!/usr/bin/env python3
"""Paced, single-process Mahoro endurance run in an isolated Linux loopback namespace.

One two-minute window keeps the same mixed flows active, half-closes a new TCP
connection, and observes natural expiry of a separate UDP association. Reuse the
same UDP client port in the next window. Never restart or resume a failed run.
"""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import runpy
import signal
import socket
import statistics
import time


bench = runpy.run_path(str(Path(__file__).with_name("benchmark-connection-memory.py")))
work = bench["work"]
WINDOW = 120
IDLE = work["UDP_IDLE"]


def utc():
    return datetime.now(timezone.utc).isoformat()


def persist(path, data):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as out:
        json.dump(data, out, allow_nan=False, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    temporary.replace(path)


def append(path, data):
    with path.open("a") as out:
        out.write(json.dumps(data, allow_nan=False) + "\n")
        out.flush()
        os.fsync(out.fileno())


def sample(process, counter):
    if process.poll() is not None:
        raise RuntimeError(f"daemon exited unexpectedly: {process.returncode}")
    result = bench["sample"](process.pid, counter)
    result["threads"] = sum(1 for _ in Path(f"/proc/{process.pid}/task").iterdir())
    return result


def latency(times):
    times.sort()
    return {f"p{p}_us": times[math.ceil(len(times) * p / 100) - 1] / 1000 for p in (50, 95, 99)}


def summarize(rows):
    # Compare like-for-like points: only persistent flows, never the expiring pair.
    metrics = ("rss_bytes", "anonymous_bytes", "live_usable_bytes", "live_blocks", "threads",
               "fds", "socket_fds", "pipe_fds", "tcp_p50_us", "tcp_p95_us", "udp_p50_us", "udp_p95_us")
    size = max(1, len(rows) // 4)
    return {key: {"first_median": statistics.median(r[key] for r in rows[:size]),
                  "last_median": statistics.median(r[key] for r in rows[-size:]),
                  "min": min(r[key] for r in rows), "max": max(r[key] for r in rows)}
            for key in metrics if key in rows[0]}


def close_tcp(load, key, process):
    flow = load.flows[key]
    flow.client.shutdown(socket.SHUT_WR)
    assert flow.upstream.recv(1) == b""
    flow.upstream.shutdown(socket.SHUT_WR)
    assert flow.client.recv(1) == b""
    load.flows.pop(key).close()
    load.verify_sockets(process, wait=True)


def scheduled_ticks(start, row):
    # Use one clock for the entire run. Resetting it per window hides stalls
    # in the socket scan, journal fsync and the next pair's setup.
    begin = start + (row["window"] - 1) * WINDOW
    row.update(missed_ticks=0, max_tick_lag_s=0.0)
    tick = 0
    while tick < WINDOW:
        due = begin + tick
        time.sleep(max(0, due - time.monotonic()))
        lag = max(0, time.monotonic() - due)
        row["max_tick_lag_s"] = max(row["max_tick_lag_s"], lag)
        missed = min(int(lag), WINDOW - tick)
        row["missed_ticks"] += missed
        tick += missed
        if tick == WINDOW:
            break
        yield tick
        tick += 1
    time.sleep(max(0, begin + WINDOW - time.monotonic()))


def run_window(load, process, counter, held, idle_socket, previous_id, reload_due, state, status):
    tcp = load.open("tcp")
    udp = "udp", idle_socket.getsockname()[1]
    probe = load.flows[udp] = work["Flow"](idle_socket, None)
    load.exchange(probe)
    load.snapshot()
    assert probe.identifier and probe.identifier != previous_id, "expired UDP tracker was reused"
    load.verify_sockets(process)
    times = {"tcp": [], "udp": []}
    row = {"window": state["windows"] + 1}
    next_heartbeat = 30
    for next_tick in scheduled_ticks(state["start_monotonic_s"], row):
        for kind, flow in held:
            if counter:
                load.exchange(flow)
            else:
                start = time.perf_counter_ns()
                load.exchange(flow)
                times[kind].append(time.perf_counter_ns() - start)
        age = time.monotonic() - probe.activity
        if tcp in load.flows and age >= 30:
            close_tcp(load, tcp, process)
        if "udp_present_s" not in row and age >= IDLE - 4:
            if age >= IDLE:
                raise RuntimeError("missed the pre-expiry UDP observation")
            load.verify_sockets(process)
            load.snapshot()
            row["udp_present_s"] = age
        if udp in load.flows and age >= IDLE:
            del load.flows[udp]
            load.verify_sockets(process, wait=True)
            load.snapshot()
            row["udp_gone_s"] = time.monotonic() - probe.activity
            assert row["udp_gone_s"] <= IDLE + 5, row
            state["expirations"] += 1
        if reload_due and next_tick >= 90 and "reload_ms" not in row:
            start = time.monotonic()
            load.reload(process)
            load.refresh()
            load.snapshot()
            row["reload_ms"] = (time.monotonic() - start) * 1000
            state["reloads"] += 1
        if next_tick >= next_heartbeat:
            state.update(heartbeat_utc=utc(), exchanges=load.exchanges,
                         progress_s=time.monotonic() - state["start_monotonic_s"],
                         current=sample(process, counter))
            persist(status, state)
            next_heartbeat += 30
    assert "udp_present_s" in row and "udp_gone_s" in row and tcp not in load.flows, row
    assert ("reload_ms" in row) == reload_due, row
    load.snapshot()
    counts = load.verify_sockets(process)
    assert counts["tcp"] == counts["udp"] == len(held) // 2, counts
    if not counter:
        for kind, values in times.items():
            row.update({f"{kind}_{key}": value for key, value in latency(values).items()})
    row.update(sample(process, counter))
    return row, probe.identifier


def run(args, state, status):
    with ExitStack() as stack:
        home = args.output / "home"
        home.mkdir()
        counter = None
        if args.allocations:
            library = bench["probe"]["build"](args.output)
            counter = stack.enter_context(bench["probe"]["measure"](library))
        load = work["Workload"](stack, home / "config.yaml", False)
        # Keep the listener count constant but replace the extra port on SIGHUP.
        load.http = True
        load.configure()
        process, _ = stack.enter_context(bench["daemon"](args.build.resolve(), home, ["-f", load.path],
                                                         env=counter.env if counter else None))
        state["pid"] = process.pid
        load.verify_sockets(process, wait=True)
        state["idle"] = sample(process, counter)
        for i in range(args.flows):
            flow = load.flows[load.open("udp" if i % 2 else "tcp")]
            if flow.upstream:
                for sock in (flow.client, flow.upstream):
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        held = tuple((kind, flow) for (kind, _), flow in load.flows.items())
        load.snapshot()
        load.verify_sockets(process)
        idle = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        idle.bind((work["SOURCE"], 0))
        idle.settimeout(5)
        start = time.monotonic()
        boot = time.clock_gettime(time.CLOCK_BOOTTIME)
        state.update(status="running", started_utc=utc(), heartbeat_utc=utc(), start_monotonic_s=start,
                     initial=sample(process, counter), exchanges=load.exchanges)
        persist(status, state)
        rows = []
        previous_id = None
        for index in range(1, state["planned_windows"] + 1):
            reload_due = bool(args.reload_every and index % args.reload_every == 0)
            row, previous_id = run_window(load, process, counter, held, idle, previous_id, reload_due, state, status)
            elapsed = time.monotonic() - start
            suspended = max(0, time.clock_gettime(time.CLOCK_BOOTTIME) - boot - elapsed)
            row.update(utc=utc(), elapsed_s=elapsed, suspended_s=suspended, pid=process.pid,
                       exchanges=load.exchanges, socket_scan_s=load.socket_scan_ns / 1e9)
            append(args.output / "windows.jsonl", row)
            rows.append(row)
            state["missed_ticks"] += row["missed_ticks"]
            state.update(windows=index, exchanges=load.exchanges, progress_s=elapsed, suspended_s=suspended,
                         heartbeat_utc=row["utc"], current=row)
            persist(status, state)
        assert elapsed >= args.minutes * 60 and state["expirations"] == state["planned_windows"]
        state["totals"] = load.drain(process, False)
        state["remaining"] = load.verify_sockets(process)
        state["drained"] = sample(process, counter)
        assert state["drained"]["socket_fds"] == state["idle"]["socket_fds"], state["drained"]
        state["summary"] = summarize(rows)
    state["exit_code"] = process.returncode
    if process.returncode not in (0, -signal.SIGTERM):
        raise RuntimeError(f"unexpected shutdown: {process.returncode}")
    state["status"] = "gapped" if state["missed_ticks"] or state["suspended_s"] >= 1 else "complete"


def interrupt(signum, _frame):
    raise InterruptedError(f"received signal {signum}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=Path("target/release/mahoro"))
    parser.add_argument("--output", type=Path, required=True, help="new run directory; never reused")
    parser.add_argument("--minutes", type=int, default=1440, help="positive multiple of two, default 24 hours")
    parser.add_argument("--flows", type=int, default=64, help="persistent mixed flows, excluding expiry probes")
    parser.add_argument("--reload-every", type=int, default=5, help="windows per SIGHUP; 0 for a control run")
    parser.add_argument("--allocations", action="store_true", help="measure live glibc allocations instead of latency")
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {"lo"}:
        parser.error("requires assertions and a private network namespace with only loopback")
    if args.minutes < 2 or args.minutes % 2 or args.flows < 2 or args.flows % 2 or args.reload_every < 0:
        parser.error("need positive even minutes and flows and a non-negative reload interval")
    with args.build.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    status = args.output / "status.json"
    state = {"status": "starting", "host": platform.platform(), "sha256": digest, "flows": args.flows,
             "allocations": args.allocations, "window_s": WINDOW, "planned_windows": args.minutes * 60 // WINDOW,
             "reload_every": args.reload_every, "windows": 0, "expirations": 0, "reloads": 0, "missed_ticks": 0}
    persist(status, state)
    signal.signal(signal.SIGTERM, interrupt)
    try:
        run(args, state, status)
    except BaseException as error:
        state.update(status="failed", error=repr(error))
        raise
    finally:
        state["ended_utc"] = utc()
        persist(status, state)
    print(state["status"], state["windows"], "windows,", state["exchanges"], "verified exchanges", flush=True)
    if state["status"] != "complete":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
