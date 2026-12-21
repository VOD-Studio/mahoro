#!/usr/bin/env python3
"""Compare TCP relays on Linux; profile fresh processes separately from timed runs."""

import argparse
from contextlib import ExitStack, contextmanager, nullcontext
import errno
import fcntl
import json
import os
from pathlib import Path
from random import Random
import runpy
import select
import signal
import socket
import statistics
import struct
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
harness = runpy.run_path(str(CASES / "benchmark-resources.py"))
alloc = runpy.run_path(str(CASES / "benchmark-allocations.py"))
bench, proxy = harness["bench"], harness["proxy"]
controller = proxy["controller"]
read = controller["read_exact"]
IP = harness["IP"]
ROUTES = ("DIRECT", "VLESS", "SS", "VMess")
DIRECTIONS = ("upload", "download")
# Fixed settings, no padding: SS 2-byte length + two tags; VMess masked
# 2-byte length + one tag. The handshake and ACK are outside the barriers.
OVERHEAD = {"SS": 34, "VMess": 18}
# 16349: SS vectored payload; 16368: VMess AEAD; 16383: SS AEAD.
SIZES = (1, 19, 127, 16348, 16349, 16350, 16367, 16368, 16369, 16382, 16383, 16384, 65537, 131101)
OPERATIONS = ("read", "readv", "write", "writev", "splice_in", "splice_out", "memcpy", "epoll_wait")
FIELDS = ("calls", "bytes", "short", "blocked", "errors", "lt_256", "ge_32768", "not_writable")
PIPE_BUCKETS = ("le_8", "gt_8_le_64", "gt_64_le_128", "gt_128")
LAYOUT = struct.Struct(f"={len(OPERATIONS) * len(FIELDS) + len(PIPE_BUCKETS)}Q")


class Profiler:
    def __init__(self, counter, stream, library):
        self.counter = counter
        stream.truncate(8 + LAYOUT.size)
        self.fd = stream.fileno()
        self.env = {**counter.env, "MAHORO_STREAM_COUNTERS": stream.name,
                    "LD_PRELOAD": f"{library}:{counter.env['LD_PRELOAD']}"}

    def pressure(self, active):
        os.pwrite(self.fd, struct.pack("=Q", active), 0)

    def snapshot(self):
        return self.counter.snapshot(), LAYOUT.unpack(os.pread(self.fd, LAYOUT.size, 8))

    def delta(self, start):
        end, values = self.snapshot()
        allocations = {k: end[k] - start[0][k] for k in ("allocations", "requested_bytes", "frees")}
        diff = iter(v - u for v, u in zip(values, start[1], strict=True))
        io = {op: {field: next(diff) for field in FIELDS} for op in OPERATIONS}
        events = io.pop("epoll_wait")
        pipe_bytes = dict(zip(PIPE_BUCKETS, diff, strict=True))
        assert sum(pipe_bytes.values()) == io["splice_in"]["bytes"], "inconsistent splice counters"
        return {**allocations, "io": io, "epoll_waits": events["calls"], "ready_events": events["bytes"],
                "bytes_by_pipe_capacity_kib": pipe_bytes}


@contextmanager
def instrument(libraries):
    io, malloc = libraries
    with alloc["measure"](malloc) as counter, tempfile.NamedTemporaryFile() as stream:
        yield Profiler(counter, stream, io)


@contextmanager
def checked(daemon, name, exits):
    with daemon as (_, proc):
        yield proc
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited early: {proc.returncode}")
    exits.append({"name": name, "returncode": proc.returncode})
    if proc.returncode not in (0, -signal.SIGTERM):
        raise RuntimeError(f"{name} teardown: {proc.returncode}")


@contextmanager
def endpoints(mixed, direction, count=1):
    """Prime every path, including the return protocol header, before timing."""
    with ExitStack() as stack:
        listener = stack.enter_context(socket.create_server((IP, 0)))
        listener.settimeout(5)
        target = listener.getsockname()
        pairs = []
        for i in range(count):
            # As in loopback-load: bind the source separately from the target.
            client = stack.enter_context(socket.create_connection(
                (IP, mixed) if mixed else target, 5, source_address=("127.0.0.2", 0)))
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if mixed:
                client.sendall(b"\x05\x01\x00")
                assert read(client, 2) == b"\x05\x00"
                client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(IP) + struct.pack("!H", target[1]))
                assert read(client, 4) == b"\x05\x00\x00\x01"
                read(client, 6)
            prefix = bytes([i + 1])
            client.sendall(prefix)
            server = stack.enter_context(listener.accept()[0])
            server.settimeout(5)
            server.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            assert read(server, 1) == prefix
            server.sendall(b"!")
            assert read(client, 1) == b"!"
            pairs.append((client, server) if direction == "upload" else (server, client))
        yield pairs


def interactive(mixed, direction):
    random = Random(59)
    latencies = []
    with endpoints(mixed, direction) as ((sender, receiver),):
        for size in SIZES:
            data = random.randbytes(size)
            start = time.perf_counter_ns()
            sender.sendall(data)
            assert read(receiver, size) == data, f"{direction} interactive {size} bytes"
            receiver.sendall(b"!")  # require delivery before the next write
            assert read(sender, 1) == b"!"
            latencies.append((time.perf_counter_ns() - start) / 1000)
        tail = random.randbytes(65539)
        sender.sendall(tail)
        sender.shutdown(socket.SHUT_WR)
        assert read(receiver, len(tail)) == tail, "lost data on shutdown"
        assert receiver.recv(1) == b"", "trailing bytes after shutdown"
        receiver.sendall(b"after-fin")
        assert read(sender, 9) == b"after-fin", "lost reply after half-close"
        receiver.shutdown(socket.SHUT_WR)
        assert sender.recv(1) == b"", "trailing bytes on reverse shutdown"
    with endpoints(mixed, direction) as ((sender, receiver),):
        sender.sendall(random.randbytes(32768))
        assert len(read(receiver, 1)) == 1
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        start = time.perf_counter_ns()
        receiver.close()
        try:
            assert sender.recv(1) == b"", "unexpected data after cancellation"
        except ConnectionResetError:
            pass
        cancel_us = (time.perf_counter_ns() - start) / 1000
    return {"rtt_us": latencies, "after_fin_reply": True, "cancel_us": cancel_us}


def cpu(proc):
    # Linux MAKE_PROCESS_CPUCLOCK(pid, CPUCLOCK_SCHED). Unlike /proc/pid/stat,
    # small samples aren't rounded down to whole ticks. Includes all threads.
    return time.clock_gettime_ns((~proc.pid << 3) | 2)


def barrier(child, expected):
    if not select.select([child.stdout], [], [], 25)[0] or child.stdout.readline().strip() != expected:
        raise RuntimeError(f"load generator failed before {expected.decode()}")


def pipe_probe():
    # The Linux pipe page limit is per UID, not per benchmark process. Sample
    # outside both timers, without changing any relay fd or host sysctl.
    r, w = os.pipe()
    try:
        default = fcntl.fcntl(w, fcntl.F_GETPIPE_SZ)
        try:
            resized = fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 128 * 1024)
        except OSError as exc:
            resized = errno.errorcode[exc.errno]
        return {"default_bytes": default, "resize_128k": resized}
    finally:
        os.close(r)
        os.close(w)


def transfer(load, mixed, direction, workers, mib, proc, relay, route=None, profiler=None, slow=False):
    with endpoints(mixed, direction, workers) as pairs:
        fds = [s.fileno() for pair in pairs for s in pair]
        if slow:
            pairs[0][1].setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        cmd = [load, "-mib", str(mib), *(["-slow"] if slow else []), *map(str, fds)]
        with subprocess.Popen(cmd, pass_fds=fds, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            try:
                barrier(child, b"ready")
                cpus = {"load": child}
                if relay:
                    cpus["relay"] = relay
                memory = {}
                capacity = pipe_probe() if route in ("DIRECT", "VLESS") else None
                if proc:
                    cpus["daemon"] = proc
                    harness["memory"](proc, "ready", memory)
                if slow:
                    profiler.pressure(True)
                before = profiler.snapshot() if profiler else {k: cpu(p) for k, p in cpus.items()}
                # On uploads the daemon writes to Mihomo, not necessarily to
                # the slow endpoint. Stop only our private, primed relay so
                # its autotuned buffers cannot hide receiver backpressure.
                pause = slow and direction == "upload" and route != "DIRECT"
                try:
                    if pause:
                        relay.send_signal(signal.SIGSTOP)
                        os.waitid(os.P_PID, relay.pid, os.WSTOPPED)
                    child.stdin.write(b"!")
                    child.stdin.flush()
                    if pause:
                        time.sleep(0.03)
                finally:
                    if pause:
                        relay.send_signal(signal.SIGCONT)
                if slow and not select.select([child.stdout], [], [], 5)[0]:
                    raise RuntimeError(f"{route} {direction} stalled: {profiler.delta(before)}")
                barrier(child, b"done")
                if profiler:
                    stats = profiler.delta(before)
                    if slow:
                        profiler.pressure(False)
                else:
                    stats = {f"{k}_cpu_ms_per_gib": (cpu(p) - before[k]) / 1e6 * 1024 / (mib * workers)
                             for k, p in cpus.items()}
                    if proc:
                        harness["memory"](proc, "loaded", memory)
                out, _ = child.communicate(b"!", timeout=5)
                if child.returncode:
                    raise RuntimeError(f"load generator exited {child.returncode}")
            finally:
                if child.poll() is None:
                    child.kill()
        streams = json.loads(out)
        assert len(streams) == workers and all(s["bytes"] == mib << 20 for s in streams)
        # Explicit marker catches over-delivery, and forces pending app data to
        # drain in both directions. It is excluded from profile wire byte counts.
        for sender, receiver in pairs:
            sender.sendall(b"end!")
            assert read(receiver, 4) == b"end!"
            receiver.sendall(b"ok")
            assert read(sender, 2) == b"ok"
            sender.shutdown(socket.SHUT_WR)
            assert receiver.recv(1) == b"", "trailing bytes after transfer"
    n = workers * mib << 20
    if profiler:
        writes = [stats["io"][op] for op in ("splice_out", "write", "writev")]
        sent = sum(op["bytes"] for op in writes)
        received = sum(stats["io"][op]["bytes"] for op in ("splice_in", "read", "readv"))
        wire, plain = (sent, received) if direction == "upload" else (received, sent)
        assert plain == n, f"{route} {direction} intercepted {plain}/{n} plaintext bytes"
        if route in OVERHEAD:
            records, remainder = divmod(wire - n, OVERHEAD[route])
            assert records > 0 and not remainder, f"{route} {direction} unexpected overhead: {wire - n}"
            stats.update(records=records, allocations_per_record=stats["allocations"] / records)
        else:
            assert wire == n, f"{route} {direction} intercepted {wire}/{n} wire bytes"
        if slow:
            assert sum(op["short"] for op in writes), "no short writes observed"
            assert any(op["blocked"] or op["not_writable"] for op in writes), f"no output stall: {writes}"
        return {"bytes": n, "crc32c": [s["crc32c"] for s in streams], "pipe_probe": capacity, **stats}
    rates = [mib * 1e9 / s["elapsed_ns"] for s in streams]
    return {"bytes": n, "MiB_s": min(rates) * workers, "streams": streams,
            "jain": sum(rates) ** 2 / (workers * sum(r * r for r in rates)),
            "slowest_MiB_s": min(rates), "pipe_probe": capacity, **stats, **memory}


def select_route(ctl, route):
    harness["put"](ctl, "/proxies/Route", {"name": route})
    status, _, selected = harness["request"](ctl, "GET", "/proxies/Route")
    if status != 200 or selected["now"] != route:
        raise RuntimeError(f"{route} not selected: {selected}")


def measure(binary, name, nodes, relay, load, args, report, index, libraries=None):
    ctl, mixed = harness["free_ports"](2)
    config = {"mode": "rule", "log-level": "silent", "mixed-port": mixed, "ipv6": True,
              "proxies": nodes, "proxy-groups": [{"name": "Route", "type": "select",
              "proxies": ["DIRECT", *(node["name"] for node in nodes)]}], "rules": harness["RULES"]}
    concord = name == "concord"
    with instrument(libraries) if libraries else nullcontext() as profiler:
        if profiler:
            if concord:
                config.update({"external-controller": f"{IP}:{ctl}", "secret": controller["SECRET"]})
            daemon = harness["daemon"](binary, json.dumps(config), ctl, mixed, with_process=True,
                                       command=bench["concord_command"] if concord else None, env=profiler.env)
        else:
            daemon = bench["client_daemon"](controller, binary, config, ctl, mixed, concord=concord)
        with checked(daemon, name, report["exits"]) as proc:
            for route in args.routes:
                select_route(ctl, route)
                # Preserve benchmark-resources.py order: both single-stream
                # cases before wide concurrency changes the idle pipe pool.
                case = {"name": name, "round": index, "route": route}
                for workers in (1, 64 if route == "DIRECT" else 16):
                    mib = (64 if workers == 1 else 16) // (8 if args.quick else 1)
                    for direction in DIRECTIONS:
                        sample = {**case, "direction": direction, "workers": workers}
                        if workers == 1 and not profiler:
                            report["checks"].append(sample | interactive(mixed, direction))
                        row = transfer(load, mixed, direction, workers, mib, proc, relay, route, profiler)
                        report["profiles" if profiler else "samples"].append(sample | row)
            if profiler:
                for route in args.routes:
                    select_route(ctl, route)
                    for direction in DIRECTIONS:
                        slow = transfer(load, mixed, direction, 1, 2, proc, relay, route, profiler, slow=True)
                        report["pressure"].append({"name": name, "route": route, "direction": direction, **slow})
            elif args.resource_check and index == args.rounds - 1:
                # Replay the original generator as a separate control. It checks
                # transfer sizes and ACKs, not contents, so never pool the rates.
                for route in args.routes:
                    select_route(ctl, route)
                    for workers in (1, 64 if route == "DIRECT" else 16):
                        for direction in DIRECTIONS:
                            result = harness["workload"](load.with_name("original-load"), direction, mixed,
                                                         workers, 64 if workers == 1 else 16, args.quick)
                            report["resource_checks"].append({"name": name, "route": route, "workers": workers,
                                                              "direction": direction, **result})


def investigate(args, binaries, report):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        load = Path(tmp, "load")
        subprocess.run(["go", "build", "-o", load, CASES.parent / "fixtures/stream-load.go"], check=True)
        if args.resource_check:
            subprocess.run(["go", "build", "-o", load.with_name("original-load"),
                            CASES.parent / "fixtures/loopback-load/main.go"], check=True)
        libraries = None
        if not args.no_profile:
            library = Path(tmp, "io.so")
            subprocess.run(["cc", "-std=gnu11", "-O2", "-shared", "-fPIC", "-fno-builtin", "-o",
                            library, Path(__file__).with_suffix(".c")], check=True)
            libraries = (library, alloc["build"](tmp))
        ctl, mixed, *ports = harness["free_ports"](8)
        nodes, listeners = harness["relay_config"](ports)
        nodes = [node for node in nodes if node["name"] in args.routes]
        listeners = [listener for listener in listeners if listener["name"] in args.routes]
        config = {"mixed-port": mixed, "mode": "direct", "log-level": "silent", "listeners": listeners}

        def start_peer():
            daemon = harness["daemon"](binaries["mihomo"], json.dumps(config), ctl, mixed, with_process=True)
            return checked(daemon, "mihomo", report["exits"])

        # A shared Go relay can retain large splice pipes in its pool across
        # kernels. Default to identical fresh peers on the same addresses.
        shared = stack.enter_context(start_peer()) if args.shared_peer else None

        def run(name, index, probes=None):
            with nullcontext(shared) if shared else start_peer() as relay:
                measure(binaries[name], name, nodes, relay, load, args, report, index, probes)
        order = [name for name in binaries if name != "mihomo"]
        for index in range(args.rounds):
            # Both raw socket endpoints run in the same fixture. The loopback
            # control includes exactly the same CRC and byte verification cost.
            for workers in sorted({1, *(64 if r == "DIRECT" else 16 for r in args.routes)}):
                mib = (64 if workers == 1 else 16) // (8 if args.quick else 1)
                row = transfer(load, 0, "upload", workers, mib, None, None)
                report["fixture"].append({"round": index, "workers": workers, **row})
            for name in order:
                run(name, index)
                print(f"timing {index + 1}: {name}", flush=True)
            order = order[1:] + order[:1]
        if libraries:
            for name in order:
                run(name, 0, libraries)
                print(f"profile: {name}", flush=True)


def summarize(report, reference):
    by_case = {}
    for row in report["samples"]:
        key = f"{row['route']}_{row['workers']}_{row['direction']}"
        by_case.setdefault(key, {}).setdefault(row["name"], []).append(row)
    for key, roles in by_case.items():
        result = report["metrics"][key] = {}
        for name, rows in roles.items():
            summary = result[name] = {"bytes_per_round": rows[0]["bytes"]}
            for metric in ("MiB_s", "daemon_cpu_ms_per_gib", "relay_cpu_ms_per_gib", "load_cpu_ms_per_gib",
                           "loaded_rss_kib", "loaded_private_dirty_kib", "slowest_MiB_s", "jain"):
                values = [r[metric] for r in rows]
                median = statistics.median(values)
                summary[metric] = {"median": median, "min": min(values), "max": max(values),
                                   "mad": statistics.median(abs(v - median) for v in values)}
                if name != reference:
                    paired = [(r[metric] / b[metric] - 1) * 100 for r, b in zip(rows, roles[reference], strict=True)
                              if b[metric]]
                    if paired:
                        summary[metric]["paired_median_pct"] = statistics.median(paired)
        print(key, *(f"{name}={row['MiB_s']['median']:.1f} MiB/s" for name, row in result.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default="target/release/mahoro")
    parser.add_argument("--build-rev", required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-rev")
    parser.add_argument("--concord", type=Path)
    parser.add_argument("--concord-rev")
    parser.add_argument("--rounds", type=int)
    parser.add_argument("--quick", action="store_true", help="1/8 payload; smoke evidence only")
    parser.add_argument("--routes", nargs="+", choices=ROUTES, default=ROUTES)
    parser.add_argument("--no-profile", action="store_true", help="skip separate glibc and pressure pass")
    parser.add_argument("--resource-check", action="store_true", help="also run the original TCP loads once")
    parser.add_argument("--shared-peer", action="store_true", help="retain the same Mihomo process across kernels")
    parser.add_argument("--json-out", type=Path, required=True)
    args = parser.parse_args()
    if not args.baseline and not args.concord:
        parser.error("supply --baseline and/or --concord with revision labels")
    if args.rounds is None:
        args.rounds = 1 if args.quick else 6
    if not __debug__ or args.rounds < 1 or len(set(args.routes)) != len(args.routes):
        parser.error("require assertions, positive rounds and distinct routes")
    binaries = {"mihomo": args.original.resolve()}
    for name in ("baseline", "build", "concord"):
        binary = getattr(args, name)
        if bool(binary) != bool(getattr(args, name + "_rev")):
            parser.error(f"--{name} and --{name}-rev must be supplied together")
        if binary:
            binaries[name] = binary.resolve()
    for path in binaries.values():
        with path.open("rb") as f:
            os.fsync(f.fileno())
    reference = "baseline" if args.baseline else "concord"
    report = harness["report"]["metadata"](binaries, args, {})
    report.pop("limits_pct", None)
    build_info = subprocess.check_output(["go", "version", "-m", binaries["mihomo"]], text=True)
    report["mihomo_vcs"] = dict(line.split()[-1].split("=", 1) for line in build_info.splitlines()
                                if line.strip().startswith("build\tvcs."))
    report.update(baseline_rev=args.baseline_rev, reference=reference, cpu_affinity=sorted(os.sched_getaffinity(0)),
                  transport="SOCKS5 TCP; DIRECT to IPv4 or IPv6 loopback Mihomo to IPv4; no TLS or mux",
                  routes={r: {"SS": "aes-256-gcm", "VMess": "aes-128-gcm, alterId=0"}.get(r, "none")
                          for r in args.routes}, interactive_bytes=SIZES, fixture=[], checks=[], samples=[],
                  profiles=[], pressure=[], exits=[], resource_checks=[], shared_peer=args.shared_peer,
                  pipe_limits={key: int(Path("/proc/sys/fs", key).read_text()) for key in
                               ("pipe-user-pages-soft", "pipe-user-pages-hard", "pipe-max-size")})
    args.json_out.parent.mkdir(exist_ok=True, parents=True)
    try:
        investigate(args, binaries, report)
        summarize(report, reference)
        report["status"] = "smoke" if args.quick else "compared"
    finally:
        harness["publish"](args.json_out, report)


if __name__ == "__main__":
    main()
