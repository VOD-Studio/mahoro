#!/usr/bin/env python3
"""Measure Linux DIRECT TCP keepalive timers on ordinary loopback tunnels."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import queue
import re
import runpy
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import time


ctl = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
PAYLOAD = b"keepalive"
TIMER = re.compile(r"timer:\(keepalive,([^,]+),\d+\)")
TIMER_PART = re.compile(r"(\d+(?:\.\d+)?)(ms|sec|min)")
SECONDS = {"ms": 0.001, "sec": 1, "min": 60}


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(30)
        if payload := self.rfile.read(len(PAYLOAD)):
            self.server.peers.put(self.client_address)
            self.wfile.write(payload)
        while payload := self.rfile.read(len(PAYLOAD)):
            self.wfile.write(payload)


def ss_timer(source, target):
    summary = subprocess.check_output(
        ["ss", "-H4ton", "state", "established",
         f"( sport = :{source} and dport = :{target} )"],
        text=True, timeout=3,
    )
    assert len(summary.splitlines()) == 1, summary
    fields = summary.split()
    assert fields[2:4] == [f"{LOOPBACK}:{source}", f"{LOOPBACK}:{target}"], summary
    return fields[1] == "0", TIMER.search(summary)


def seconds(timer):
    parts = list(TIMER_PART.finditer(timer))
    assert "".join(part[0] for part in parts) == timer and parts, timer
    return sum(float(part[1]) * SECONDS[part[2]] for part in parts)


def matches(timer, expected):
    if timer is None or expected is None:
        return timer == expected
    # ss drops seconds from minute-only displays and fractions from longer timers.
    precision = 60 if timer.endswith("min") else 1
    return 0 <= expected - seconds(timer) <= precision + 1


def idle_timer(source, target):
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        acknowledged, timer = ss_timer(source, target)
        if acknowledged:
            return timer[1] if timer else None
        time.sleep(0.02)
    raise AssertionError(f"outbound TCP echo remained unacknowledged on {source}->{target}")


def interval_timer(source, target, initial, expected_idle):
    # After the first keepalive probe, Linux schedules the next timer at TCP_KEEPINTVL.
    # The loopback peer remains connected and acknowledges the probe normally.
    last = seconds(initial)
    deadline = time.monotonic() + expected_idle + 2
    time.sleep(max(0, last - 0.3))
    while time.monotonic() < deadline:
        _, timer = ss_timer(source, target)
        if timer:
            current = seconds(timer[1])
            if current > last + 0.2:
                return timer[1]
            last = current
        time.sleep(0.05)
    return None


def echo(stream):
    stream.sendall(PAYLOAD)
    reply = stream.recv(len(PAYLOAD), socket.MSG_WAITALL)
    assert reply == PAYLOAD, reply


def verify_case(binary, ports, case, env):
    label, settings, expected_idle, expected_interval = case
    controller, mixed = ports
    config = json.dumps({
        "mixed-port": mixed,
        "find-process-mode": "off",
        "log-level": "warning",
        "rules": ["MATCH,DIRECT"],
        **settings,
    })
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)
    server.peers = queue.SimpleQueue()
    with ctl["serving"](server) as target:
        with ctl["daemon"](binary, config, controller, mixed, env=env):
            # Wait for Go's startup ApplyConfig to finish enabling forwarding.
            status, _, response = ctl["request"](controller, "PUT", "/configs", {"payload": config})
            assert status == 204, (binary, label, status, response)
            with ctl["proxy_client"](mixed, target, "socks5") as client:
                echo(client)
                peer, source = server.peers.get(timeout=2)
                assert peer == LOOPBACK, peer
                first = idle_timer(source, target)
                idle_ok = matches(first, expected_idle)
                following = None
                if idle_ok and expected_interval is not None:
                    following = interval_timer(source, target, first, expected_idle)
                    echo(client)
    initial_expectation = f"{expected_idle}s" if expected_idle is not None else "none"
    interval_expectation = f"{expected_interval}s" if expected_interval is not None else "not sampled"
    observation = (f"{binary}: {label}: initial timer {first or 'none'} (expected {initial_expectation}), "
                   f"post-probe timer {following or 'none'} ({interval_expectation})")
    return label, idle_ok and matches(following, expected_interval), observation


def verify(binary, cases, *, front_door=False):
    with tempfile.TemporaryDirectory(prefix="mahoro-outbound-keepalive-") as directory:
        fallback = Path(directory, "fallback.jsonl")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else None
        ports = ctl["free_ports"](2 * len(cases))
        with ThreadPoolExecutor(max_workers=len(cases)) as workers:
            runs = [
                workers.submit(verify_case, binary, ports[2 * i:2 * i + 2], case, env)
                for i, case in enumerate(cases)
            ]
            failures = []
            for run in runs:
                label, success, observation = run.result()
                print(observation, flush=True)
                if not success:
                    failures.append(label)
        if front_door:
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
        assert not failures, (binary, failures)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    if sys.platform != "linux" or shutil.which("ss") is None:
        parser.error("requires Linux with iproute2 ss")
    sysctl = Path("/proc/sys/net/ipv4")
    kernel_idle = int((sysctl / "tcp_keepalive_time").read_text())
    kernel_interval = int((sysctl / "tcp_keepalive_intvl").read_text())
    print(f"Linux TCP keepalive defaults: idle={kernel_idle}s, interval={kernel_interval}s", flush=True)
    cases = [
        ("omitted", {}, 15, 15),
        ("explicit zero", {"keep-alive-idle": 0, "keep-alive-interval": 0}, 15, 15),
        ("positive", {"keep-alive-idle": 3, "keep-alive-interval": 29}, 3, 29),
        ("disabled", {"keep-alive-idle": 3, "keep-alive-interval": 29, "disable-keep-alive": True}, None, None),
        ("negative idle", {"keep-alive-idle": -1}, kernel_idle, None),
        ("negative interval", {"keep-alive-idle": 3, "keep-alive-interval": -1}, 3, kernel_interval),
    ]
    verify(args.original, cases)
    if not args.reference_only:
        verify(args.build, cases)
        if args.front_door:
            verify(args.front_door, cases, front_door=True)


if __name__ == "__main__":
    main()
