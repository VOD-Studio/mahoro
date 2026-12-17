#!/usr/bin/env python3
"""Compare EasyTier lifecycle events on the controller and daemon console."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
dns = runpy.run_path(str(CASES / "easytier-dns-parity.py"))
controller = dns["overlay"]["controller"]
websocket = controller["websocket"]
BEARER = controller["BEARER"]
ROOT = dns["ROOT"]
ready_answer = dns["ready_answer"]
daemon = dns["daemon"]
free_ports = dns["free_ports"]
request = dns["request"]
until = dns["until"]


def events(receive, prefix, patterns, *, expect_no_debug=False):
    pending = dict(patterns)
    result = []
    deadline = time.monotonic() + 12
    while pending and time.monotonic() < deadline:
        event = receive()
        if expect_no_debug:
            assert event["type"] != "debug", event
        message = event["payload"]
        if message.startswith(prefix):
            for label, (level, pattern) in pending.items():
                if re.fullmatch(pattern, message[len(prefix):]):
                    assert event["type"] == level, event
                    result.append(label)
                    del pending[label]
                    break
    assert not pending, (result, list(pending))
    return result


INSTANCE = r"instance [0-9a-f-]{36} running"


def console_contains(home, pattern):
    output = Path(home, "process.log").read_text()
    assert re.search(pattern, output), output
    return output


def connectivity(original, binary):
    a_ctl, a_mixed, a_dns, peer, b_ctl, b_mixed, b_dns = free_ports(7)
    config = json.loads(dns["client_config"](b_mixed, peer, b_dns, None))
    config["log-level"] = "info"
    with daemon(binary, json.dumps(config), b_ctl, b_mixed) as home:
        with ExitStack() as stack:
            debug = stack.enter_context(websocket(b_ctl, "/logs?level=debug", auth=BEARER))
            info = stack.enter_context(websocket(b_ctl, "/logs?level=info", auth=BEARER))
            with daemon(original, dns["server_config"](a_mixed, peer, a_dns), a_ctl, a_mixed):
                ready_answer(a_ctl, "node-a", "10.144.0.1")
                ready_answer(b_ctl, "node-b", "10.144.0.2")
                ready_answer(b_ctl, "node-a.lab.net", "10.144.0.1")
                connected = events(debug, "[EasyTier](MiXeD) ", {
                    "started": ("info", INSTANCE),
                    "peer added": ("info", r"peer_added: PeerAdded\(\d+\)"),
                    "connection added": ("debug", r"peer_connection_added: PeerConnAdded\(.+\)"),
                })
                assert connected[0] == "started", connected
            events(info, "[EasyTier](MiXeD) ", {
                "started": ("info", INSTANCE),
                "peer added": ("info", r"peer_added: PeerAdded\(\d+\)"),
                "peer removed": ("info", r"peer_removed: PeerRemoved\(\d+\)"),
            }, expect_no_debug=True)
        output = until(time.monotonic() + 5, lambda: console_contains(home, r"level=info .*peer_removed:"))
        assert re.search(r"level=info .*\[EasyTier\]\(MiXeD\) " + INSTANCE, output), output
        assert "peer_connection_added:" not in output, output


def retries(binary):
    ctl, mixed, port, peer = free_ports(4)
    config = json.loads(dns["server_config"](mixed, peer, port))
    config["proxies"][0]["state-dir"] = "blocked/state"
    with daemon(binary, json.dumps(config), ctl, mixed) as home:
        blocked = Path(home, "blocked")
        blocked.write_bytes(b"not a directory")
        with ThreadPoolExecutor() as pool, websocket(ctl, "/logs?level=warning", auth=BEARER) as receive:
            query = pool.submit(dns["query"], ctl, "node-a", "A")
            events(receive, "[EasyTier](et) ", {
                "second retry": ("warning", r"start failed: easytier: create state-dir: .*; retry in 2s"),
            }, expect_no_debug=True)
            blocked.unlink()
            try:
                query.result(timeout=7)
            except TimeoutError:
                pass
            ready_answer(ctl, "node-a", "10.144.0.1")
        output = until(time.monotonic() + 5, lambda: console_contains(home, r"level=info .*\[EasyTier\]\(et\) " + INSTANCE))
        first = re.search(r"level=warning .*retry in 1s", output)
        second = re.search(r"level=warning .*retry in 2s", output)
        assert first and second and first.start() < second.start(), output

        replacement = json.loads(dns["server_config"](mixed, free_ports(1)[0], port))
        replacement["proxies"][0]["hostname"] = "node-c"
        with websocket(ctl, "/logs?level=info", auth=BEARER) as receive:
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(replacement)})[0] == 204
            ready_answer(ctl, "node-c", "10.144.0.1")
            events(receive, "[EasyTier](et) ", {"reloaded": ("info", INSTANCE)}, expect_no_debug=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    original = args.original.resolve()
    with tempfile.TemporaryDirectory() as scratch:
        fallback = Path(scratch, "fallback.jsonl")
        os.environ["RUST_ANYTHING_FALLBACK_LOG"] = str(fallback)
        for binary in (original, args.build, args.front_door):
            if binary is not None:
                binary = binary.resolve()
                connectivity(original, binary)
                retries(binary)
                print(f"{binary}: startup, peer and connection events, level filtering, backoff, recovery and reload passed")
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    child = "import runpy, sys; runpy.run_path(sys.argv.pop(1))['main']()"
    raise SystemExit(subprocess.call([
        "unshare", "--user", "--map-root-user", "--net",
        sys.executable, "-u", "-c", child, str(Path(__file__).resolve()), *sys.argv[1:],
    ]))
