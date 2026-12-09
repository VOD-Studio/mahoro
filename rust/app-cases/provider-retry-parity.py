#!/usr/bin/env python3
"""Compare failed HTTP-provider refresh schedules and cache retention."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.server
import json
import os
from pathlib import Path
import queue
import runpy
import tempfile
import time


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request, serving = (
    controller[key] for key in ("daemon", "free_ports", "request", "serving")
)
LOOPBACK = controller["LOOPBACK"]
INTERVAL = 23
SEED = b'{"proxies":[{"name":"cached","type":"direct"}]}'
UPDATED = b'{"proxies":[{"name":"refreshed","type":"direct"}]}'
RULES = b"payload:\n  - clock.example\n"


class Resource(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        probes = self.server.probes[self.path]
        received = time.monotonic()
        # Each provider serializes its own fetches.
        attempt = self.server.attempts[self.path] + 1
        self.server.attempts[self.path] = attempt
        if self.path == "/proxies":
            status, data = (200, b"proxies: [") if attempt == 1 else (200, UPDATED)
        elif self.path == "/manual":
            status, data = (503, b"unavailable") if attempt < 3 else (200, UPDATED)
        else:
            status, data = (503, b"unavailable") if attempt < 3 else (200, RULES)
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        probes.put(received)

    def log_message(self, *_):
        pass


def wait_until(predicate, message):
    end = time.monotonic() + 2
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(message)


def verify(binary):
    ctl, mixed = free_ports(2)
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), Resource)
    server.probes = {path: queue.Queue() for path in ("/proxies", "/manual", "/rules")}
    server.attempts = {path: 0 for path in server.probes}
    with serving(server) as port, tempfile.TemporaryDirectory(prefix="mahoro-provider-retry-") as directory:
        home = Path(directory)
        cache_path = home / "proxy-cache.json"
        cache_path.write_bytes(SEED)
        mtime = time.time() - (INTERVAL - 3)
        os.utime(cache_path, (mtime, mtime))
        manual_path = home / "manual-cache.json"
        manual_path.write_bytes(SEED)
        os.utime(manual_path, (mtime, mtime))
        fallback = home / "fallback.log"
        config = {
            "mixed-port": mixed, "rules": ["RULE-SET,remote,DIRECT", "MATCH,DIRECT"], "log-level": "error",
            "proxy-providers": {
                "remote": {"type": "http", "path": cache_path.name, "interval": INTERVAL,
                           "url": f"http://{LOOPBACK}:{port}/proxies"},
                "manual": {"type": "http", "path": manual_path.name, "interval": INTERVAL,
                           "url": f"http://{LOOPBACK}:{port}/manual"},
            },
            "rule-providers": {
                "remote": {"type": "http", "path": "rules-cache.json", "interval": INTERVAL,
                           "behavior": "domain", "url": f"http://{LOOPBACK}:{port}/rules"},
            },
        }
        with daemon(binary, json.dumps(config), ctl, mixed, home=home,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            def proxy_names(name="remote"):
                status, _, value = request(ctl, "GET", f"/providers/proxies/{name}")
                assert status == 200, value
                return [proxy["name"] for proxy in value["proxies"]]

            def rule_count():
                status, _, value = request(ctl, "GET", "/providers/rules")
                assert status == 200, value
                return value["providers"]["remote"]["ruleCount"]

            status, _, failure = request(ctl, "PUT", "/providers/proxies/manual")
            assert status == 503, failure
            first_manual = server.probes["/manual"].get(timeout=1)
            first_rule = server.probes["/rules"].get(timeout=2)
            second_rule = server.probes["/rules"].get(timeout=2)
            assert 0 <= second_rule - first_rule < 2, (first_rule, second_rule)
            first_proxy = server.probes["/proxies"].get(timeout=5)
            assert proxy_names() == ["cached"] and cache_path.read_bytes() == SEED
            second_manual = server.probes["/manual"].get(timeout=2)
            assert first_manual < second_manual
            assert proxy_names("manual") == ["cached"] and manual_path.read_bytes() == SEED

            second_proxy = server.probes["/proxies"].get(timeout=22)
            assert 19 <= second_proxy - first_proxy <= 22, (first_proxy, second_proxy)
            wait_until(lambda: proxy_names() == ["refreshed"], "proxy provider did not publish the new list")

            third_rule = server.probes["/rules"].get(timeout=4)
            assert INTERVAL - 1 <= third_rule - second_rule <= INTERVAL + 2, (second_rule, third_rule)
            wait_until(lambda: rule_count() == 1, "rule provider did not publish the new rule")
            third_manual = server.probes["/manual"].get(timeout=7)
            assert INTERVAL - 1 <= third_manual - second_manual <= INTERVAL + 2, (second_manual, third_manual)
            wait_until(lambda: proxy_names("manual") == ["refreshed"], "manually refreshed provider did not recover")

            third_proxy = server.probes["/proxies"].get(timeout=INTERVAL + 2)
            assert INTERVAL - 1 <= third_proxy - second_proxy <= INTERVAL + 2, (second_proxy, third_proxy)
            assert not fallback.exists() or not fallback.read_text()
    print(f"{binary}: startup retry, cache retention, shared manual failure state, 20-second backoff and 23-second reset passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", action="append", default=[])
    args = parser.parse_args()
    binaries = [args.original, *args.build]
    with ThreadPoolExecutor(max_workers=len(binaries)) as pool:
        for result in [pool.submit(verify, binary) for binary in binaries]:
            result.result()


if __name__ == "__main__":
    main()
