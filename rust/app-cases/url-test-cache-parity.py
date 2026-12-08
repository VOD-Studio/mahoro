#!/usr/bin/env python3
"""Compare URLTest cache expiry, tolerance and invalidation on real traffic."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import struct
import tempfile
from threading import Event
import time
from urllib.parse import urlencode


ctl = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
TEST_URL = f"http://{LOOPBACK}:80/url-test"


class TimedRelay(ctl["SocksRelay"]):
    def handle(self):
        if not self.read_greeting():
            return
        connect = self.rfile.read(4)
        assert connect[:3] == b"\x05\x01\x00"
        addr_len = self.rfile.read(1)[0] if connect[3] == 3 else {1: 4, 4: 16}[connect[3]]
        self.rfile.read(addr_len)
        port, = struct.unpack("!H", self.rfile.read(2))
        if port == self.server.rejected_port:
            return
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        payload = self.rfile.read(4)
        if payload == b"ping":
            self.wfile.write(b"pong")
            self.rfile.read()
        elif payload == b"HEAD":
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            if self.server.delayed_probe:
                self.server.probe_started.set()
                assert self.server.release_probe.wait(timeout=5)
                status = b"503 Service Unavailable"
            else:
                time.sleep(self.server.delay)
                status = b"204 No Content"
            self.wfile.write(b"HTTP/1.1 " + status + b"\r\nConnection: close\r\n\r\n")


def verify(binary, env=None):
    control, mixed, target, rejected_port = ctl["free_ports"](4)
    first = socketserver.ThreadingTCPServer((LOOPBACK, 0), TimedRelay)
    second = socketserver.ThreadingTCPServer((LOOPBACK, 0), TimedRelay)
    first.delay, second.delay = 0.08, 0.01
    for relay in (first, second):
        relay.rejected_port = None
        relay.delayed_probe = False
        relay.probe_started = Event()
        relay.release_probe = Event()
    with ExitStack() as stack:
        first_port = stack.enter_context(ctl["serving"](first))
        second_port = stack.enter_context(ctl["serving"](second))
        config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxy-providers:
  nodes:
    type: inline
    health-check: {{enable: false, url: "{TEST_URL}", expected-status: 204}}
    payload:
      - {{name: first, type: socks5, server: {LOOPBACK}, port: {first_port}}}
      - {{name: second, type: socks5, server: {LOOPBACK}, port: {second_port}}}
proxy-groups:
  - {{name: Cache, type: url-test, use: [nodes]}}
  - {{name: Tolerance, type: url-test, use: [nodes], tolerance: "150"}}
  - {{name: Manual, type: url-test, use: [nodes]}}
  - {{name: FirstMember, type: url-test, use: [nodes], tolerance: 150}}
  - {{name: FailedDial, type: url-test, use: [nodes], max-failed-times: 2}}
rules: ["MATCH,Cache"]
"""

        def request(method, path, body=None):
            return ctl["request"](control, method, path, body)

        def group(name):
            status, _, body = request("GET", f"/proxies/{name}")
            assert status == 200, (name, status, body)
            return body

        def probe_node(name):
            query = urlencode({"url": TEST_URL, "timeout": 1200})
            status, _, body = request("GET", f"/providers/proxies/nodes/{name}/healthcheck?{query}")
            assert status == 200 and body["delay"] > 0, (name, status, body)
            return body["delay"]

        def set_node(group_name, name):
            status, _, body = request("PUT", f"/proxies/{group_name}", {"name": name})
            assert status == 204, (group_name, name, status, body)
            result = group(group_name)
            assert (result["now"], result["fixed"]) == (name, name), result

        def route(expected):
            with ctl["proxy_client"](mixed, target, "socks5") as stream:
                stream.sendall(b"ping")
                with stream.makefile("rb") as reply:
                    assert reply.read(4) == b"pong"
                connections = request("GET", "/connections")[2]["connections"]
                peer = str(stream.getsockname()[1])
                found = next(conn for conn in connections if conn["metadata"]["sourcePort"] == peer)
                assert found["chains"] == [expected, "Cache"], found

        stack.enter_context(ctl["daemon"](binary, config, control, mixed, env=env))
        assert probe_node("first") > probe_node("second")
        for name in ("Cache", "Tolerance", "Manual"):
            assert group(name)["now"] == "second"
        cached_at = time.monotonic()

        first.delay, second.delay = 0.01, 0.08
        assert probe_node("first") < probe_node("second")
        assert group("Cache")["now"] == "second"
        route("second")

        set_node("Manual", "first")
        set_node("Manual", "second")
        query = urlencode({"url": f"http://{LOOPBACK}:80/ignored", "timeout": 1200})
        status, _, body = request("GET", f"/group/Manual/delay?{query}")
        assert status == 200 and 0 < body["first"] < body["second"], (status, body)
        manual = group("Manual")
        assert (manual["now"], manual["fixed"]) == ("first", ""), manual

        time.sleep(max(0, cached_at + 10.05 - time.monotonic()))
        assert group("Cache")["now"] == "first"
        assert group("Tolerance")["now"] == "second"
        route("first")

        set_node("FirstMember", "first")
        first.delay, second.delay = 0.08, 0.01
        assert probe_node("first") > probe_node("second")
        assert request("DELETE", "/proxies/FirstMember")[0] == 204
        assert group("FirstMember")["now"] == "second"
        assert group("FailedDial")["now"] == "second"

        second.rejected_port = rejected_port
        second.delayed_probe = True
        query = urlencode({"url": f"http://{LOOPBACK}:{rejected_port}/test", "timeout": 1200})
        try:
            for _ in range(2):
                status, _, body = request("GET", f"/proxies/FailedDial/delay?{query}")
                assert status == 503, (status, body)
            assert second.probe_started.wait(timeout=3)
            # Reading "now" in the middle of the health check caches the old node again.
            assert group("FailedDial")["now"] == "second"
        finally:
            second.release_probe.set()
        ctl["wait_until"](
            lambda: group("FailedDial")["now"],
            lambda name: name == "first",
            "the failed-dial health check did not invalidate the selection",
        )
        assert group("FirstMember")["now"] == "second"
    print(f"{binary}: cached routing, expiry, tolerance and invalidation passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-url-test-") as directory:
        fallback = Path(directory, "fallback.jsonl")
        with ThreadPoolExecutor(max_workers=3) as pool:
            pending = [pool.submit(verify, binary) for binary in (args.original, args.build)]
            if args.front_door:
                pending.append(pool.submit(
                    verify, args.front_door, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
                ))
            for run in pending:
                run.result()
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
