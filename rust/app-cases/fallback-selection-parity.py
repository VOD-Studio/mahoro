#!/usr/bin/env python3
"""Compare Fallback pinning, re-probes and failover order through the controller."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.client
from pathlib import Path
from queue import Queue
import runpy
import socketserver
import tempfile
from threading import Event
import time
from urllib.parse import urlencode


ctl = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
HEALTH_PATH = "/fallback-check"
TEST_URL = f"http://{LOOPBACK}:80{HEALTH_PATH}"
HEALTHY = b"204 No Content"
UNEXPECTED = b"200 OK"


class Relay(ctl["SocksRelay"]):
    def handle(self):
        if not self.read_greeting():
            return
        connect = self.rfile.read(4)
        assert connect[:3] == b"\x05\x01\x00"
        address_size = self.rfile.read(1)[0] if connect[3] == 3 else {1: 4, 4: 16}[connect[3]]
        self.rfile.read(address_size + 2)
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        payload = self.rfile.read(4)
        if payload == b"HEAD":
            _, path, _ = (payload + self.rfile.readline()).split()
            http.client.parse_headers(self.rfile)
            self.server.probes.put(path.decode())
            assert self.server.release_probe.wait(timeout=3)
            self.wfile.write(
                b"HTTP/1.1 " + self.server.health_status + b"\r\nConnection: close\r\n\r\n"
            )
        elif payload == b"ping":
            self.wfile.write(b"pong")
            self.rfile.read()


def exercise(binary, env=None):
    control, mixed, target = ctl["free_ports"](3)
    with ExitStack() as stack:
        nodes = {}
        for name in ("first", "preferred", "later"):
            relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), Relay)
            relay.health_status = HEALTHY
            relay.probes = Queue()
            relay.release_probe = Event()
            relay.release_probe.set()
            stack.enter_context(ctl["serving"](relay))
            nodes[name] = relay

        def payload(names):
            return ("proxies:\n" + "\n".join(
                f"  - {{name: {name}, type: socks5, server: {LOOPBACK}, port: {nodes[name].server_address[1]}}}"
                for name in names
            ) + "\n").encode()

        config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxy-providers:
  nodes:
    type: file
    path: ./fallback.yaml
    health-check: {{enable: false, url: "{TEST_URL}", expected-status: 204}}
proxy-groups:
  - {{name: Pick, type: fallback, use: [nodes], expected-status: 204, timeout: 50}}
rules: ["MATCH,Pick"]
"""

        def request(method, path, body=None):
            return ctl["request"](control, method, path, body)

        def select(name):
            return request("PUT", "/proxies/Pick", {"name": name})[0]

        def state(path="/proxies/Pick"):
            status, _, body = request("GET", path)
            assert status == 200, (path, status, body)
            if path == "/proxies":
                proxy = body["proxies"]["Pick"]
            elif path == "/group":
                proxy = next(item for item in body["proxies"] if item["name"] == "Pick")
            else:
                proxy = body
            return proxy["now"], proxy["fixed"]

        def unhealthy(name):
            node = nodes[name]
            node.health_status = UNEXPECTED
            query = urlencode({"url": TEST_URL, "timeout": 800, "expected": 204})
            code, _, body = request("GET", f"/providers/proxies/nodes/{name}/healthcheck?{query}")
            assert code == 200, (name, code, body)
            assert node.probes.get(timeout=3) == HEALTH_PATH
            health = request("GET", f"/providers/proxies/nodes/{name}")[2]
            assert health["extra"][TEST_URL]["alive"] is False, health

        def proxy_roundtrip(name, global_mode=False):
            with ctl["proxy_client"](mixed, target, "socks5") as client:
                client.sendall(b"ping")
                with client.makefile("rb") as reader:
                    assert reader.read(4) == b"pong"
                active = request("GET", "/connections")[2]["connections"]
                port = str(client.getsockname()[1])
                tracked = next(conn for conn in active if conn["metadata"]["sourcePort"] == port)
                chain = [name, "Pick"] + (["GLOBAL"] if global_mode else [])
                assert tracked["chains"] == chain, tracked

        def expect_reprobe():
            assert select("preferred") == 204
            assert nodes["preferred"].probes.get(timeout=3) == HEALTH_PATH

        home = stack.enter_context(ctl["daemon"](
            binary, config, control, mixed, {"fallback.yaml": payload(nodes)}, env=env
        ))
        assert state() == ("first", "")
        unhealthy("preferred")

        preferred = nodes["preferred"]
        preferred.health_status = HEALTHY
        preferred.release_probe.clear()
        with ThreadPoolExecutor(max_workers=1) as pool:
            update = pool.submit(select, "preferred")
            try:
                assert preferred.probes.get(timeout=3) == HEALTH_PATH
                # The group timeout is 50 ms. Manual selection uses its own probe timeout.
                time.sleep(0.12)
                assert not update.done()
            finally:
                preferred.release_probe.set()
            assert update.result(timeout=3) == 204
        assert state() == ("preferred", "preferred")
        proxy_roundtrip("preferred")
        assert select("preferred") == 204
        assert preferred.probes.empty()

        unhealthy("preferred")
        expect_reprobe()
        assert state() == ("later", "")
        assert state() == ("first", "")

        expect_reprobe()
        assert state("/proxies") == ("later", "")
        assert state() == ("first", "")

        expect_reprobe()
        assert state("/group") == ("later", "")
        assert state() == ("first", "")

        assert request("PUT", "/proxies/GLOBAL", {"name": "Pick"})[0] == 204
        assert request("PATCH", "/configs", {"mode": "global"})[0] == 204
        expect_reprobe()
        proxy_roundtrip("later", global_mode=True)
        proxy_roundtrip("first", global_mode=True)
        assert request("PATCH", "/configs", {"mode": "rule"})[0] == 204
        expect_reprobe()
        proxy_roundtrip("first")

        preferred.health_status = HEALTHY
        expect_reprobe()
        assert state() == ("preferred", "preferred")
        updated_path = home / "updated.yaml"
        updated_path.write_bytes(payload(("first", "later")))
        updated_path.replace(home / "fallback.yaml")
        assert request("PUT", "/providers/proxies/nodes")[0] == 204
        unhealthy("first")
        assert state() == ("first", "preferred")
        assert request("DELETE", "/proxies/Pick")[0] == 204
        assert state() == ("later", "")
    print(f"{binary}: bounded re-probe, live unpin order, controller views and provider removal passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    exercise(args.original)
    exercise(args.build)
    if args.front_door:
        with tempfile.TemporaryDirectory(prefix="mahoro-fallback-selection-") as directory:
            fallback = Path(directory, "fallback.jsonl")
            exercise(args.front_door, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
