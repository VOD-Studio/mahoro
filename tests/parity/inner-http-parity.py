#!/usr/bin/env python3
"""Verify that daemon-owned HTTP enters the regular tracked TCP tunnel."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import http.server
from pathlib import Path
import runpy
import threading


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = controller["LOOPBACK"]
PROVIDERS = b"proxies:\n  - {name: remote, type: http, server: 127.0.0.1, port: 1234}\n"


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.arrived.set()
        assert self.server.release.wait(5), "test did not release the upstream response"
        self.send_response(200)
        self.send_header("Content-Length", str(len(PROVIDERS)))
        self.end_headers()
        self.wfile.write(PROVIDERS)

    def log_message(self, *_):
        pass


def verify(binary):
    ctl, mixed = controller["free_ports"](2)
    upstream = http.server.ThreadingHTTPServer((LOOPBACK, 0), Upstream)
    upstream.arrived = threading.Event()
    upstream.release = threading.Event()
    config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
proxy-providers:
  fixture:
    type: http
    url: "http://{LOOPBACK}:{upstream.server_port}/nodes"
    path: proxies/fixture.yaml
rules:
  - PROCESS-NAME,mihomo,DIRECT
  - MATCH,REJECT
"""
    with controller["serving"](upstream), controller["daemon"](
        binary, config, ctl, mixed, {"proxies/fixture.yaml": PROVIDERS},
    ), ThreadPoolExecutor(max_workers=1) as pool:
        update = pool.submit(controller["request"], ctl, "PUT", "/providers/proxies/fixture")
        try:
            assert upstream.arrived.wait(3), "provider did not reach its process-name route"
            status, _, body = controller["request"](ctl, "GET", "/connections")
            assert status == 200, (status, body)
            connection, = [
                conn for conn in body["connections"]
                if conn["metadata"]["destinationPort"] == str(upstream.server_port)
            ]
            metadata = connection["metadata"]
            assert metadata["process"] == "mihomo", metadata
            assert metadata["type"] == "Inner" and metadata["network"] == "tcp", metadata
            assert connection["chains"] == ["DIRECT"], connection
            assert connection["rule"] == "ProcessName", connection
            assert connection["rulePayload"] == "mihomo", connection
        finally:
            upstream.release.set()
        assert update.result()[0] == 204, update.result()
    print(f"{binary}: internal HTTP process rule and active TCP tracker passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="*", default=["reference/mihomo/bin/mihomo", "target/debug/mahoro"])
    for binary in parser.parse_args().binaries:
        verify(binary)


if __name__ == "__main__":
    main()
