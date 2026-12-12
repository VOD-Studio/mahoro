#!/usr/bin/env python3
"""Verify parallel proxy and rule provider phases during an amd64 reload."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.server
import json
from pathlib import Path
import queue
import runpy
import socketserver
import tempfile
import threading


forwarding = runpy.run_path(str(Path(__file__).with_name("config-reload-forwarding-parity.py")))
ctl = forwarding["ctl"]
LOOPBACK = forwarding["LOOPBACK"]
COUNT = 8


class Feed(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        _, phase, index = self.path.split("/")
        self.server.started.put((phase, index))
        if not self.server.release[phase].wait(10):
            self.send_error(503)
            return
        body = (f"proxies:\n  - {{name: Node{index}, type: direct}}\n" if phase == "proxy"
                else f"payload:\n  - DST-PORT,{self.server.target}\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def expect_phase(feed, expected):
    arrivals = {feed.started.get(timeout=5) for _ in range(COUNT)}
    assert arrivals == {(expected, str(index)) for index in range(COUNT)}, arrivals
    try:
        extra = feed.started.get(timeout=0.1)
    except queue.Empty:
        return
    raise AssertionError(f"provider started before the phase released: {extra}")


def verify(binary):
    control, mixed = ctl["free_ports"](2)
    initial = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "rules": ["MATCH,DIRECT"]}
    with tempfile.TemporaryDirectory(prefix="mahoro-provider-loading-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        target = stack.enter_context(ctl["serving"](
            socketserver.ThreadingTCPServer((LOOPBACK, 0), forwarding["TcpEcho"]),
        ))
        feed = http.server.ThreadingHTTPServer((LOOPBACK, 0), Feed)
        feed.target = target
        feed.started = queue.Queue()
        feed.release = {name: threading.Event() for name in ("proxy", "rule")}
        port = stack.enter_context(ctl["serving"](feed))

        def providers(phase, name, **options):
            return {f"{name}{index}": {"type": "http", "proxy": "DIRECT",
                                       "url": f"http://{LOOPBACK}:{port}/{phase}/{index}"} | options
                    for index in range(COUNT)}

        replacement = initial | {
            "proxy-providers": providers("proxy", "Proxies"),
            "rule-providers": providers("rule", "Rules", behavior="classical"),
            "proxy-groups": [{"name": "Selected", "type": "select", "use": ["Proxies7"]}],
            "rules": ["RULE-SET,Rules7,Selected", "MATCH,REJECT"],
        }
        stack.enter_context(ctl["daemon"](binary, json.dumps(initial), control, mixed,
                                          env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        with ThreadPoolExecutor(max_workers=1) as executor:
            applying = executor.submit(ctl["request"], control, "PUT", "/configs",
                                       {"payload": json.dumps(replacement)}, timeout=20)
            try:
                for phase in ("proxy", "rule"):
                    expect_phase(feed, phase)
                    assert not applying.done(), phase
                    feed.release[phase].set()
            finally:
                for release in feed.release.values():
                    release.set()
            status, _, result = applying.result(timeout=15)
            assert status == 204, result
        with ctl["proxy_client"](mixed, target, "socks5") as stream:
            assert forwarding["tcp_echo"](stream) == "echo"
            forwarding["tcp_route"](control, stream, "Node7")
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: eight parallel proxy providers, then eight rule providers and routed TCP",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    for binary in (args.original, args.build, args.front_door):
        if binary:
            verify(str(Path(binary).resolve()))


if __name__ == "__main__":
    main()
