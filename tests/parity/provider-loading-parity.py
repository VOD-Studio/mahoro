#!/usr/bin/env python3
"""Compare HTTP provider fallbacks at startup and architecture-specific load limits during reload."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import http.server
import json
from pathlib import Path
import queue
import runpy
import socketserver
import threading


forwarding = runpy.run_path(str(Path(__file__).with_name("config-reload-forwarding-parity.py")))
ctl = forwarding["ctl"]
LOOPBACK = forwarding["LOOPBACK"]
COUNT = 8


class FeedServer(http.server.ThreadingHTTPServer):
    request_queue_size = COUNT * 2


class Feed(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        _, phase, index = self.path.split("/")
        self.server.started.put((phase, index))
        if not self.server.release[phase, index].wait(15):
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


def expect_phase(feed, expected, limit):
    # Keep every slot occupied. A single response must admit just one new
    # request, without waiting for all the original requests to finish.
    remaining = {(expected, str(index)) for index in range(COUNT)}
    active = []
    while True:
        while remaining and len(active) < limit:
            item = feed.started.get(timeout=5)
            assert item in remaining, (expected, item, active)
            remaining.remove(item)
            active.append(item)
        try:
            extra = feed.started.get(timeout=0.15)
        except queue.Empty:
            pass
        else:
            raise AssertionError(f"provider started before a slot was released: {extra}, held {active}")
        if not remaining:
            return active
        feed.release[active.pop(0)].set()


def verify_fallbacks(control, names):
    for kind in ("proxies", "rules"):
        path = f"/providers/{kind}"
        status, _, body = ctl["request"](control, "GET", path)
        assert status == 200, body
        for name in names:
            provider = body["providers"][name]
            assert provider["vehicleType"] == "HTTP", provider
            if kind == "proxies":
                expected = [] if name == "omitted" else [name]
                assert [node["name"] for node in provider["proxies"]] == expected, provider
            else:
                assert provider["ruleCount"] == (0 if name == "omitted" else 1), provider
            status, _, error = ctl["request"](control, "PUT", f"{path}/{name}")
            assert status == 503 and error["message"].endswith('unsupported protocol scheme ""'), error
        after = ctl["request"](control, "GET", path)[2]["providers"]
        for name in names:
            assert after[name] == body["providers"][name], after[name]


def verify(binary, limit, prefix):
    control, mixed = ctl["free_ports"](2)
    initial = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "rules": ["MATCH,DIRECT"]}
    urls = {"blank": {"url": ""}, "relative": {"url": "rules.yaml"}, "omitted": {"payload": []}}
    startup = initial | {
        "proxy-providers": {
            name: {"type": "http", "payload": [{"type": "direct", "name": name}]} | source
            for name, source in urls.items()
        },
        "rule-providers": {
            name: {"type": "http", "behavior": "domain", "payload": ["fallback.test"]} | source
            for name, source in urls.items()
        },
    }
    with ExitStack() as stack:
        target = stack.enter_context(ctl["serving"](
            socketserver.ThreadingTCPServer((LOOPBACK, 0), forwarding["TcpEcho"]),
        ))
        feed = FeedServer((LOOPBACK, 0), Feed)
        feed.target = target
        feed.started = queue.Queue()
        feed.release = {(phase, str(i)): threading.Event() for phase in ("proxy", "rule") for i in range(COUNT)}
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
        stack.enter_context(ctl["daemon"](binary, json.dumps(startup), control, mixed, prefix=prefix))
        verify_fallbacks(control, urls)
        with ThreadPoolExecutor(max_workers=1) as executor:
            applying = executor.submit(ctl["request"], control, "PUT", "/configs",
                                       {"payload": json.dumps(replacement)}, timeout=20)
            try:
                for phase in ("proxy", "rule"):
                    active = expect_phase(feed, phase, limit)
                    assert not applying.done(), phase
                    for item in active:
                        feed.release[item].set()
            finally:
                for release in feed.release.values():
                    release.set()
            status, _, result = applying.result(timeout=15)
            assert status == 204, result
        with ctl["proxy_client"](mixed, target, "socks5") as stream:
            assert forwarding["tcp_echo"](stream) == "echo"
            forwarding["tcp_route"](control, stream, "Node7")
    print(f"{Path(binary).name}: {COUNT} proxy feeds, {COUNT} rule feeds, peak concurrency {limit} and routed TCP",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--limit", choices=(1, 5, COUNT), type=int, default=COUNT,
                        help="1 for MIPS32, 8 for x86 or AArch64, 5 for other architectures")
    parser.add_argument("--runner", type=Path, help="user-mode QEMU executable for cross-built daemons")
    args = parser.parse_args()
    prefix = (str(args.runner.resolve()),) if args.runner else ()
    for binary in (args.original, args.build):
        if binary:
            verify(str(Path(binary).resolve()), args.limit, prefix)


if __name__ == "__main__":
    main()
