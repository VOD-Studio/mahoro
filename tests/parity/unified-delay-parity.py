#!/usr/bin/env python3
"""Compare cold and reused-connection URL delay measurements with pinned Mihomo."""

import argparse
from collections import defaultdict
from contextlib import ExitStack, suppress
import http.server
import json
from pathlib import Path
import runpy
import socket
import ssl
import tempfile
from threading import Lock
import time
from urllib.parse import urlencode

helper = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
certificates = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))["loopback_certificate"]
LOOPBACK, daemon, free_ports, request, serving = (
    helper[name] for name in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
COLD_WAIT = 0.20
WARM_WAIT = 0.015
FAIL_WAIT = 0.065
TIMEOUT_MS = 420


class ProbeServer(http.server.ThreadingHTTPServer):
    def __init__(self, tls=None):
        self.requests = defaultdict(list)
        self.lock = Lock()
        self.scheme = "https" if tls else "http"
        super().__init__((LOOPBACK, 0), Probe)
        if tls:
            self.socket = tls.wrap_socket(self.socket, server_side=True)

    def url(self, case):
        return f"{self.scheme}://{LOOPBACK}:{self.server_port}/{case}"

    def seen(self, case):
        with self.lock:
            return list(self.requests["/" + case])


class Probe(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def do_HEAD(self):
        with self.server.lock:
            requests = self.server.requests[self.path]
            requests.append((self.client_address, self.headers.get("User-Agent")))
            first = len(requests) == 1
        if not first and self.path in ("/failed-warm", "/invalid-warm-status"):
            time.sleep(FAIL_WAIT)
            self.close_connection = True
            with suppress(OSError):
                if self.path == "/invalid-warm-status":
                    self.wfile.write(b"HTTP/1.1 2x4 Bad status\r\nContent-Length: 0\r\n\r\n")
                self.connection.shutdown(socket.SHUT_WR)
            return
        if not first and self.path in ("/single-timeout", "/group-timeout"):
            time.sleep(0.5)
        else:
            time.sleep(COLD_WAIT if first else WARM_WAIT)
        with suppress(OSError):
            self.send_response(204 if first else 200)
            self.send_header("Content-Length", "0")
            if self.path == "/close":
                self.send_header("Connection", "close")
            self.end_headers()


def verify_requests(origin, case, count):
    records = origin.seen(case)
    assert len(records) == count, (case, records)
    assert len({peer for peer, _ in records}) == 1, (case, records)
    assert all(agent == "Go-http-client/1.1" for _, agent in records), records


def verify_history(proxy, url, delay):
    extra = proxy["extra"][url]
    assert extra["alive"] == (delay > 0), extra
    assert extra["history"][-1]["delay"] == delay, extra
    assert proxy["history"][-1]["time"] == extra["history"][-1]["time"], proxy
    assert proxy["alive"], proxy


def verify(binary, home):
    ctl, mixed = free_ports(2)
    with ExitStack() as stack:
        origin = ProbeServer()
        stack.enter_context(serving(origin))
        certificate, key = stack.enter_context(certificates())
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certificate, key)
        tls.set_alpn_protocols(["http/1.1"])
        secure_origin = ProbeServer(tls)
        stack.enter_context(serving(secure_origin))
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "unified-delay": False,
            "rules": ["MATCH,DIRECT"],
            "tls": {"custom-certifactes": [certificate.read_text()]},
            "proxy-groups": [{"name": "Selected", "type": "select", "proxies": ["DIRECT"]}],
            "proxy-providers": {
                "inline": {
                    "type": "inline", "payload": [{"name": "Fixture", "type": "direct"}],
                    "health-check": {"enable": False, "url": origin.url("provider"), "expected-status": 204},
                },
            },
        }
        fallback = home / "fallback"
        stack.enter_context(daemon(
            binary, json.dumps(config), ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
        ))

        def reload(enabled):
            config["unified-delay"] = enabled
            result = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
            assert result[0] == 204, result

        def delay(case, *, group=False, timeout=1400, target=None):
            route = "/group/Selected/delay" if group else "/proxies/DIRECT/delay"
            url = (target or origin).url(case)
            query = urlencode({"url": url, "timeout": timeout, "expected": "204"})
            status, _, body = request(ctl, "GET", f"{route}?{query}")
            return status, body

        def direct():
            status, _, proxy = request(ctl, "GET", "/proxies/DIRECT")
            assert status == 200, proxy
            return proxy

        reload(False)
        for target in (origin, secure_origin):
            status, body = delay("cold", target=target)
            assert status == 200 and body["delay"] >= 185, (target.scheme, body)
            verify_requests(target, "cold", 1)
            verify_history(direct(), target.url("cold"), body["delay"])

        reload(True)
        for target in (origin, secure_origin):
            status, body = delay("warm", target=target)
            assert status == 200 and 1 <= body["delay"] < 180, (target.scheme, body)
            verify_requests(target, "warm", 2)
            verify_history(direct(), target.url("warm"), 0)
            assert direct()["history"][-1]["delay"] == body["delay"], direct()

        status, body = delay("close")
        assert status == 200 and body["delay"] >= 185, body
        verify_requests(origin, "close", 1)
        verify_history(direct(), origin.url("close"), body["delay"])

        for case in ("failed-warm", "invalid-warm-status"):
            status, body = delay(case)
            assert status == 200 and body["delay"] >= 245, (case, body)
            verify_requests(origin, case, 2)
            verify_history(direct(), origin.url(case), body["delay"])

        status, body = delay("single-timeout", timeout=TIMEOUT_MS)
        assert status == 504 and body["message"] == "Timeout", body
        verify_requests(origin, "single-timeout", 2)
        proxy = direct()
        recorded = proxy["history"][-1]["delay"]
        assert recorded >= TIMEOUT_MS - 20, proxy
        verify_history(proxy, origin.url("single-timeout"), recorded)

        status, body = delay("group-timeout", group=True, timeout=TIMEOUT_MS)
        assert status == 200 and body["DIRECT"] >= TIMEOUT_MS - 20, body
        verify_requests(origin, "group-timeout", 2)
        verify_history(direct(), origin.url("group-timeout"), body["DIRECT"])

        status, _, body = request(ctl, "GET", "/providers/proxies/inline/healthcheck")
        assert status == 204, body
        verify_requests(origin, "provider", 2)
        status, _, provider = request(ctl, "GET", "/providers/proxies/inline")
        assert status == 200 and len(provider["proxies"]) == 1, provider
        verify_history(provider["proxies"][0], origin.url("provider"), 0)

        assert not fallback.exists() or not fallback.read_bytes(), fallback
        print(f"{binary}: 10 unified-delay checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()

    paths = (args.original,) if args.reference_only else (args.original, args.build, args.front_door)
    for path in filter(None, paths):
        with tempfile.TemporaryDirectory(prefix="mahoro-unified-delay-") as directory:
            verify(str(Path(path).resolve()), Path(directory))


if __name__ == "__main__":
    main()
