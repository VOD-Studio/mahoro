#!/usr/bin/env python3
"""Replay resource cache permissions, validators, clipped gzip and watcher logs."""

import argparse
import http.server
import json
import os
from pathlib import Path
import runpy
import stat
import threading
import time
import zlib


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = controller["LOOPBACK"]
PROVIDERS = b'proxies:\n  - {name: seed, type: http, server: 127.0.0.1, port: 1234}\n'
RULES = b'payload:\n  - example.test\n'
SHARED = RULES + b'proxies:\n  - {name: invalid, type: unsupported}\n'


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        headers = {}
        status = 200
        if self.path == "/limited":
            encoder = zlib.compressobj(wbits=31)
            body = encoder.compress(PROVIDERS + b"invalid suffix") + encoder.flush(zlib.Z_SYNC_FLUSH)
            headers = {"Content-Encoding": "gzip", "Content-Length": "100000"}
        elif self.path == "/shared":
            etag = self.headers.get("If-None-Match")
            self.server.validators.append(etag)
            status, body = (304, b"") if etag == '"fixture"' else (200, SHARED)
            headers = {"ETag": '"fixture"'}
        elif self.path == "/aging":
            self.server.aging.add()
            body = PROVIDERS
        else:
            body = self.server.nodes
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        if self.path == "/limited":
            self.server.release.wait(4)

    def log_message(self, *_):
        pass


def await_log(receive, kind, message):
    for _ in range(30):
        event = receive()
        if event["type"] == kind and event["payload"].startswith(message):
            return
    raise AssertionError(message)


class RequestCount:
    def __init__(self):
        self.value = 0
        self.updated = threading.Condition()

    def add(self):
        with self.updated:
            self.value += 1
            self.updated.notify_all()

    def wait(self, count, timeout):
        with self.updated:
            return self.updated.wait_for(lambda: self.value >= count, timeout)


def verify(binary):
    origin = http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin)
    origin.nodes = PROVIDERS
    origin.validators = []
    origin.release = threading.Event()
    origin.aging = RequestCount()
    ctl, mixed = controller["free_ports"](2)
    base = f"http://{LOOPBACK}:{origin.server_port}"
    config = {
        "mixed-port": mixed,
        "log-level": "debug",
        "etag-support": True,
        "proxy-providers": {
            "disk": {"type": "http", "url": f"{base}/nodes", "path": "nodes/deep/source.yaml"},
            "limited": {"type": "http", "url": f"{base}/limited", "path": "limited.yaml",
                        "size-limit": len(PROVIDERS)},
            "shared": {"type": "http", "url": f"{base}/shared", "path": "shared-nodes.yaml"},
            "watched-proxy": {"type": "file", "path": "watched-proxy.yaml"},
        },
        "rule-providers": {
            "shared": {"type": "http", "url": f"{base}/shared", "path": "shared-rules.yaml",
                       "behavior": "domain"},
            "watched": {"type": "file", "path": "watched.yaml", "behavior": "domain"},
        },
        "rules": ["MATCH,DIRECT"],
    }
    fixtures = {"limited.yaml": PROVIDERS, "shared-rules.yaml": SHARED,
                "shared-nodes.yaml": PROVIDERS, "watched.yaml": RULES,
                "watched-proxy.yaml": PROVIDERS}
    prefix = ("python3", "-c", "import os, sys; os.umask(0o027); os.execvp(sys.argv[1], sys.argv[1:])")
    with controller["serving"](origin), controller["daemon"](
        binary, json.dumps(config), ctl, mixed, fixtures, prefix=prefix,
    ) as home:
        def refresh(provider, status, kind="proxies", timeout=3):
            result = controller["request"](ctl, "PUT", f"/providers/{kind}/{provider}", timeout=timeout)
            assert result[0] == status, (provider, result)
            return result[2]

        try:
            refresh("limited", 204)
        finally:
            origin.release.set()
        assert (home / "limited.yaml").read_bytes() == PROVIDERS
        refresh("shared", 503)
        assert (home / "shared-nodes.yaml").read_bytes() == PROVIDERS
        refresh("shared", 204, kind="rules")
        # The proxy still holds the old bytes and must not accept a 304 for the rejected payload.
        refresh("shared", 503)
        assert origin.validators == [None, '"fixture"', None], origin.validators
        assert (home / "shared-nodes.yaml").read_bytes() == PROVIDERS

        (home / "aging.yaml").write_bytes(PROVIDERS)
        older = time.time() - 60
        os.utime(home / "aging.yaml", (older, older))
        config["proxy-providers"]["aging"] = {
            "type": "http", "url": f"{base}/aging", "path": "aging.yaml", "interval": 15,
        }
        assert controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        assert origin.aging.wait(2, 2), origin.aging.value

        refresh("disk", 204)
        path = home / "nodes/deep/source.yaml"
        if os.name == "posix":
            assert stat.S_IMODE(path.parent.stat().st_mode) == 0o750
            assert stat.S_IMODE(path.stat().st_mode) == 0o640
            path.chmod(0o600)
        origin.nodes = PROVIDERS.replace(b"seed", b"next")
        refresh("disk", 204)
        assert path.read_bytes() == origin.nodes
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
            if os.geteuid() != 0:
                path.chmod(0o444)
                origin.nodes = PROVIDERS.replace(b"seed", b"denied")
                message = refresh("disk", 503)["message"]
                assert message.endswith("permission denied"), message
                assert path.read_bytes() != origin.nodes

        with controller["websocket"](ctl, "/logs?level=debug", auth=controller["BEARER"]) as receive:
            (home / "watched.yaml").write_bytes(RULES.replace(b"example", b"updated"))
            await_log(receive, "info", "[Provider] watched's content update")
            (home / "watched.yaml").write_bytes(RULES.replace(b"example", b"updated"))
            await_log(receive, "debug", "[Provider] watched's content doesn't change")
            (home / "watched-proxy.yaml").write_bytes(SHARED)
            await_log(receive, "error", "[Provider] watched-proxy pull error:")
    print(f"{binary}: resource permissions, clipped gzip, shared validator and watcher logs passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="*", default=["reference/mihomo/bin/mihomo", "target/debug/mahoro"])
    for binary in parser.parse_args().binaries:
        verify(binary)


if __name__ == "__main__":
    main()
