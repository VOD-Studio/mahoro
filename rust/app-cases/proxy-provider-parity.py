#!/usr/bin/env python3
"""Compare proxy provider controller responses and actual routed connections."""

import argparse
import datetime
from pathlib import Path
import runpy
import socketserver
import urllib.parse
import uuid

controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
compare = runpy.run_path(str(Path(__file__).with_name("rule-provider-parity.py")))["compare"]
daemon = controller["daemon"]
free_ports = controller["free_ports"]
proxy_client = controller["proxy_client"]
request = controller["request"]
serving = controller["serving"]
LOOPBACK = controller["LOOPBACK"]


class SocksRelay(socketserver.StreamRequestHandler):
    def handle(self):
        greeting = self.rfile.read(2)
        if not greeting:
            return
        assert greeting[0] == 5
        self.rfile.read(greeting[1])
        self.wfile.write(b"\x05\x00")
        connect = self.rfile.read(4)
        assert connect[:3] == b"\x05\x01\x00"
        if connect[3] == 3:
            self.rfile.read(self.rfile.read(1)[0])
        else:
            self.rfile.read({1: 4, 4: 16}[connect[3]])
        self.rfile.read(2)
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
        payload = self.rfile.read(4)
        if payload == b"HEAD":
            while self.rfile.readline() not in (b"\r\n", b""):
                pass
            self.wfile.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        elif payload == b"ping":
            self.wfile.write(b"pong")
            self.rfile.read()


def normalize_proxy(value):
    if "id" in value:
        value["id"] = f"uuid v{uuid.UUID(value['id']).version}"
    for snapshot in [value, *value["extra"].values()]:
        for item in snapshot.get("history", ()):
            datetime.datetime.fromisoformat(item["time"])
            item["time"] = "<test time>"
            if item["delay"] != 0:
                assert isinstance(item["delay"], int) and item["delay"] > 0
                item["delay"] = "<delay ms>"


def normalize_provider(value):
    stamp = datetime.datetime.fromisoformat(value["updatedAt"])
    if stamp.year != 1:
        value["updatedAt"] = "<updated at>"
    for proxy in value["proxies"]:
        normalize_proxy(proxy)
    return stamp


def inline(binary):
    ctl, mixed, destination = free_ports(3)
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        test_url = f"http://{LOOPBACK}:80/health"
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes/test:
    type: inline
    filter: "East"
    override:
      additional-prefix: Provider-
      udp: true
    health-check:
      enable: false
      url: "{test_url}"
      expected-status: 204
    payload:
      - {{name: "East/Node", type: socks5, server: "{LOOPBACK}", port: {socks}}}
      - {{name: "West", type: socks5, server: "{LOOPBACK}", port: {socks}}}
proxy-groups:
  - {{name: select, type: select, use: ["nodes/test"]}}
  - {{name: mixed, type: select, proxies: [DIRECT], use: ["nodes/test"]}}
rules: ["MATCH,mixed"]
"""
        cases = {}
        provider_path = "/providers/proxies/nodes%2Ftest"
        node_path = provider_path + "/Provider-East%2FNode"
        with daemon(binary, config, ctl, mixed):
            def get(label, method, path, **kwargs):
                result = request(ctl, method, path, **kwargs)
                cases[label] = result
                return result[2]

            for provider in get("provider list", "GET", "/providers/proxies")["providers"].values():
                normalize_provider(provider)
            before = normalize_provider(get("provider", "GET", provider_path))
            normalize_proxy(get("provider node", "GET", node_path))
            get("missing provider", "GET", "/providers/proxies/missing")
            get("missing node", "GET", provider_path + "/missing")
            get("provider node outside global registry", "GET", "/proxies/Provider-East%2FNode")
            get("auth required", "PUT", provider_path, auth=None)
            get("inline update", "PUT", provider_path + "/")
            after = normalize_provider(get("after update", "GET", provider_path))
            assert after > before
            normalize_proxy(get("provider group", "GET", "/proxies/select"))
            normalize_proxy(get("mixed group", "GET", "/proxies/mixed"))
            get("select provider member", "PUT", "/proxies/mixed", body={"name": "Provider-East/Node"})
            normalize_proxy(get("selection", "GET", "/proxies/mixed"))
            with proxy_client(mixed, destination, "http") as client:
                client.sendall(b"ping")
                assert client.recv(4) == b"pong"
                status, _, stats = request(ctl, "GET", "/connections")
                assert status == 200 and len(stats["connections"]) == 1
                active = stats["connections"][0]
                cases["dial trace"] = {key: active[key] for key in ("chains", "providerChains", "rule")}

            query = urllib.parse.urlencode({"url": test_url, "timeout": 3000, "expected": 204})
            body = get("individual health", "GET", node_path + "/healthcheck?" + query)
            assert body["delay"] > 0
            body["delay"] = "<delay ms>"
            get("provider health", "GET", provider_path + "/healthcheck")
            body = get("group delay", "GET", "/group/select/delay?" + query)
            assert list(body) == ["Provider-East/Node"] and body["Provider-East/Node"] > 0
            body["Provider-East/Node"] = "<delay ms>"
        return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    return bool(compare("proxy inline", inline(args.original), inline(args.build)))


if __name__ == "__main__":
    raise SystemExit(main())
