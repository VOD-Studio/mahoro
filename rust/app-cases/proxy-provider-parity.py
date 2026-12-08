#!/usr/bin/env python3
"""Compare proxy provider controller responses and actual routed connections."""

import argparse
import datetime
from pathlib import Path
import runpy
import socketserver
import time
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


def wait_until(read, ready, message):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        value = read()
        if ready(value):
            return value
        time.sleep(0.025)
    raise AssertionError(message)


def nodes_yaml(port, *names):
    proxies = [f'  - {{name: "{name}", type: socks5, server: "{LOOPBACK}", port: {port}}}' for name in names]
    return ("proxies:\n" + "\n".join(proxies) + "\n").encode()


def file_providers(binary):
    ctl, mixed, destination = free_ports(3)
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  disk:
    type: file
    path: nodes/active.yaml
  standby:
    type: file
    path: nodes/standby.yaml
    payload:
      - {{name: fallback, type: socks5, server: "{LOOPBACK}", port: {socks}}}
proxy-groups:
  - {{name: picked, type: select, use: [disk]}}
rules: ["MATCH,picked"]
"""
        cases = {}
        provider = "/providers/proxies/disk"
        group = "/proxies/picked"
        with daemon(binary, config, ctl, mixed, {"nodes/active.yaml": nodes_yaml(socks, "alpha", "beta")}) as home:
            path = home / "nodes" / "active.yaml"

            def get(label, endpoint):
                result = request(ctl, "GET", endpoint)
                cases[label] = result
                assert result[0] == 200
                return result[2]

            def wait_for_members(names):
                wait_until(
                    lambda: request(ctl, "GET", group)[2]["all"],
                    lambda members: members == names,
                    f"provider group did not load {names}",
                )

            wait_for_members(["alpha", "beta"])
            first = normalize_provider(get("disk snapshot", provider))
            assert abs(first.timestamp() - path.stat().st_mtime) < 0.001
            standby = get("missing file with payload", "/providers/proxies/standby")
            normalize_provider(standby)
            assert [proxy["name"] for proxy in standby["proxies"]] == ["fallback"]
            cases["missing file update"] = request(ctl, "PUT", "/providers/proxies/standby")
            assert cases["missing file update"][0] == 503
            error = cases["missing file update"][2]
            error["message"] = error["message"].replace(str(home), "<home>")

            cases["select beta"] = request(ctl, "PUT", group, body={"name": "beta"})
            assert cases["select beta"][0] == 204
            with proxy_client(mixed, destination, "http") as stream:
                stream.sendall(b"ping")
                assert stream.recv(4) == b"pong"
                cases["unchanged update"] = request(ctl, "PUT", provider)
                assert cases["unchanged update"][0] == 204
                tracked = request(ctl, "GET", "/connections")[2]["connections"]
                assert len(tracked) == 1
                cases["connection retained after unchanged update"] = tracked[0]["chains"]

                path.write_bytes(b"other: true\n")
                cases["invalid file update"] = request(ctl, "PUT", provider)
                assert cases["invalid file update"][0] == 503
                current = get("invalid file retains members", group)
                normalize_proxy(current)
                assert current["all"] == ["alpha", "beta"] and current["now"] == "beta"

                replacement = path.with_suffix(".new")
                replacement.write_bytes(nodes_yaml(socks, "beta", "gamma"))
                replacement.replace(path)
                wait_for_members(["beta", "gamma"])
                tracked = request(ctl, "GET", "/connections")[2]["connections"]
                assert len(tracked) == 1
                cases["connection retained after replacement"] = tracked[0]["chains"]
            current = get("group after rename", group)
            normalize_proxy(current)
            assert current["now"] == "beta"
            later = normalize_provider(get("file snapshot after rename", provider))
            assert later > first

            path.write_bytes(nodes_yaml(socks, "gamma"))
            wait_for_members(["gamma"])
            current = get("selection after removal", group)
            normalize_proxy(current)
            assert current["now"] == "gamma"
        return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--case", choices=("inline", "file"))
    args = parser.parse_args()
    cases = {"inline": inline, "file": file_providers}
    selected = (args.case,) if args.case else cases
    return bool(sum(compare(name, cases[name](args.original), cases[name](args.build), "Proxy providers") for name in selected))


if __name__ == "__main__":
    raise SystemExit(main())
