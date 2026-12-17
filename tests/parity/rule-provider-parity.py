#!/usr/bin/env python3
"""Replay provider API and routing cases against two local daemon builds."""

import argparse
from contextlib import contextmanager
import gzip
import hashlib
import http.server
import datetime
import difflib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import time

controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
free_ports = controller["free_ports"]
proxy_client = controller["proxy_client"]
request = controller["request"]
serving = controller["serving"]
DnsTarget = controller["DnsTarget"]
LOOPBACK = controller["LOOPBACK"]


@contextmanager
def daemon(binary, config, control, mixed, *args, **kwargs):
    with controller["daemon"](binary, config, control, mixed, *args, **kwargs) as directory:
        # The reference can accept controller requests before forwarding is active.
        status, _, result = request(control, "PUT", "/configs", {"payload": config})
        assert status == 204, result
        yield directory


def provider_list(port):
    status, headers, body = request(port, "GET", "/providers/rules")
    assert status == 200, (status, body)
    timestamps = {}
    for name, provider in body["providers"].items():
        timestamps[name] = datetime.datetime.fromisoformat(provider.pop("updatedAt"))
    return (status, headers, body), timestamps


def wait_for_hits(port, index, target_hits=1):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        status, _, body = request(port, "GET", "/rules")
        assert status == 200
        hits = [rule["extra"]["hitCount"] for rule in body["rules"]]
        if hits[index] >= target_hits:
            return hits
        time.sleep(0.025)
    raise AssertionError(f"rule {index} missed: {hits}")


def inline(binary):
    control, mixed = free_ports(2)
    cases = {}
    with socket.socket() as backend:
        backend.bind((LOOPBACK, 0))
        backend.listen()
        backend.settimeout(5)
        target = backend.getsockname()[1]
        config = f"""
mixed-port: {mixed}
log-level: silent
rule-providers:
  domain/provider:
    type: inline
    behavior: domain
    format: mrs
    payload: ["+.example.test", "+.example.test", "invalid/domain", ""]
  classical:
    type: inline
    behavior: classical
    payload: ["DST-PORT,{target}", "MATCH", "RULE-SET,domain/provider"]
  source:
    type: inline
    behavior: ipcidr
    payload: ["127.0.0.1/32", "invalid"]
rules:
  - RULE-SET,domain/provider,REJECT
  - RULE-SET,classical,DIRECT
  - RULE-SET,source,REJECT,src
  - MATCH,DIRECT
"""
        with daemon(binary, config, control, mixed):
            cases["list"], before = provider_list(control)
            provider_path = "/providers/rules/domain%2Fprovider"
            cases["update denied"] = request(control, "PUT", provider_path, auth=None)
            cases["update unknown"] = request(control, "PUT", "/providers/rules/missing")
            cases["get known"] = request(control, "GET", provider_path)
            cases["get unknown"] = request(control, "GET", "/providers/rules/missing")
            cases["update encoded name"] = request(control, "PUT", provider_path + "/")
            cases["list after refresh"], after = provider_list(control)
            assert after["domain/provider"] > before["domain/provider"]
            assert after["classical"] == before["classical"]

            with proxy_client(mixed, target, "http") as client:
                upstream, _ = backend.accept()
                with upstream:
                    upstream.settimeout(5)
                    client.sendall(b"probe")
                    assert upstream.recv(5, socket.MSG_WAITALL) == b"probe"
                cases["classical routing"] = wait_for_hits(control, 1)
                snapshot = request(control, "GET", "/connections")[2]
                # The backend can close before the snapshot is taken. Check the rule hit independently.
                assert snapshot["uploadTotal"] >= 5

            with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
                domain = f"www.example.test:{target}"
                client.sendall(f"CONNECT {domain} HTTP/1.1\r\nHost: {domain}\r\n\r\n".encode())
                cases["domain routing"] = wait_for_hits(control, 0)

            cases["disable classical"] = request(control, "PATCH", "/rules/disable", {"1": True})
            with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
                endpoint = f"{LOOPBACK}:{target}"
                client.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
                cases["source routing"] = wait_for_hits(control, 2)

    cases.update(inline_dns_rules(binary))
    # These records contain the same rule but each process used a separately allocated backend port.
    for name in ("list", "list after refresh"):
        payload = cases[name][2]["providers"]["classical"]["payload"]
        index = payload.index(f"DST-PORT,{target}")
        payload[index] = "DST-PORT,<target port>"
    return cases


def inline_dns_rules(binary):
    control, mixed = free_ports(2)
    with serving(socketserver.ThreadingUDPServer((LOOPBACK, 0), DnsTarget)) as dns_port:
        config = f"""
mixed-port: {mixed}
log-level: silent
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver: ["udp://{LOOPBACK}:{dns_port}"]
rule-providers:
  ips:
    type: inline
    behavior: ipcidr
    payload: ["192.0.2.0/24"]
rules:
  - RULE-SET,ips,REJECT,no-resolve
  - RULE-SET,ips,REJECT
  - MATCH,DIRECT
"""
        with daemon(binary, config, control, mixed):
            hits = connect_for_hit(control, mixed, "lookup.example.test", 1)
            assert hits == [0, 1, 0], hits
            return {"IP matching uses real DNS only when requested": hits}


def wait_for_provider(port, name, count):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        result, _ = provider_list(port)
        if result[2]["providers"][name]["ruleCount"] == count:
            return result
        time.sleep(0.025)
    raise AssertionError(f"provider {name} did not reach {count} rules: {result}")


def file_providers(binary):
    control, mixed = free_ports(2)
    fixtures = {
        "rules/hosts.yaml": b"payload:\n  - '+.before.example.test'\n",
        "rules/ip.txt": b"# example\n192.0.2.0/24\ninvalid\n",
        "rules/compiled.mrs": (Path(__file__).resolve().parents[2] / "crates/mahoro-cli/tests/cases/convert-ruleset-domain-text.out")
            .joinpath("domains.mrs").read_bytes(),
    }
    config = f"""
mixed-port: {mixed}
log-level: silent
rule-providers:
  hosts:
    type: file
    behavior: domain
    path: rules/hosts.yaml
    payload: ["+.fallback.example.test"]
  networks:
    type: file
    behavior: ipcidr
    format: text
    path: rules/ip.txt
  compiled:
    type: file
    behavior: domain
    format: mrs
    path: rules/compiled.mrs
rules:
  - RULE-SET,hosts,REJECT
  - RULE-SET,compiled,REJECT
  - MATCH,DIRECT
"""
    cases = {}
    with daemon(binary, config, control, mixed, fixtures) as home:
        cases["initial"] = wait_for_provider(control, "hosts", 1)
        assert cases["initial"][2]["providers"]["compiled"]["ruleCount"] == 2
        assert cases["initial"][2]["providers"]["networks"]["ruleCount"] == 1

        path = home / "rules/hosts.yaml"
        path.write_text("missing-payload")
        cases["malformed update"] = request(control, "PUT", "/providers/rules/hosts")
        cases["retained rules after parse failure"] = wait_for_provider(control, "hosts", 1)
        cases["retained rules match"] = connect_for_hit(control, mixed, "a.before.example.test", 0)

        new_file = path.with_suffix(".tmp")
        new_file.write_text("rules:\n  - '+.after.example.test'\n  - 'another.example.test'\n")
        new_file.replace(path)
        cases["watch atomic replacement"] = wait_for_provider(control, "hosts", 2)
        cases["file updated"] = request(control, "PUT", "/providers/rules/hosts")
        cases["new rules match"] = connect_for_hit(control, mixed, "a.after.example.test", 0, hits=2)
        cases["MRS rules match"] = connect_for_hit(control, mixed, "example.com", 1)

        path.unlink()
        status, headers, body = request(control, "PUT", "/providers/rules/hosts")
        cases["missing file update"] = status, headers, {"message": body["message"].replace(str(home), "<config directory>")}
        cases["retained rules after read failure"] = wait_for_provider(control, "hosts", 2)
    return cases


def connect_for_hit(control, mixed, host, index, hits=1):
    with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
        target = f"{host}:80"
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        return wait_for_hits(control, index, hits)


class Feed(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((self.path, self.headers.get("If-None-Match"),
                                     self.headers.get("User-Agent"), self.headers.get_all("X-Feed")))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/rules")
            self.end_headers()
            return
        status, etag, body, compressed = self.server.responses[self.path]
        if etag and self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.end_headers()
            return
        self.send_response(status)
        if compressed and self.headers.get("Accept-Encoding") == "gzip":
            self.send_header("Content-Encoding", "gzip")
            body = gzip.compress(body)
        if etag:
            self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class ProxyFeed(Feed):
    protocol_version = "HTTP/1.1"

    def do_CONNECT(self):
        self.server.connects.append(self.path)
        self.send_response_only(200, "Connection established")
        self.end_headers()
        self.close_connection = False


def http_providers(binary):
    control, mixed = free_ports(2)
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), Feed)
    server.requests = []
    first = b"payload:\n  - '+.cold.example.test'\n"
    second = b"payload:\n  - '+.fresh.example.test'\n  - 'second.example.test'\n"
    limit = len(b"# comment\nallowed.example.test\n")
    server.responses = {
        "/rules": (200, '"one"', first, True),
        "/periodic": (200, None, b"before-periodic.example.test\n", False),
        "/limited": (200, None, b"# comment\nallowed.example.test\nblocked.example.test\n", False),
        "/warm": (503, None, b"", False),
    }
    proxy = http.server.ThreadingHTTPServer((LOOPBACK, 0), ProxyFeed)
    proxy.requests = []
    proxy.connects = []
    proxy.responses = {"/via-proxy": (200, None, b"proxied.example.test\n", False)}
    cases = {}
    with serving(server) as upstream, serving(proxy) as proxy_port:
        base = f"http://{LOOPBACK}:{upstream}"
        url = base + "/redirect"
        config = f"""
mixed-port: {mixed}
log-level: silent
global-ua: provider-parity/1
etag-support: true
proxies:
  - {{name: feed-proxy, type: http, server: "{LOOPBACK}", port: {proxy_port}}}
rule-providers:
  main:
    type: http
    url: "{url}"
    proxy: DIRECT
    behavior: domain
    header:
      X-Feed: ["first", "second"]
  periodic:
    type: http
    url: "{base}/periodic"
    behavior: domain
    format: text
    interval: 1
  limited:
    type: http
    url: "{base}/limited"
    behavior: domain
    format: text
    size-limit: {limit}
  proxied:
    type: http
    url: "{base}/via-proxy"
    proxy: feed-proxy
    behavior: domain
    format: text
  warm:
    type: http
    url: "{base}/warm"
    path: rules/warm.txt
    behavior: domain
    format: text
rules:
  - RULE-SET,main,REJECT
  - MATCH,DIRECT
"""
        with daemon(binary, config, control, mixed, {"rules/warm.txt": b"warm.example.test\n"}) as home:
            for provider in ("main", "limited", "periodic", "warm", "proxied"):
                cases["initial"] = wait_for_provider(control, provider, 1)
            assert not any(path == "/warm" for path, *_ in server.requests)
            assert proxy.connects == [f"{LOOPBACK}:{upstream}"], proxy.connects
            assert proxy.requests[0][0] == "/via-proxy"
            cache = home / "rules" / hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()
            assert cache.read_bytes() == first
            assert ("/rules", None, "provider-parity/1", ["first", "second"]) in server.requests
            cases["cold route"] = connect_for_hit(control, mixed, "a.cold.example.test", 0)
            cases["conditional 304"] = request(control, "PUT", "/providers/rules/main")
            assert ("/rules", '"one"', "provider-parity/1", ["first", "second"]) in server.requests
            assert cache.read_bytes() == first

            server.responses["/rules"] = (200, '"two"', second, True)
            cases["refresh changed response"] = request(control, "PUT", "/providers/rules/main")
            cases["updated"] = wait_for_provider(control, "main", 2)
            assert cache.read_bytes() == second
            cases["fresh route"] = connect_for_hit(control, mixed, "a.fresh.example.test", 0, hits=2)

            server.responses["/rules"] = (503, None, b"", False)
            cases["failed HTTP update"] = request(control, "PUT", "/providers/rules/main")
            assert cache.read_bytes() == second
            cases["retained after HTTP failure"] = wait_for_provider(control, "main", 2)
            server.responses["/rules"] = (200, '"broken"', b"missing-payload", False)
            cases["failed payload update"] = request(control, "PUT", "/providers/rules/main")
            assert cache.read_bytes() == second
            cases["retained after payload failure"] = wait_for_provider(control, "main", 2)

            server.responses["/periodic"] = (200, None, b"refresh-one.example.test\nrefresh-two.example.test\n", False)
            cases["interval refresh"] = wait_for_provider(control, "periodic", 2)
    return cases


def compare(name, expected, actual, category="Rule providers"):
    failed = 0
    assert expected.keys() == actual.keys()
    for case, value in expected.items():
        if actual[case] == value:
            continue
        failed += 1
        left = json.dumps(value, indent=2, sort_keys=True).splitlines()
        right = json.dumps(actual[case], indent=2, sort_keys=True).splitlines()
        print(f"FAIL {name}: {case}")
        print("\n".join(difflib.unified_diff(left, right, fromfile="mihomo", tofile="mahoro", lineterm="")))
    print(f"{category} {name} parity {len(expected) - failed}/{len(expected)}")
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--case", choices=("inline", "file", "http"))
    args = parser.parse_args()
    cases = {"inline": inline, "file": file_providers, "http": http_providers}
    selected = (args.case,) if args.case else cases
    return bool(sum(compare(name, cases[name](args.original), cases[name](args.build)) for name in selected))


if __name__ == "__main__":
    raise SystemExit(main())
