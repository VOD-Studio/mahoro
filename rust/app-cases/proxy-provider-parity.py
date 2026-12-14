#!/usr/bin/env python3
"""Compare proxy provider controller responses and actual routed connections."""

import argparse
from contextlib import ExitStack, contextmanager
import datetime
import gzip
import hashlib
import http.server
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import subprocess
import tempfile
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
    # Mihomo rounds latency down to whole milliseconds and ignores zero for URLTest selection.
    health_delay = 0.01
    health_status = b"204 No Content"

    def read_greeting(self):
        greeting = self.rfile.read(2)
        if not greeting:
            return False
        assert greeting[0] == 5
        assert self.rfile.read(greeting[1]) == b"\x00"
        self.wfile.write(b"\x05\x00")
        return True

    def handle(self):
        if not self.read_greeting():
            return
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
            time.sleep(self.health_delay)
            self.wfile.write(b"HTTP/1.1 " + self.health_status + b"\r\nConnection: close\r\n\r\n")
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


class SubscriptionFeed(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        conditional = self.headers.get("If-None-Match")
        self.server.requests.append((self.path, conditional, self.headers.get("User-Agent"), self.headers.get_all("X-Feed")))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/nodes")
            self.end_headers()
            return
        status, etag, body, info = self.server.responses[self.path]
        if etag is not None and conditional == etag:
            status, body = 304, b""
        self.send_response(status)
        if etag is not None:
            self.send_header("ETag", etag)
        if info is not None:
            self.send_header("Subscription-Userinfo", info)
        if status == 200 and "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gzip.compress(body)
            self.send_header("Content-Encoding", "gzip")
        if status != 304:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextmanager
def loopback_certificate(host=None):
    with tempfile.TemporaryDirectory(prefix="mahoro-subscription-tls-") as temp:
        key = Path(temp, "key.pem")
        cert = Path(temp, "cert.pem")
        san = f"IP:{LOOPBACK}" + (f",DNS:{host}" if host else "")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=Mahoro Subscription Fixture", "-addext", f"subjectAltName={san}",
             "-addext", "basicConstraints=critical,CA:FALSE",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        yield cert, key


@contextmanager
def https_feed():
    with loopback_certificate() as (cert, key):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = http.server.ThreadingHTTPServer((LOOPBACK, 0), SubscriptionFeed)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        yield server, cert.read_text()


def http_providers(binary):
    ctl, mixed = free_ports(2)
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), SubscriptionFeed)
    server.requests = []
    cases = {}
    with (
        serving(server) as upstream,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks,
        https_feed() as (secure, certificate),
        serving(secure) as tls_port,
    ):
        first = nodes_yaml(socks, "remote-a")
        second = nodes_yaml(socks, "remote-b", "remote-c")
        info = "UpLoad = 17; download=20.9; TOTAL=5e3; expire=1893456000"
        initial_info = {"Upload": 17, "Download": 20, "Total": 5000, "Expire": 1893456000}
        server.responses = {
            "/nodes": (200, '"one"', first, info),
            "/periodic": (200, None, nodes_yaml(socks, "old"), None),
            "/warm": (503, None, b"", None),
        }
        secure.requests = []
        secure.responses = {"/secure": (200, None, nodes_yaml(socks, "encrypted-transport"), None)}
        url = f"http://{LOOPBACK}:{upstream}"
        ca = "\n".join("      " + line for line in certificate.splitlines())
        config = f"""
mixed-port: {mixed}
log-level: silent
etag-support: true
global-ua: proxy-provider-parity/1
tls:
  custom-certifactes:
    - |
{ca}
proxy-providers:
  remote:
    type: http
    url: "{url}/redirect"
    proxy: DIRECT
    header:
      X-Feed: [first, second]
  periodic:
    type: http
    url: "{url}/periodic"
    proxy: DIRECT
    interval: 1
  warm:
    type: http
    url: "{url}/warm"
    path: nodes/warm.yaml
  secure:
    type: http
    url: "https://{LOOPBACK}:{tls_port}/secure"
    proxy: DIRECT
proxy-groups:
  - {{name: remote-group, type: select, use: [remote]}}
rules: ["MATCH,remote-group"]
"""
        provider = "/providers/proxies/remote"
        with daemon(binary, config, ctl, mixed, {"nodes/warm.yaml": nodes_yaml(socks, "cached")}) as home:
            def snapshot(label, name, names):
                path = f"/providers/proxies/{name}"
                status, headers, value = wait_until(
                    lambda: request(ctl, "GET", path),
                    lambda result: result[0] == 200 and [proxy["name"] for proxy in result[2]["proxies"]] == names,
                    f"{name} did not load {names}",
                )
                normalize_provider(value)
                cases[label] = status, headers, value
                return value

            remote = snapshot("cold HTTP", "remote", ["remote-a"])
            assert remote["subscriptionInfo"] == initial_info
            snapshot("cold HTTPS", "secure", ["encrypted-transport"])
            snapshot("warm load", "warm", ["cached"])
            snapshot("periodic initial load", "periodic", ["old"])
            assert not any(path == "/warm" for path, *_ in server.requests)
            assert secure.requests[0][0] == "/secure"
            agent = "proxy-provider-parity/1"
            headers = ["first", "second"]
            assert ("/nodes", None, agent, headers) in server.requests
            key = hashlib.md5(f"{url}/redirect".encode(), usedforsecurity=False).hexdigest()
            cache = home / "proxies" / key
            assert cache.read_bytes() == first

            cases["conditional update"] = request(ctl, "PUT", provider)
            assert cases["conditional update"][0] == 204
            assert ("/nodes", '"one"', agent, headers) in server.requests
            assert cache.read_bytes() == first
            server.responses["/nodes"] = (200, '"two"', second, "download=99")
            cases["changed update"] = request(ctl, "PUT", provider)
            assert cases["changed update"][0] == 204 and cache.read_bytes() == second
            current = snapshot("changed HTTP snapshot", "remote", ["remote-b", "remote-c"])
            assert current["subscriptionInfo"] == {"Upload": 0, "Download": 99, "Total": 0, "Expire": 0}
            cases["group after HTTP update"] = request(ctl, "GET", "/proxies/remote-group")
            group = cases["group after HTTP update"][2]
            normalize_proxy(group)
            assert group["all"] == ["remote-b", "remote-c"]

            server.responses["/nodes"] = (503, None, b"", None)
            cases["status failure"] = request(ctl, "PUT", provider)
            assert cases["status failure"][0] == 503
            server.responses["/nodes"] = (200, '"invalid"', b"non-proxy: true", None)
            cases["payload failure"] = request(ctl, "PUT", provider)
            assert cases["payload failure"][0] == 503 and cache.read_bytes() == second
            snapshot("retained after failure", "remote", ["remote-b", "remote-c"])
            server.responses["/periodic"] = (200, None, nodes_yaml(socks, "new"), None)
            snapshot("interval update", "periodic", ["new"])

            prior_hits = sum(path == "/nodes" for path, *_ in server.requests)
            cases["reload with disk cache"] = request(ctl, "PUT", "/configs", body={"payload": config})
            assert cases["reload with disk cache"][0] == 204
            reloaded = snapshot("userinfo from disk cache", "remote", ["remote-b", "remote-c"])
            assert reloaded["subscriptionInfo"] == current["subscriptionInfo"]
            assert sum(path == "/nodes" for path, *_ in server.requests) == prior_hits
    return cases


def provider_reload(binary):
    ctl, mixed, destination = free_ports(3)
    server = http.server.ThreadingHTTPServer((LOOPBACK, 0), SubscriptionFeed)
    server.requests = []
    with (
        serving(server) as upstream,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks,
    ):
        info = {"Upload": 17, "Download": 20, "Total": 5000, "Expire": 1893456000}
        header = "upload=17; download=20; total=5000; expire=1893456000"
        server.responses = {
            f"/{key}": (200, None, nodes_yaml(socks, key), header) for key in ("remote", "migrated")
        }
        providers = {
            "disk": {"type": "file", "path": "disk.yaml"},
            "broken": {"type": "file", "path": "broken.yaml"},
            "local": {"type": "inline", "payload": [
                {"name": "local", "type": "socks5", "server": LOOPBACK, "port": socks}
            ]},
        }
        for key in ("remote", "migrated"):
            providers[key] = {"type": "http", "url": f"http://{LOOPBACK}:{upstream}/{key}",
                              "proxy": "DIRECT", "path": f"{key}.yaml"}
        config = {
            "mixed-port": mixed, "log-level": "silent", "proxy-providers": providers,
            "proxy-groups": [{"name": "choose", "type": "select", "use": list(providers)}],
            "rules": ["MATCH,choose"],
        }
        fixtures = {f"{name}.yaml": nodes_yaml(socks, name) for name in ("disk", "broken")}
        cases = {}
        with daemon(binary, json.dumps(config), ctl, mixed, fixtures), ExitStack() as stack:
            wait_until(lambda: request(ctl, "GET", "/proxies/choose")[2]["all"],
                       lambda members: members == list(providers), "provider routes did not initialize")
            sockets = {}
            for key in providers:
                assert request(ctl, "PUT", "/proxies/choose", body={"name": key})[0] == 204
                stream = stack.enter_context(proxy_client(mixed, destination, "http"))
                stream.sendall(b"ping")
                assert stream.recv(4) == b"pong"
                sockets[key] = stream
            ports = {str(stream.getsockname()[1]): key for key, stream in sockets.items()}

            def active():
                connections = request(ctl, "GET", "/connections")[2]["connections"] or []
                return {ports[row["metadata"]["sourcePort"]]: row["providerChains"]
                        for row in connections if row["metadata"]["sourcePort"] in ports}

            cases["before reload"] = active()
            assert cases["before reload"] == {key: [key, ""] for key in providers}
            providers["broken"]["path"] = "not-present.yaml"
            providers["migrated"] = {"type": "file", "path": "migrated.yaml"}
            cases["reload"] = request(ctl, "PUT", "/configs", body={"payload": json.dumps(config)})
            assert cases["reload"][0] == 204
            cases["after reload"] = wait_until(
                active, lambda values: set(values) == {"local", "broken"},
                "successful provider initialization should close only matching provider chains",
            )
            for key in ("remote", "disk", "migrated"):
                cases[f"closed {key} socket"] = sockets[key].recv(1) == b""
                assert cases[f"closed {key} socket"]
            for key in ("remote", "migrated"):
                body = request(ctl, "GET", f"/providers/proxies/{key}")[2]
                cases[f"cached header on {key}"] = body.get("subscriptionInfo")
                assert cases[f"cached header on {key}"] == info
        return cases


def health_checks(binary):
    ctl, mixed, destination = free_ports(3)
    cases = {}
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        url = f"http://{LOOPBACK}:80/health"
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  eager:
    type: file
    path: nodes/eager.yaml
    health-check: {{enable: true, url: "{url}", interval: 1, lazy: false, expected-status: 204}}
  lazy:
    type: inline
    payload:
      - {{name: lazy-node, type: socks5, server: "{LOOPBACK}", port: {socks}}}
    health-check: {{enable: true, url: "{url}", interval: 1, expected-status: 204}}
  manual:
    type: inline
    payload:
      - {{name: manual-node, type: socks5, server: "{LOOPBACK}", port: {socks}}}
    health-check: {{enable: false, url: "{url}", interval: 1, expected-status: 200}}
proxy-groups:
  - {{name: lazy-group, type: select, use: [lazy]}}
rules: ["MATCH,lazy-group"]
"""
        with daemon(binary, config, ctl, mixed, {"nodes/eager.yaml": nodes_yaml(socks, "eager-node")}) as home:
            def test_state(provider):
                status, _, value = request(ctl, "GET", f"/providers/proxies/{provider}")
                assert status == 200
                return value["proxies"][0]["extra"].get(url, {}) if value["proxies"] else {}

            def history(provider, count):
                return wait_until(
                    lambda: test_state(provider),
                    lambda state: len(state.get("history", ())) >= count,
                    f"{provider} did not record {count} checks",
                )

            def record(label, state):
                delay = state["history"][-1]["delay"]
                cases[label] = {"alive": state["alive"], "measured": delay > 0}

            record("non-lazy initial probe", history("eager", 1))
            record("lazy initial probe", history("lazy", 1))
            record("non-lazy repeated probe", history("eager", 2))
            before = test_state("lazy")
            cases["unused lazy provider skipped"] = len(before["history"])
            assert len(before["history"]) == 1
            assert not test_state("manual")
            with proxy_client(mixed, destination, "http") as stream:
                stream.sendall(b"ping")
                assert stream.recv(4) == b"pong"
            record("lazy repeats after real traffic", history("lazy", 2))

            cases["manual check on disabled schedule"] = request(ctl, "GET", "/providers/proxies/manual/healthcheck")
            mismatch = history("manual", 1)
            assert not mismatch["alive"]
            record("unexpected status recorded", mismatch)

            (home / "nodes" / "eager.yaml").write_bytes(nodes_yaml(socks, "replacement"))
            result = wait_until(
                lambda: request(ctl, "GET", "/providers/proxies/eager")[2],
                lambda value: value["proxies"][0]["name"] == "replacement" and
                value["proxies"][0]["extra"].get(url, {}).get("alive"),
                "the new provider member was not tested",
            )
            record("new file member probed", result["proxies"][0]["extra"][url])
    return cases


class SlowRelay(SocksRelay):
    health_delay = 0.12


class UnhealthyRelay(SocksRelay):
    health_status = b"503 Service Unavailable"


def health_routing(binary):
    ctl, mixed, url_test, fallback, balanced = free_ports(5)
    cases = {}
    with (
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as fast,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SlowRelay)) as slow,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), UnhealthyRelay)) as bad,
    ):
        url = f"http://{LOOPBACK}:80/health"
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  measured:
    type: inline
    payload:
      - {{name: bad, type: socks5, server: "{LOOPBACK}", port: {bad}}}
      - {{name: slow, type: socks5, server: "{LOOPBACK}", port: {slow}}}
      - {{name: fast, type: socks5, server: "{LOOPBACK}", port: {fast}}}
    health-check: {{enable: true, url: "{url}", expected-status: 204}}
proxy-groups:
  - {{name: quickest, type: url-test, tolerance: 1, use: [measured]}}
  - {{name: priority, type: fallback, use: [measured]}}
  - {{name: balanced, type: load-balance, strategy: round-robin, use: [measured]}}
rules:
  - "DST-PORT,{url_test},quickest"
  - "DST-PORT,{fallback},priority"
  - "DST-PORT,{balanced},balanced"
  - "MATCH,REJECT"
"""
        with daemon(binary, config, ctl, mixed):
            # The reference caches its selection, so read the group after every startup probe finishes.
            wait_until(
                lambda: request(ctl, "GET", "/providers/proxies/measured")[2]["proxies"],
                lambda proxies: len(proxies) == 3 and all(
                    proxy["extra"].get(url, {}).get("history") for proxy in proxies
                ),
                "the provider did not finish startup probes",
            )

            def selected(group, name):
                status, headers, proxy = wait_until(
                    lambda: request(ctl, "GET", f"/proxies/{group}"),
                    lambda result: result[0] == 200 and result[2]["now"] == name,
                    f"{group} did not select {name}",
                )
                normalize_proxy(proxy)
                return status, headers, proxy

            cases["URLTest picked shortest successful check"] = selected("quickest", "fast")
            cases["fallback rejected unexpected status"] = selected("priority", "slow")

            def connect(port):
                with proxy_client(mixed, port, "http") as stream:
                    stream.sendall(b"ping")
                    assert stream.recv(4) == b"pong"
                    stats = request(ctl, "GET", "/connections")[2]["connections"]
                    match = next(record for record in stats if record["metadata"]["sourcePort"] == str(stream.getsockname()[1]))
                    assert match["providerChains"] == ["measured", ""]
                    return match["chains"]

            cases["URLTest routes through fastest"] = connect(url_test)
            cases["fallback routes through first healthy"] = connect(fallback)
            cases["load balance routes through healthy members"] = sorted([connect(balanced), connect(balanced)])
            assert cases["URLTest routes through fastest"] == ["fast", "quickest"]
            assert cases["fallback routes through first healthy"] == ["slow", "priority"]
            assert cases["load balance routes through healthy members"] == [["fast", "balanced"], ["slow", "balanced"]]
    return cases


def group_probes(binary):
    ctl, mixed = free_ports(2)
    cases = {}
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        base = f"http://{LOOPBACK}:80"
        shared = base + "/shared"
        separate = base + "/separate"
        provider = base + "/provider"
        config = f"""
mixed-port: {mixed}
log-level: silent
proxy-providers:
  nodes:
    type: inline
    payload:
      - {{name: one, type: socks5, server: "{LOOPBACK}", port: {socks}}}
      - {{name: two, type: socks5, server: "{LOOPBACK}", port: {socks}}}
      - {{name: ignored, type: socks5, server: "{LOOPBACK}", port: {socks}}}
    health-check: {{enable: false, url: "{provider}", expected-status: 204}}
proxy-groups:
  - {{name: first, type: fallback, url: "{shared}", expected-status: 204, interval: 1, filter: "^one$", use: [nodes]}}
  - {{name: second, type: fallback, url: "{shared}", expected-status: 204, filter: "^two$", use: [nodes]}}
  - {{name: third, type: url-test, url: "{separate}", expected-status: 200, filter: "^one$", use: [nodes]}}
rules: ["MATCH,DIRECT"]
"""
        with daemon(binary, config, ctl, mixed):
            def probe_states():
                status, _, value = request(ctl, "GET", "/providers/proxies/nodes")
                assert status == 200 and value["testUrl"] == provider
                return {proxy["name"]: {url: result["alive"] for url, result in proxy["extra"].items()}
                        for proxy in value["proxies"]}

            states = wait_until(
                probe_states,
                lambda states: {provider, shared, separate} <= states["one"].keys() and
                {provider, shared} <= states["two"].keys() and provider in states["ignored"],
                "groups did not run their configured provider probes",
            )
            cases["shared URL merges group filters"] = {name: state[shared] for name, state in states.items() if shared in state}
            cases["separate URL keeps its expected status"] = {name: state[separate] for name, state in states.items() if separate in state}
            cases["provider URL checks every node"] = {name: state[provider] for name, state in states.items() if provider in state}
            assert cases["shared URL merges group filters"] == {"one": True, "two": True}, cases
            assert cases["separate URL keeps its expected status"] == {"one": False}, cases
            assert cases["provider URL checks every node"] == {"one": True, "two": True, "ignored": True}
            cases["group reports numeric expected status"] = request(ctl, "GET", "/proxies/third")
            group = cases["group reports numeric expected status"][2]
            normalize_proxy(group)
            assert group["expectedStatus"] == "200"
    return cases


def spaced_probes(binary):
    ctl, mixed = free_ports(2)
    provider = f"http://{LOOPBACK}:80/default"
    extra = f"http://{LOOPBACK}:80/filtered"
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as socks:
        config = {
            "mixed-port": mixed, "log-level": "silent",
            "proxy-providers": {"nodes": {
                "type": "inline",
                "payload": [{"name": name, "type": "socks5", "server": LOOPBACK, "port": socks}
                            for name in ("one", "two", "ignored")],
                "health-check": {"enable": True, "url": f"  {provider}  ", "expected-status": "204"},
            }},
            "proxy-groups": [
                {"name": "filtered", "type": "fallback", "url": f" {extra} ", "expected-status": "200",
                 "filter": "  ^one$ `   ` ^two$ `", "use": ["nodes"]},
            ],
            "rules": ["MATCH,DIRECT"],
        }
        with daemon(binary, json.dumps(config), ctl, mixed):
            def read_results():
                status, _, result = request(ctl, "GET", "/providers/proxies/nodes")
                assert status == 200 and result["testUrl"] == f"  {provider}  "
                return {proxy["name"]: {url: info["alive"] for url, info in proxy["extra"].items()}
                        for proxy in result["proxies"]}

            states = wait_until(
                read_results,
                lambda values: all(provider in state for state in values.values())
                and all(extra in values[key] for key in ("one", "two")),
                "provider did not use the trimmed probe addresses and filters",
            )
            assert states == {
                "one": {provider: True, extra: False},
                "two": {provider: True, extra: False},
                "ignored": {provider: True},
            }, states
            return states


def static_group_probes(binary):
    ctl, mixed, destination = free_ports(3)
    cases = {}
    with (
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as fast,
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SlowRelay)) as slow,
    ):
        def url(name):
            return f"http://{LOOPBACK}:80/{name}"

        config = f"""
mixed-port: {mixed}
log-level: silent
proxies:
  - {{name: fast, type: socks5, server: "{LOOPBACK}", port: {fast}}}
  - {{name: slow, type: socks5, server: "{LOOPBACK}", port: {slow}}}
proxy-groups:
  - {{name: eager, type: url-test, url: "{url('eager')}", proxies: [slow, fast], tolerance: 1, interval: 1, lazy: false}}
  - {{name: lazy, type: fallback, url: "{url('lazy')}", proxies: [fast], interval: 1}}
  - {{name: scheduled-selector, type: select, url: "{url('scheduled-selector')}", proxies: [fast], interval: 1, lazy: false}}
  - {{name: default-interval, type: fallback, url: "{url('default-interval')}", proxies: [fast]}}
  - {{name: manual, type: select, url: "{url('manual')}", proxies: [slow], timeout: 25}}
rules: ["MATCH,lazy"]
"""
        with daemon(binary, config, ctl, mixed):
            def snapshots(name):
                status, _, result = request(ctl, "GET", f"/providers/proxies/{name}")
                assert status == 200 and result["vehicleType"] == "Compatible" and result["proxies"]
                return {proxy["name"]: proxy["extra"].get(url(name), {}) for proxy in result["proxies"]}

            def history(name, count):
                return wait_until(
                    lambda: snapshots(name),
                    lambda entries: all(len(entry.get("history", [])) >= count for entry in entries.values()),
                    f"{name} did not record {count} probes",
                )

            def results(label, name, count=1):
                entries = history(name, count)
                cases[label] = {name: entry["alive"] for name, entry in entries.items()}
                return entries

            results("URLTest runs probes without use", "eager")
            result = request(ctl, "GET", "/proxies/eager")
            normalize_proxy(result[2])
            assert result[2]["now"] == "fast"
            cases["URLTest uses measured static proxies"] = result
            results("select accepts an explicit probe interval", "scheduled-selector")
            results("fallback uses the default probe interval", "default-interval")
            results("non-lazy static group refreshes", "eager", 2)

            lazy = history("lazy", 1)["fast"]
            cases["unused static group only runs initial probe"] = len(lazy["history"])
            assert len(lazy["history"]) == 1
            with proxy_client(mixed, destination, "http") as stream:
                stream.sendall(b"ping")
                assert stream.recv(4) == b"pong"
            results("actual traffic marks static group active", "lazy", 2)

            cases["select without interval has no startup probe"] = snapshots("manual")
            assert cases["select without interval has no startup probe"] == {"slow": {}}
            cases["manual compatible provider health endpoint"] = request(ctl, "GET", "/providers/proxies/manual/healthcheck")
            assert cases["manual compatible provider health endpoint"][0] == 204
            manual = results("static provider timeout applies", "manual")["slow"]
            assert not manual["alive"] and manual["history"][-1]["delay"] == 0
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--case", choices=("inline", "file", "http", "reload", "health",
                                          "routing", "group-probes", "spaced-probes", "static"))
    args = parser.parse_args()
    cases = {
        "inline": inline,
        "file": file_providers,
        "http": http_providers,
        "reload": provider_reload,
        "health": health_checks,
        "routing": health_routing,
        "group-probes": group_probes,
        "spaced-probes": spaced_probes,
        "static": static_group_probes,
    }
    selected = (args.case,) if args.case else cases
    return bool(sum(compare(name, cases[name](args.original), cases[name](args.build), "Proxy providers") for name in selected))


if __name__ == "__main__":
    raise SystemExit(main())
