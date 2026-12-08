#!/usr/bin/env python3
"""Compare named dialer-proxy forwarding and connection tracking with mihomo."""

import argparse
from pathlib import Path
import runpy
import select
import socket
import socketserver
import urllib.parse

subscriptions = runpy.run_path(str(Path(__file__).with_name("proxy-subscription-parity.py")))
SocksRelay = subscriptions["SocksRelay"]
compare = subscriptions["compare"]
daemon = subscriptions["daemon"]
free_ports = subscriptions["free_ports"]
provider_state = subscriptions["provider_state"]
proxy_client = subscriptions["proxy_client"]
request = subscriptions["request"]
serving = subscriptions["serving"]
wait_until = subscriptions["wait_until"]
LOOPBACK = subscriptions["LOOPBACK"]


class Gateway(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline()
        if not line:
            return
        method, authority, version = line.split()
        assert method == b"CONNECT" and version.startswith(b"HTTP/")
        assert authority.decode() == self.server.destination
        while self.rfile.readline() not in (b"", b"\r\n"):
            pass
        with socket.create_connection((LOOPBACK, self.server.forward), timeout=4) as upstream:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            sockets = self.request, upstream
            while readable := select.select(sockets, (), (), 4)[0]:
                for source in readable:
                    data = source.recv(8192)
                    if not data:
                        return
                    target = upstream if source is self.request else self.request
                    target.sendall(data)


def dialer_proxy(binary):
    ctl, mixed, external, destination, missing_target = free_ports(5)
    gateway = socketserver.ThreadingTCPServer((LOOPBACK, 0), Gateway)
    gateway.destination = f"{LOOPBACK}:{external}"
    cases = {}
    with (
        serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)) as relay,
        serving(gateway) as gateway_port,
    ):
        gateway.forward = relay
        config = f"""
mixed-port: {mixed}
log-level: silent
proxies:
  - {{name: gateway, type: http, server: "{LOOPBACK}", port: {gateway_port}}}
  - {{name: static, type: socks5, server: "{LOOPBACK}", port: {external}, dialer-proxy: hop}}
proxy-providers:
  optional:
    type: inline
    payload:
      - {{name: missing, type: socks5, server: "{LOOPBACK}", port: {missing_target}, dialer-proxy: unknown}}
  nodes:
    type: inline
    dialer-proxy: overridden
    override:
      dialer-proxy: hop
    payload:
      - {{name: dynamic, type: socks5, server: "{LOOPBACK}", port: {external}}}
proxy-groups:
  - {{name: hop, type: select, proxies: [gateway]}}
  - {{name: choose, type: select, proxies: [static], use: [nodes]}}
rules: ["MATCH,choose"]
"""
        with daemon(binary, config, ctl, mixed):
            query = urllib.parse.urlencode({"url": f"http://{LOOPBACK}:{destination}/health", "timeout": 500})
            cases["missing dialer proxy fails the dial"] = request(ctl, "GET", f"/providers/proxies/optional/missing/healthcheck?{query}")
            assert cases["missing dialer proxy fails the dial"][0] == 503
            cases["provider reports effective override"] = provider_state(ctl, "nodes", ["dynamic"])
            assert cases["provider reports effective override"][2]["proxies"][0]["dialer-proxy"] == "hop"
            cases["static proxy reports upstream"] = request(ctl, "GET", "/proxies/static")
            cases["static proxy reports upstream"][2].pop("id")
            assert cases["static proxy reports upstream"][2]["dialer-proxy"] == "hop"
            for node in ("static", "dynamic"):
                assert request(ctl, "PUT", "/proxies/choose", body={"name": node})[0] == 204
                with proxy_client(mixed, destination, "http") as stream:
                    stream.sendall(b"ping")
                    with stream.makefile("rb") as result:
                        assert result.read(4) == b"pong"
                    status, _, active = request(ctl, "GET", "/connections")
                    assert status == 200 and len(active["connections"]) == 2, active
                    inner = next(conn for conn in active["connections"] if conn["chains"] == ["gateway", "hop"])
                    outer = next(conn for conn in active["connections"] if conn["chains"] == [node, "choose"])
                    assert inner["metadata"]["destinationPort"] == str(external)
                    assert inner["upload"] > 4 and inner["download"] > 4
                    assert outer["upload"] == 4 and outer["download"] == 4
                    cases[f"{node} inner connection"] = {
                        key: inner[key] for key in ("chains", "providerChains", "rule", "rulePayload")
                    } | {"type": inner["metadata"]["type"]}
                    cases[f"{node} outer connection"] = {
                        key: outer[key] for key in ("chains", "providerChains", "rule", "rulePayload")
                    }
                    cases[f"{node} close inner"] = request(ctl, "DELETE", f"/connections/{inner['id']}")
                    try:
                        assert stream.recv(1) == b""
                    except ConnectionResetError:
                        pass
                wait_until(
                    lambda: request(ctl, "GET", "/connections")[2]["connections"],
                    lambda active: not active,
                    "dialer-proxy connection remained after closure",
                )
            for variant, upstream in (("missing", "unknown"), ("circular", "static")):
                broken = config.replace("dialer-proxy: hop}", f"dialer-proxy: {upstream}}}")
                result = request(ctl, "PUT", "/configs", body={"payload": broken})
                assert result[0] == 400, result
                cases[f"reject {variant} dialer-proxy on reload"] = result
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    return bool(compare("named upstream", dialer_proxy(args.original), dialer_proxy(args.build), "Dialer proxy"))


if __name__ == "__main__":
    raise SystemExit(main())
