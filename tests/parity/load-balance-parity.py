#!/usr/bin/env python3
"""Compare load-balance affinity, liveness, and configuration through the daemon."""

import argparse
import base64
import http.client
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
from urllib.parse import urlencode


ctl = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
NODES = [f"node-{i}" for i in range(8)]
HEALTH_URL = f"http://{LOOPBACK}:80/health"


def verify(binary, relay, env=None):
    control, mixed, consistent, by_user, sticky, sticky_other_port, sticky_user, rr = (
        ctl["free_ports"](8)
    )
    nodes = "\n".join(
        f"      - {{name: {name}, type: socks5, server: {LOOPBACK}, port: {relay}}}"
        for name in NODES
    )
    config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
authentication: ["alice:local-password", "bob:local-password"]
skip-auth-prefixes: [127.0.0.2/31]
proxy-providers:
  nodes:
    type: inline
    health-check: {{enable: false, url: "{HEALTH_URL}"}}
    payload:
{nodes}
proxy-groups:
  - {{name: Consistent, type: load-balance, use: [nodes]}}
  - {{name: ByUser, type: load-balance, use: [nodes], hash-key: in-user}}
  - {{name: Sticky, type: load-balance, use: [nodes], strategy: sticky-sessions}}
  - {{name: StickyUser, type: load-balance, use: [nodes], strategy: sticky-sessions, hash-key: in-user}}
  - {{name: RoundRobin, type: load-balance, use: [nodes], strategy: round-robin}}
rules:
  - "DST-PORT,{consistent},Consistent"
  - "DST-PORT,{by_user},ByUser"
  - "DST-PORT,{sticky},Sticky"
  - "DST-PORT,{sticky_other_port},Sticky"
  - "DST-PORT,{sticky_user},StickyUser"
  - "DST-PORT,{rr},RoundRobin"
  - "MATCH,REJECT"
"""

    def request(method, path, body=None):
        return ctl["request"](control, method, path, body)

    def selected(port, group, host="target.example", user=None, source=None):
        if source is None:
            source = LOOPBACK if user else "127.0.0.2"
        dest = f"{host}:{port}"
        authorization = ""
        if user:
            credential = base64.b64encode(f"{user}:local-password".encode()).decode()
            authorization = f"Proxy-Authorization: Basic {credential}\r\n"
        with socket.create_connection((LOOPBACK, mixed), timeout=5, source_address=(source, 0)) as stream:
            stream.sendall(f"CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n{authorization}\r\n".encode())
            with stream.makefile("rb") as data:
                status = data.readline()
                assert b" 200 " in status, (group, status)
                http.client.parse_headers(data)
                stream.sendall(b"ping")
                assert data.read(4) == b"pong", (group, host)
            connections = request("GET", "/connections")[2]["connections"]
            peer_port = str(stream.getsockname()[1])
            conn = next(
                conn for conn in connections
                if conn["metadata"]["sourceIP"] == source
                and conn["metadata"]["sourcePort"] == peer_port
            )
            assert conn["metadata"]["inboundUser"] == (user or ""), conn
            assert conn["chains"][-1] == group and conn["providerChains"] == ["nodes", ""], conn
            return conn["chains"][0]

    def health(name, alive):
        query = urlencode({"url": HEALTH_URL, "timeout": 1200, "expected": 204 if alive else 201})
        request("GET", f"/providers/proxies/nodes/{name}/healthcheck?{query}")
        nodes = request("GET", "/providers/proxies/nodes")[2]["proxies"]
        node = next(node for node in nodes if node["name"] == name)
        assert node["extra"][HEALTH_URL]["alive"] is alive, (name, alive, node)

    with ctl["daemon"](binary, config, control, mixed, env=env):
        # A process-specific seed makes actual node IDs differ between the implementations.
        roots = [f"tenant{i}.co.uk" for i in range(24)]
        domain_nodes = [selected(consistent, "Consistent", f"first.{root}") for root in roots]
        assert len(set(domain_nodes)) > 1
        for root, node in zip(roots, domain_nodes):
            assert selected(consistent, "Consistent", f"second.{root}") == node
        ip_nodes = {selected(consistent, "Consistent", f"127.0.0.{i}") for i in range(10, 34)}
        assert len(ip_nodes) > 1
        for port, group in ((by_user, "ByUser"), (sticky_user, "StickyUser")):
            for user in ("alice", "bob"):
                assert len({selected(port, group, host, user) for host in roots}) == 1
            anonymous = {selected(port, group, host) for host in roots}
            assert len(anonymous) > 1
        sticky_node = selected(sticky, "Sticky", "first.team.github.io")
        assert selected(sticky_other_port, "Sticky", "second.team.github.io") == sticky_node
        assert selected(sticky, "Sticky", "third.team.github.io") == sticky_node

        assert [selected(rr, "RoundRobin") for _ in range(2)] == NODES[:2]
        health(NODES[2], False)
        assert selected(rr, "RoundRobin") == NODES[3]
        health(NODES[0], False)
        assert selected(rr, "RoundRobin") == NODES[4]
        for node in NODES[1:2] + NODES[3:]:
            health(node, False)
        for port, group in ((consistent, "Consistent"), (sticky, "Sticky"), (rr, "RoundRobin")):
            assert [selected(port, group) for _ in range(2)] == [NODES[0], NODES[0]]
        health(NODES[1], True)
        health(NODES[6], True)
        assert [selected(rr, "RoundRobin") for _ in range(2)] == [NODES[6], NODES[1]]
        assert all(
            selected(consistent, "Consistent", host) in (NODES[1], NODES[6]) for host in roots
        )

        for old, new, message in (
            ("strategy: round-robin", "strategy: ROUND-ROBIN", "unsupported strategy"),
            ("strategy: round-robin", "strategy: round-robin, hash-key: in-user", "does not hash"),
            ("hash-key: in-user", "hash-key: user", "unsupported hash-key"),
        ):
            code, _, body = request("PUT", "/configs", {"payload": config.replace(old, new, 1)})
            assert code == 400 and message in body["message"], (code, body)
    print(f"{binary}: affinity, round-robin health transitions, and config errors passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), ctl["SocksRelay"])
    with ctl["serving"](server) as relay:
        verify(args.original, relay)
        verify(args.build, relay)
        if args.front_door:
            with tempfile.TemporaryDirectory(prefix="mahoro-balance-") as directory:
                fallback = Path(directory, "fallback.jsonl")
                verify(args.front_door, relay, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
