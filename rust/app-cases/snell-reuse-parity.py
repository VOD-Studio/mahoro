#!/usr/bin/env python3
"""Verify that Snell reuses established TCP connections between requests."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


tcp = runpy.run_path(str(Path(__file__).with_name("shadowsocks-tcp-parity.py")))
daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "snapshot")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING = tcp["GREETING"]
get_connection = tcp["get_connection"]


def ingress(relay_ctl, name, target):
    matches = [entry["metadata"] for entry in snapshot(relay_ctl)["connections"]
               if entry["metadata"]["inboundName"] == name
               and entry["metadata"]["destinationPort"] == str(target)]
    assert len(matches) == 1, matches
    return matches[0]["sourcePort"]


def exchange(stream, payload):
    assert read(stream, len(GREETING)) == GREETING
    stream.sendall(payload)
    assert read(stream, len(payload)) == payload


def finish(stream):
    stream.shutdown(socket.SHUT_WR)
    assert stream.recv(1) == b""


def wait_for_close(ctl, source):
    for _ in range(100):
        entries = snapshot(ctl)["connections"] or []
        if all(entry["metadata"]["sourcePort"] != source for entry in entries):
            return
        time.sleep(0.02)
    raise AssertionError(f"connection for local port {source} did not close")


def verify(binary, original, primary, alternate, version, inbound):
    client_binary, relay_binary = (original, binary) if inbound else (binary, original)
    ctl, mixed, relay_ctl, relay_mixed, *ports = free_ports(7)
    listeners, nodes = [], []
    modes = ("default", "unshaped", "unsafe-raw") if version == 6 else ("plain", "http", "tls")
    for mode, port in zip(modes, ports, strict=True):
        options = {"name": mode, "type": "snell", "version": version, "psk": "snell-reuse-fixture", "port": port}
        if version == 6:
            options["mode"] = mode
        elif mode != "plain":
            options["obfs-opts"] = {"mode": mode, "host": "fixture.test"}
        listeners.append(options | {"listen": LOOPBACK, "proxy": "Relay"})
        nodes.append(options | {"server": LOOPBACK, "reuse": version != 2})
    names = [node["name"] for node in nodes]
    relay = f"""mixed-port: {relay_mixed}
mode: rule
log-level: warning
proxies: [{{name: Relay, type: direct}}]
rules: ['MATCH,REJECT']
listeners: {json.dumps(listeners)}
"""
    config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
proxies: {json.dumps(nodes)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]
rules: ['MATCH,Choose']
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-snell-reuse-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(relay_binary, relay, relay_ctl, relay_mixed, env=env),
              daemon(client_binary, config, ctl, mixed, env=env)):
            for name in names:
                assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with proxy_client(mixed, primary, "socks5") as stream:
                    exchange(stream, b"one")
                    carrier = ingress(relay_ctl, name, primary)
                    source = str(stream.getsockname()[1])
                    finish(stream)
                wait_for_close(ctl, source)
                with proxy_client(mixed, alternate, "socks5") as reused:
                    exchange(reused, b"two")
                    assert ingress(relay_ctl, name, alternate) == carrier
                    with proxy_client(mixed, primary, "socks5") as concurrent:
                        exchange(concurrent, b"concurrent")
                        assert ingress(relay_ctl, name, primary) != carrier
                        finish(concurrent)
                    exchange_tail = b"still active"
                    reused.sendall(exchange_tail)
                    assert read(reused, len(exchange_tail)) == exchange_tail
                    finish(reused)
                with proxy_client(mixed, primary, "socks5") as canceled:
                    payload = b"cancel"
                    exchange(canceled, payload)
                    canceled_carrier = ingress(relay_ctl, name, primary)
                    flow = get_connection(ctl, canceled, len(payload), len(GREETING) + len(payload))
                    assert request(ctl, "DELETE", "/connections/" + flow["id"])[0] == 204
                    wait_for_close(ctl, str(canceled.getsockname()[1]))
                with proxy_client(mixed, alternate, "socks5") as recovered:
                    exchange(recovered, b"after cancel")
                    assert ingress(relay_ctl, name, alternate) != canceled_carrier
                    finish(recovered)
                print(f"{binary}: {name} Snell v{version} reuse, concurrency and cancellation passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--versions", type=int, nargs="+", choices=(2, 4, 5, 6), default=(2,))
    parser.add_argument("--inbound", action="store_true", help="Run mihomo as the client and check the Rust listener")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as resources:
        primary, alternate = [resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
                              for _ in range(2)]
        for binary in (original, args.build, args.front_door):
            if binary:
                for version in args.versions:
                    verify(str(Path(binary).resolve()), original, primary, alternate, version, args.inbound)


if __name__ == "__main__":
    main()
