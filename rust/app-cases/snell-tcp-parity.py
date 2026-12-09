#!/usr/bin/env python3
"""Check legacy Snell TCP outbounds against live mihomo listeners."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


tcp = runpy.run_path(str(Path(__file__).with_name("shadowsocks-tcp-parity.py")))
daemon, free_ports, proxy_client, read, request, serving = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
get_connection, snapshot = tcp["get_connection"], tcp["snapshot"]


def verify(binary, original, target_port, versions):
    variants = [(version, mode) for version in versions
                for mode in (("", "unshaped", "unsafe-raw") if version == 6 else ("", "http", "tls"))]
    ctl, mixed, relay_ctl, relay_mixed, *ports = free_ports(4 + len(variants))
    nodes, listeners = [], []
    for (version, mode), port in zip(variants, ports, strict=True):
        name = f"v{version}-{mode or 'plain'}"
        options = {"name": name, "type": "snell", "port": port, "psk": "snell-loopback-测试"}
        listener = options | {"listen": LOOPBACK, "version": version, "proxy": "Relay"}
        node = options | {"server": LOOPBACK}
        if version != 1 or mode:
            node["version"] = version
        if version == 6 and mode:
            listener["mode"] = mode
            node["mode"] = mode
        elif mode:
            listener["obfs-opts"] = {"mode": mode, "host": "fixture.test"}
            node["obfs-opts"] = {"mode": mode, **({"host": "fixture.test"} if version != 1 else {})}
        nodes.append(node)
        listeners.append(listener)
    names = [node["name"] for node in nodes]
    relay = f"""mixed-port: {relay_mixed}
mode: rule
find-process-mode: off
log-level: warning
proxies: [{{name: Relay, type: direct}}]
rules: ['MATCH,REJECT']
listeners: {json.dumps(listeners)}
"""
    client = f"""mixed-port: {mixed}
mode: rule
log-level: warning
proxies: {json.dumps(nodes)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]
rules: ['MATCH,Choose']
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-snell-tcp-") as home:
        fallback = Path(home, "fallback")
        with (daemon(original, relay, relay_ctl, relay_mixed),
              daemon(binary, client, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})):
            status, _, proxies = request(ctl, "GET", "/proxies")
            assert status == 200
            for name in names:
                info = proxies["proxies"][name]
                assert info["type"] == "Snell" and not info["udp"] and info["uot"], info
                assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with proxy_client(mixed, target_port, "socks5") as stream:
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    tracked = get_connection(ctl, stream, len(PAYLOAD), len(GREETING) + len(PAYLOAD))
                    assert tracked["chains"] == [name, "Choose"], tracked
                    assert any(
                        row["metadata"]["type"] == "Snell"
                        and row["metadata"]["inboundName"] == name
                        and row["metadata"]["destinationPort"] == str(target_port)
                        for row in snapshot(relay_ctl)["connections"]
                    )
                    stream.shutdown(socket.SHUT_WR)
                    assert not stream.recv(1)
                print(f"{binary}: {name} Snell TCP passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--versions", type=int, nargs="+", choices=(1, 3, 4, 5, 6), default=(1, 3))
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as resources:
        target = resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
        for binary in (original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), original, target, args.versions)


if __name__ == "__main__":
    main()
