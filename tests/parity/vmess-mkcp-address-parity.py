#!/usr/bin/env python3
"""Compare VMess mKCP server address selection with both loopback families routable."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import tempfile


vmess = runpy.run_path(str(Path(__file__).with_name("vmess-inbound-parity.py")))
config, daemon, flows, free_ports, request, serving = (
    vmess[key] for key in ("config", "daemon", "flows", "free_ports", "request", "serving")
)
tunnel = vmess["mux"]["grpc"]["tunnel"]
V4, V6 = "127.0.0.1", "::1"
UUID = vmess["UUID"]


def exercise(client, server, target):
    ctl, mixed, server_ctl, server_mixed, port = free_ports(5)
    hosts = {"v6-first.test": [V6, V4], "v4-first.test": [V4, V6], "only4.test": V4, "only6.test": V6}
    cases = (
        ("ipv4", "v6-first.test", "Four"),
        ("IPV6", "v4-first.test", "Six"),
        ("ipv4-prefer", "v6-first.test", "Four"),
        ("ipv6-prefer", "v4-first.test", "Six"),
        ("ipv4-prefer", "only6.test", "Six"),
        ("ipv6-prefer", "only4.test", "Four"),
    )
    listeners = [{"type": "vmess", "name": name, "listen": ip, "port": port,
                  "users": [{"username": "user", "uuid": UUID}], "mkcp-config": {"enable": True}}
                 for name, ip in (("Four", V4), ("Six", V6))]
    proxies = [{"type": "vmess", "name": f"case-{index}", "server": host, "port": port,
                "network": "kcp" if index % 2 else "mkcp", "uuid": UUID, "ip-version": family,
                "alterId": 0, "cipher": "aes-128-gcm"} for index, (family, host, _) in enumerate(cases)]
    group = {"name": "Route", "type": "select", "proxies": [proxy["name"] for proxy in proxies]}
    server_config = config(server_mixed, ipv6=True, listeners=listeners, rules=["MATCH,DIRECT"])
    client_config = config(mixed, ipv6=True, hosts=hosts, proxies=proxies, rules=["MATCH,Route"],
                           **{"proxy-groups": [group], "dns": {"ipv6": True}})
    with ExitStack() as stack:
        fallback = Path(stack.enter_context(tempfile.TemporaryDirectory()), "fallback.log")
        env = {"SKIP_SYSTEM_IPV6_CHECK": "true", "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, server_config, server_ctl, server_mixed, env=env))
        stack.enter_context(daemon(client, client_config, ctl, mixed, env=env))
        for index, (preference, host, expected) in enumerate(cases):
            assert request(ctl, "PUT", "/proxies/Route", {"name": f"case-{index}"})[0] == 204
            before = {row["id"] for row in flows(server_ctl)}
            with tunnel(mixed, target, f"{host} {preference}".encode()):
                entries = [row["metadata"] for row in flows(server_ctl) if row["id"] not in before
                           and row["metadata"]["destinationPort"] == str(target)]
                assert [row["inboundName"] for row in entries] == [expected], (
                    preference, host, expected, entries,
                )
        assert not fallback.exists() or not fallback.read_bytes()
    print(f"{client} -> {server}: {len(cases)} mKCP address-family checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with serving(socketserver.ThreadingTCPServer((V4, 0), vmess["framing"]["TcpEcho"])) as target:
        exercise(original, original, target)
        for binary in args.binaries:
            exercise(str(Path(binary).resolve()), original, target)


if __name__ == "__main__":
    main()
