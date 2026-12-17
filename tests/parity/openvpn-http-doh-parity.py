#!/usr/bin/env python3
"""Compare ordinary HTTP DoH requests inside an isolated OpenVPN tunnel."""

import argparse
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
ISOLATION = runpy.run_path(str((CASES / "openvpn-system-dns-parity.py").resolve()))
WG = runpy.run_path(str((CASES / "wireguard-parity.py").resolve()))
VPN = ISOLATION["VPN"]
PROFILES = ("default-port-and-path", "explicit-port-and-path", "encoded-path")
NAME = "openvpn.fixture"
HOSTS = ("ipv4.openvpn.fixture", "reroute.openvpn.fixture")
AFTER_CLOSE = "truncate.openvpn.fixture"


def exercise(binary, flavor, peer_binary, kind, transport, resolv, system_dns, tcp_dns, guard):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-http-doh-")))
        peer, details = stack.enter_context(VPN["peer"](peer_binary, transport, home, "dns-http"))
        ctl, mixed = VPN["free_ports"](2)
        destination = details["targets"][0]
        host = destination["ip"]
        configured = config_url(kind, details)
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        config = VPN["make_config"](mixed, details, transport, None)
        config["hosts"][NAME] = host
        config["proxies"][0].update({
            "remote-dns-resolve": True, "ip-version": "ipv4", "ping": 0, "ping-restart": 0,
            "dns": [configured],
        })
        guard_address = ISOLATION["GLOBAL_GUARD"]
        config["dns"] = {
            "enable": True, "nameserver": [guard_address], "default-nameserver": [guard_address],
        }
        resolv.write_text(f"nameserver {ISOLATION['SYSTEM_IP']}\n")
        for listener in (system_dns, tcp_dns, guard):
            listener.queries.clear()
            listener.ip_answer = host
        counters = ISOLATION["MARKS"]["counters"]
        table = ISOLATION["TABLE"]
        before = counters(table)
        wire = json.dumps(config)
        path = home / "validate.yaml"
        path.write_text(wire)
        checked = subprocess.run(
            [binary, "-d", str(home), "-f", str(path), "-t"],
            env=os.environ | env, capture_output=True, text=True, timeout=6,
        )
        assert checked.returncode == 0, checked
        stack.enter_context(VPN["daemon"](binary, wire, ctl, mixed, env=env))
        VPN["reload"](ctl, config)
        with VPN["socks_tcp"](mixed, host, destination["tcp"]) as ready:
            VPN["echo_tcp"](ready, b"literal connection establishes the tunnel")
            assert VPN["line"](peer) == "authenticated"
            with VPN["socks_tcp"](mixed, HOSTS[0], destination["tcp"]) as resolved:
                VPN["echo_tcp"](resolved, b"HTTP DoH resolves the TCP hostname")
            WG["check_udp"](mixed, [dict(destination, ip=name, answer=host) for name in reversed(HOSTS)])
            with VPN["socks_tcp"](mixed, AFTER_CLOSE, destination["tcp"]) as resolved:
                VPN["echo_tcp"](resolved, b"HTTP DoH opens a new connection after the server closes")
        trace = (home / f"peer-{transport}.log").read_text().splitlines()
        queries = Counter(line for line in trace if line.startswith("dns "))
        assert queries == {f"dns http {name}. 1": 1 for name in (*HOSTS, AFTER_CLOSE)}, queries
        requests = [line.split()[2] for line in trace if line.startswith("plain doh ")]
        assert len(requests) == 3 and requests[0] == requests[1] != requests[2], trace
        assert counters(table) == before, (before, counters(table))
        assert not any(listener.queries for listener in (system_dns, tcp_dns, guard))
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    print(f"{flavor}: {transport.upper()} {kind}: H1 GET, Basic auth, reuse and no host DNS", flush=True)


def config_url(kind, details):
    authority = f"http://doh%2Dfixture:local-doh-password@{NAME}"
    if kind == "default-port-and-path":
        return authority
    path = "/private%2Fdns%2Dquery" if kind == "encoded-path" else "/private/dns-query"
    return f"{authority}:{details['plain_doh']}{path}?discard=1#DIRECT&h3=true"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--case", choices=PROFILES, action="append")
    parser.add_argument("--isolated", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated:
        ISOLATION["isolated"](args, PROFILES, exercise)
        return
    subprocess.run([
        "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
        sys.executable, __file__, *sys.argv[1:], "--isolated", *ISOLATION["SYSTEM"]["namespaces"](),
    ], check=True, timeout=100)


if __name__ == "__main__":
    main()
