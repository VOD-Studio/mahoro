#!/usr/bin/env python3
"""Check OpenVPN synthetic DNS and DNS wire isolation against the pinned client."""

import argparse
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


ISOLATION = runpy.run_path(str(Path(__file__).with_name("openvpn-system-dns-parity.py")))
VPN = ISOLATION["VPN"]
CODES = ("success", "format_error", "server_failure", "name_error", "not_implemented", "refused")
CONTROLS = ("tunneled-udp", "system")


def validate(binary, config, home, env, error=""):
    path = home / "validate.yaml"
    path.write_text(json.dumps(config))
    result = subprocess.run(
        [binary, "-d", str(home), "-f", str(path), "-t"],
        env=os.environ | env, capture_output=True, text=True, timeout=6,
    )
    assert result.returncode == bool(error) and error in result.stdout + result.stderr, result


def check_udp(mixed, destination):
    def packet(host):
        return b"\0\0\0" + VPN["target"](host, destination["udp"]) + b"OpenVPN datagram"

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect((VPN["LOCAL"], mixed))
        client.settimeout(0.3)
        client.send(packet("ipv4.openvpn.fixture"))
        with suppress(socket.timeout):
            assert not client.recv(256), "a fallback DNS server resolved the UDP destination"
        client.settimeout(3)
        literal = packet(destination["ip"])
        client.send(literal)
        assert client.recv(256) == literal


def exercise(binary, flavor, peer_binary, kind, transport, resolv, system_dns, tcp_dns, guard):
    if kind in CONTROLS:
        ISOLATION["exercise"](binary, flavor, peer_binary, kind, transport, resolv,
                              system_dns, tcp_dns, guard)
        return
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-rcode-")))
        peer, details = stack.enter_context(VPN["peer"](peer_binary, transport, home, "dns"))
        ctl, mixed = VPN["free_ports"](2)
        destination = details["targets"][0]
        host = destination["ip"]
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        config = VPN["make_config"](mixed, details, transport, None)
        outbound = config["proxies"][0]
        outbound.update({
            "remote-dns-resolve": True, "ip-version": "ipv4", "ping": 0, "ping-restart": 0,
            "dns": [f"rcode://{kind}", f"udp://{host}:{details['dns']}#DIRECT", "system"],
        })
        guard_address = ISOLATION["GLOBAL_GUARD"]
        config["dns"] = {
            "enable": True, "nameserver": [guard_address], "default-nameserver": [guard_address],
        }
        for listener in (system_dns, tcp_dns, guard):
            listener.queries.clear()
            listener.ip_answer = host
        resolv.write_text(f"nameserver {ISOLATION['SYSTEM_IP']}\n")
        counters = ISOLATION["MARKS"]["counters"]
        table = ISOLATION["TABLE"]
        before = counters(table)
        if kind == "success" and transport == "tcp":
            outbound["dns"][0] = "rcode://unknown-openvpn-code"
            validate(binary, config, home, env, "unsupported RCode type: unknown-openvpn-code")
            outbound["dns"][0] = "rcode://success"
        validate(binary, config, home, env)
        stack.enter_context(VPN["daemon"](binary, json.dumps(config), ctl, mixed, env=env))
        VPN["reload"](ctl, config)
        with VPN["socks_tcp"](mixed, host, destination["tcp"]) as reachable:
            VPN["echo_tcp"](reachable, b"literal reaches the authenticated OpenVPN echo service")
            assert VPN["line"](peer) == "authenticated"
            with VPN["socks_tcp"](mixed, "ipv4.openvpn.fixture", destination["tcp"]) as unresolved:
                unresolved.settimeout(8)
                with suppress(ConnectionResetError, BrokenPipeError):
                    unresolved.sendall(b"synthetic DNS has no address records")
                    assert not unresolved.recv(1), "a fallback DNS server resolved the destination"
            VPN["echo_tcp"](reachable, b"the synthetic result leaves the tunnel open")
        check_udp(mixed, destination)
        assert counters(table) == before, (before, counters(table))
        assert not any(listener.queries for listener in (system_dns, tcp_dns, guard))
        queries = (home / f"peer-{transport}.log").read_text().splitlines()
        assert not any(line.startswith("dns ") for line in queries), queries
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    print(f"{flavor}: {transport.upper()} {kind}: no address records and no DNS egress", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--case", choices=(*CODES, *CONTROLS), action="append")
    parser.add_argument("--isolated", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated:
        ISOLATION["isolated"](args, (*CODES, *CONTROLS), exercise)
        return
    subprocess.run([
        "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
        sys.executable, __file__, *sys.argv[1:], "--isolated", *ISOLATION["SYSTEM"]["namespaces"](),
    ], check=True, timeout=200)


if __name__ == "__main__":
    main()
