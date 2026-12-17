#!/usr/bin/env python3
"""Resolve OpenVPN destinations with a registered EasyTier DNS client on a private overlay."""

import argparse
from collections import Counter
from contextlib import ExitStack, suppress
from functools import partial
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
ISOLATION = runpy.run_path(str((CASES / "openvpn-system-dns-parity.py").resolve()))
EASY = runpy.run_path(str((CASES / "easytier-dns-parity.py").resolve()))
WG = runpy.run_path(str((CASES / "wireguard-parity.py").resolve()))
VPN = ISOLATION["VPN"]
PROFILES = ("named", "provider", "missing", "tunneled")
OVERLAY_HOST = "node-a.lab.net"
OVERLAY_PREFIX = "10.42.9.1/24"
STUN_DOMAINS = (
    "stun.easytier.cn", "stun.miwifi.com", "stun.chat.bilibili.com", "stun.hitv.com",
    "stun.hot-chilli.net", "stun.fitauto.ru", "fwa.lifesizecloud.com", "global.turn.twilio.com",
    "turn.cloudflare.com", "stun.voip.blackberry.com", "stun.radiojar.com", "stun-v6.easytier.cn",
)


def start_overlay(stack, original, listen, env):
    ctl, mixed, dns = VPN["free_ports"](3)
    config = json.loads(EASY["server_config"](mixed, listen, dns))
    config["proxies"][0]["ipv4"] = OVERLAY_PREFIX
    config["dns"]["nameserver-policy"] = {host: "rcode://name_error" for host in STUN_DOMAINS}
    stack.enter_context(VPN["daemon"](original, json.dumps(config), ctl, mixed, env=env))
    VPN["reload"](ctl, config)
    EASY["ready_answer"](ctl, "node-a", "10.42.9.1")


def client_overlay(mixed, listen, name):
    node = json.loads(EASY["overlay"]["client_config"](mixed, listen))["proxies"][0]
    node.update({
        "name": name, "ipv4": "10.42.9.2/24", "tld-dns-zone": "LAB.NET.",
    })
    return node


def validate(binary, config, home, env, error=""):
    path = home / "validate.yaml"
    path.write_text(json.dumps(config))
    result = subprocess.run(
        [binary, "-d", str(home), "-f", str(path), "-t"],
        env=os.environ | env, capture_output=True, text=True, timeout=8,
    )
    assert result.returncode == bool(error) and error in result.stdout + result.stderr, result


def exercise(binary, flavor, peer_binary, kind, transport, resolv, system_dns, tcp_dns, guard, *, original):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-easytier-")))
        vpn_peer, details = stack.enter_context(VPN["peer"](peer_binary, transport, home, "dns"))
        ctl, mixed, overlay_port = VPN["free_ports"](3)
        destination = details["targets"][0]
        host = destination["ip"]
        assert OVERLAY_PREFIX == f"{host}/24", details
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        for listener in (system_dns, tcp_dns, guard):
            listener.queries.clear()
            listener.ip_answer = host
        resolv.write_text(f"nameserver {ISOLATION['SYSTEM_IP']}\n")
        counters = ISOLATION["MARKS"]["counters"]
        table = ISOLATION["TABLE"]
        before = counters(table)
        if kind in ("named", "provider"):
            start_overlay(stack, original, overlay_port, env)

        config = VPN["make_config"](mixed, details, transport, None)
        guard_address = ISOLATION["GLOBAL_GUARD"]
        config["dns"] = {
            "enable": True, "nameserver": [guard_address], "default-nameserver": [guard_address],
            # Keep EasyTier's own STUN discovery local to the fixture.
            "nameserver-policy": {host: "rcode://name_error" for host in STUN_DOMAINS},
        }
        upstream = {
            "named": "ET://MiXeD/path?ignored=true#DIRECT",
            "provider": "easytier://%E7%8C%AB",
            "missing": "easytier://mixed",
            "tunneled": f"udp://{host}:{details['dns']}#DIRECT",
        }[kind]
        settings = config["proxies"][0]
        settings.update({
            "remote-dns-resolve": True, "ip-version": "ipv4", "ping": 0, "ping-restart": 0,
            "dns": [upstream],
        })
        name = "猫" if kind == "provider" else "MiXeD"
        if kind != "tunneled":
            node = client_overlay(mixed, overlay_port, name)
            if kind == "provider":
                config["proxy-providers"] = {"overlay": {"type": "inline", "payload": [node]}}
            else:
                config["proxies"].append(node)
        if kind == "named" and transport == "tcp":
            settings["dns"] = ["easytier://"]
            validate(binary, config, home, env, "missing EasyTier proxy name")
            settings["dns"] = [upstream]
        validate(binary, config, home, env)
        wire = json.dumps(config)
        daemon_home = stack.enter_context(VPN["daemon"](binary, wire, ctl, mixed, env=env))
        VPN["reload"](ctl, config)
        identity = daemon_home / "easytier" / name / "instance_id"
        assert not identity.exists(), identity

        def echo_hostname(domain):
            with VPN["socks_tcp"](mixed, domain, destination["tcp"]) as client:
                VPN["echo_tcp"](client, b"resolved address reaches the authenticated OpenVPN echo")

        echo_hostname(host)
        assert VPN["line"](vpn_peer) == "authenticated"
        if kind == "missing":
            with VPN["socks_tcp"](mixed, OVERLAY_HOST, destination["tcp"]) as unresolved:
                unresolved.settimeout(8)
                with suppress(ConnectionResetError, BrokenPipeError):
                    unresolved.sendall(b"registration name must match exactly")
                    assert not unresolved.recv(1), "the wrong EasyTier registration was used"
            assert not identity.exists(), identity
            echo_hostname(host)
        else:
            domain = "ipv4.openvpn.fixture" if kind == "tunneled" else OVERLAY_HOST
            EASY["until"](time.monotonic() + 25, lambda: echo_hostname(domain))
            WG["check_udp"](mixed, [dict(destination, ip=domain, answer=host)])
            assert identity.exists() == (kind != "tunneled"), identity
        trace = (home / f"peer-{transport}.log").read_text().splitlines()
        queries = Counter(line for line in trace if line.startswith("dns "))
        expected = {"dns udp ipv4.openvpn.fixture. 1": 1} if kind == "tunneled" else {}
        assert queries == expected, queries
        assert counters(table) == before, (before, counters(table))
        assert not any(listener.queries for listener in (system_dns, tcp_dns, guard)), [
            listener.queries for listener in (system_dns, tcp_dns, guard)
        ]
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    print(f"{flavor}: {transport.upper()} {kind}: correct DNS route and no host DNS", flush=True)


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
        run_case = partial(exercise, original=str(args.original.resolve()))
        ISOLATION["isolated"](args, PROFILES, run_case)
        return
    subprocess.run([
        "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
        sys.executable, __file__, *sys.argv[1:], "--isolated", *ISOLATION["SYSTEM"]["namespaces"](),
    ], check=True, timeout=180)


if __name__ == "__main__":
    main()
