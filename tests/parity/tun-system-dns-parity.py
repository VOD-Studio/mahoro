#!/usr/bin/env python3
"""Verify the TUN system-DNS blacklist inside private Linux mount and network namespaces."""

import argparse
from collections import Counter
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
system = runpy.run_path(str(CASES / "dns-system-parity.py"))
daemon, free_ports, namespaces, request, serving, UdpDns = (system[name] for name in (
    "daemon", "free_ports", "namespaces", "request", "serving", "UdpDns"))
LOOPBACK, DEFAULTS = system["LOOPBACK"], system["SYSTEM_DEFAULTS"]
DEVICE = "mbdns0"
FIRST, SECOND, EXPLICIT = "198.18.0.2", "198.18.0.6", "127.0.0.3"
IP6, IP6_TEXT = "fd34:2674::5", "FD34:2674:0:0:0:0:0:5"
ANSWERS = {FIRST: LOOPBACK, SECOND: "192.0.2.112", EXPLICIT: "192.0.2.113", IP6: "192.0.2.114"}


class UdpDns6(socketserver.UDPServer):
    address_family = socket.AF_INET6


def config(mixed, *, active=True, prefix="198.18.0.1/16", bad=False, dns=True, ipv6=False):
    tun = {"enable": active, "device": DEVICE, "stack": "gvisor", "auto-route": False,
           "auto-detect-interface": False, "dns-hijack": ["8.8.8.8" if bad else f"{EXPLICIT}:53"]}
    if ipv6:
        # The generated DNS address is the successor even outside the interface prefix.
        tun["inet6-address"] = ["fd34:2674::4/128"]
    return json.dumps({
        "ipv6": ipv6, "log-level": "warning", "find-process-mode": "off", "mixed-port": mixed,
        "tun": tun,
        "dns": {"enable": dns, "ipv6": False, "enhanced-mode": "redir-host", "fake-ip-range": prefix,
                "nameserver": ["system"], "default-nameserver": ["system"]},
        "rules": ["MATCH,DIRECT"],
    })


def write_resolv(path, address):
    path.write_text(f"nameserver {address}\n")


def active_link():
    return subprocess.run(["ip", "-j", "link", "show", DEVICE], capture_output=True).returncode == 0


def reload_config(ctl, payload):
    status, _, body = request(ctl, "PUT", "/configs?force=true", {"payload": payload})
    assert status == 204, (status, body)


def stop_tun(ctl):
    status, _, body = request(ctl, "PATCH", "/configs", {"tun": {"enable": False}})
    assert status == 204, (status, body)


def check_dns(ctl, servers, stage, address, *, enabled, link):
    upstream = servers[address]
    old = upstream.queries[stage, "udp"]
    code, _, body = request(ctl, "GET", f"/dns/query?name={stage}.fixture.test&type=A")
    response = (body.get("Answer") or [{}])[0].get("data")
    actual = (code, response, upstream.queries[stage, "udp"] - old, active_link())
    expected = (200, ANSWERS[address], 1, link) if enabled else (500, None, 0, link)
    assert actual == expected, (stage, actual, expected)


def lifecycle(binary, path, servers, env):
    ctl, mixed = free_ports(2)
    write_resolv(path, FIRST)
    with daemon(binary, config(mixed), ctl, mixed, env=env):
        check_dns(ctl, servers, "active-initial", FIRST, enabled=False, link=True)
        stop_tun(ctl)
        check_dns(ctl, servers, "stopped-same-resolver", FIRST, enabled=True, link=False)
        reload_config(ctl, config(mixed))
        check_dns(ctl, servers, "active-after-reload", FIRST, enabled=False, link=True)
        write_resolv(path, EXPLICIT)
        reload_config(ctl, config(mixed))
        check_dns(ctl, servers, "explicit-hijack-remains", EXPLICIT, enabled=True, link=True)

        replacement = "198.18.0.5/16"
        write_resolv(path, FIRST)
        reload_config(ctl, config(mixed, prefix=replacement, bad=True))
        check_dns(ctl, servers, "failed-start-releases-old", FIRST, enabled=True, link=False)
        write_resolv(path, SECOND)
        reload_config(ctl, config(mixed, prefix=replacement, bad=True))
        check_dns(ctl, servers, "failed-start-skips-new", SECOND, enabled=True, link=False)
        reload_config(ctl, config(mixed, prefix=replacement))
        check_dns(ctl, servers, "replacement-blocks-new", SECOND, enabled=False, link=True)
        write_resolv(path, FIRST)
        reload_config(ctl, config(mixed, prefix=replacement))
        check_dns(ctl, servers, "replacement-allows-old", FIRST, enabled=True, link=True)
    assert not active_link()
    print(f"{binary}: TUN system DNS lifecycle, recreation and explicit hijack passed", flush=True)


def ipv6_address(binary, path, servers, env):
    ctl, mixed = free_ports(2)
    write_resolv(path, IP6_TEXT)
    with daemon(binary, config(mixed, ipv6=True), ctl, mixed, env=env):
        check_dns(ctl, servers, "ipv6-canonical-address", IP6, enabled=False, link=True)
        stop_tun(ctl)
        check_dns(ctl, servers, "ipv6-released", IP6, enabled=True, link=False)
    print(f"{binary}: IPv6 address canonicalization and release passed", flush=True)


def implicit_system(binary, path, servers, echo, env):
    ctl, mixed = free_ports(2)
    write_resolv(path, FIRST)
    with daemon(binary, config(mixed, dns=False), ctl, mixed, env=env):
        # A listening SOCKS socket can acknowledge CONNECT before the reference starts routing.
        # Check forwarding to a literal address so readiness does not warm the system DNS cache.
        deadline = time.monotonic() + 5
        while True:
            try:
                system["routing"]["direct"]["expect_tcp"](mixed, LOOPBACK, echo, LOOPBACK)
                assert active_link(), "the TUN listener has not started"
                break
            except (AssertionError, OSError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)

        def query(stage):
            system["routing"]["direct"]["expect_tcp"](mixed, f"{stage}.fixture.test", echo, LOOPBACK)
            return servers[FIRST].queries[stage, "udp"], sum(servers[addr].queries[stage, "udp"] for addr in DEFAULTS)

        generated, default = query("implicit-default")
        assert generated == 0 and default > 0, (generated, default)
        stop_tun(ctl)
        assert query("implicit-discovered") == (1, 0)
        reload_config(ctl, config(mixed, dns=False))
        assert active_link() and query("implicit-keeps-known") == (1, 0)
    assert not active_link()
    print(f"{binary}: implicit system resolver uses defaults and keeps known endpoints on reload", flush=True)


def isolated(args):
    if any(current == parent for current, parent in zip(namespaces(), args.isolated, strict=True)):
        raise RuntimeError("the TUN fixture requires private mount and network namespaces")
    with tempfile.TemporaryDirectory(prefix="mahoro-tun-system-dns-") as temporary, ExitStack() as stack:
        directory = Path(temporary)
        fixture = directory / "resolv.conf"
        fixture.touch()
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        subprocess.run(["mount", "--bind", str(fixture), "/etc/resolv.conf"], check=True)
        servers = {}
        for address, answer in (ANSWERS | dict.fromkeys(DEFAULTS, LOOPBACK)).items():
            ipv6 = ":" in address
            subprocess.run(["ip", "-6" if ipv6 else "-4", "addr", "add",
                            f"{address}/{128 if ipv6 else 32}", "dev", "lo"], check=True)
            server = (UdpDns6 if ipv6 else socketserver.UDPServer)((address, 53), UdpDns)
            server.ip_answer, server.queries = answer, Counter()
            stack.enter_context(serving(server))
            servers[address] = server
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), system["routing"]["direct"]["TcpPeer"],
        )))
        binaries = [args.original] if args.reference_only else [args.original, args.build, args.front_door]
        for index, binary in enumerate(filter(None, binaries)):
            binary = str(Path(binary).resolve())
            fallback = directory / f"fallback-{index}"
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            lifecycle(binary, fixture, servers, env)
            ipv6_address(binary, fixture, servers, env)
            implicit_system(binary, fixture, servers, echo, env)
            assert not fallback.exists() or not fallback.read_bytes(), fallback
            for server in servers.values():
                server.queries.clear()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--isolated", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated:
        isolated(args)
        return
    subprocess.run(["unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
                    "--pid", "--fork", "--kill-child", "--mount-proc", sys.executable, __file__,
                    *sys.argv[1:], "--isolated", *namespaces()], check=True)


if __name__ == "__main__":
    main()
