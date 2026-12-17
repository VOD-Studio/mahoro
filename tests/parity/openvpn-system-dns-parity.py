#!/usr/bin/env python3
"""Observe explicit OpenVPN system DNS and tunneled DNS in private Linux namespaces."""

import argparse
from collections import Counter
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
VPN = runpy.run_path(str((CASES / "openvpn-outbound-parity.py").resolve()))
SYSTEM = runpy.run_path(str((CASES / "dns-system-parity.py").resolve()))
MARKS = runpy.run_path(str((CASES / "outbound-routing-mark-parity.py").resolve()))
SYSTEM_IP = "192.0.2.53"
GLOBAL_GUARD = "127.0.0.2"
GLOBAL_MARK = 0x367C
TABLE = "mahoro_openvpn_system"
PUBLIC_DEFAULTS = SYSTEM["SYSTEM_DEFAULTS"]
BARE_HOSTS = {
    "bare-uppercase": "SYSTEM",
    "bare-fragment": "system#DIRECT",
}
UPSTREAMS = {
    "system": "system",
    "system-url": "system://#ignore-this-name",
    "system-url-authority": "system://ignored.private/resolver?profile=local#ignore-this-name",
    "dhcp-alias": "dhcp://system",
    "tunneled-udp": None,
    "tunneled-tcp": None,
    **BARE_HOSTS,
    "no-system-server": "system",
}


def observer():
    addresses = ", ".join((SYSTEM_IP, *PUBLIC_DEFAULTS))
    predicate = f"ip daddr {{ {addresses} }} meta l4proto {{ udp, tcp }} th dport 53"
    subprocess.run(
        ["nft", "-f", "-"], check=True, text=True, timeout=5,
        input=f"table inet {TABLE} {{ chain observe {{ type filter hook output priority filter; policy accept;\n"
              f'{predicate} counter comment "total";\n'
              f'{predicate} meta mark {GLOBAL_MARK} counter comment "marked";\n'
              "}\n}\n",
    )


def exercise(binary, flavor, peer_binary, kind, transport, resolv_conf, system_dns, tcp_dns, global_dns):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-system-")))
        bare_host = kind in BARE_HOSTS
        peer_profile = "dns-default-port" if bare_host else "dns"
        process, details = stack.enter_context(VPN["peer"](peer_binary, transport, home, peer_profile))
        ctl, mixed = VPN["free_ports"](2)
        v4 = details["targets"][0]
        system_dns.queries.clear()
        system_dns.ip_answer = tcp_dns.ip_answer = v4["ip"]
        global_dns.queries.clear()
        global_dns.ip_answer = v4["ip"]
        missing_system = kind == "no-system-server"
        resolv_conf.write_text("" if missing_system else f"nameserver {SYSTEM_IP}\n")
        direct = UPSTREAMS[kind] is not None and not bare_host
        protocol = "tcp" if kind == "tunneled-tcp" else "udp"
        upstream = UPSTREAMS[kind] or f"{protocol}://{v4['ip']}:{details['dns']}#DIRECT"
        options = {
            "remote-dns-resolve": True, "dns": [upstream], "ip-version": "ipv4",
            "ping": 0, "ping-restart": 0,
        }
        config = VPN["make_config"](mixed, details, transport, None)
        if bare_host:
            config["hosts"]["system"] = v4["ip"]
        config["proxies"][0].update(options)
        config["routing-mark"] = GLOBAL_MARK
        config["dns"] = {
            "enable": True, "nameserver": [GLOBAL_GUARD], "default-nameserver": [GLOBAL_GUARD],
        }
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        wire = json.dumps(config)
        config_file = home / "validate.yaml"
        config_file.write_text(wire)
        result = subprocess.run(
            [binary, "-d", str(home), "-f", str(config_file), "-t"], env=os.environ | env,
            capture_output=True, text=True, timeout=6,
        )
        assert result.returncode == 0, (kind, result.stdout, result.stderr)
        assert not fallback.exists() or not fallback.stat().st_size, fallback
        before = MARKS["counters"](TABLE)
        stack.enter_context(VPN["daemon"](binary, wire, ctl, mixed, env=env))
        VPN["reload"](ctl, config)
        host = "ipv4.openvpn.fixture"
        trunc = "trunc.openvpn.fixture" if direct else "truncate.openvpn.fixture"
        if missing_system:
            with VPN["socks_tcp"](mixed, v4["ip"], v4["tcp"]) as client:
                VPN["echo_tcp"](client, b"literal still reaches the OpenVPN echo service")
                with VPN["socks_tcp"](mixed, host, v4["tcp"]) as unresolved:
                    unresolved.settimeout(8)
                    with suppress(ConnectionResetError, BrokenPipeError):
                        unresolved.sendall(b"explicit system DNS has no server")
                        assert not unresolved.recv(1), "host resolved without a configured system DNS server"
                VPN["echo_tcp"](client, b"failed DNS did not close the tunnel")
        else:
            for name in (host, trunc, host):
                with VPN["socks_tcp"](mixed, name, v4["tcp"]) as client:
                    VPN["echo_tcp"](client, b"domain reached the OpenVPN IP echo service")
        assert VPN["line"](process) == "authenticated"
        trace = (home / f"peer-{transport}.log").read_text().splitlines()
        queries = Counter(line for line in trace if line.startswith("dns "))
        after = MARKS["counters"](TABLE)
        delta = {name: after[name] - before[name] for name in before}
        if missing_system:
            assert not system_dns.queries and not queries, (system_dns.queries, queries)
            assert delta == {"total": 0, "marked": 0}, delta
        elif direct:
            assert system_dns.queries == {("ipv4", "udp"): 1, ("trunc", "udp"): 1, ("trunc", "tcp"): 1}, system_dns.queries
            assert not queries, queries
            assert delta["total"] >= 3 and delta["total"] == delta["marked"], delta
        else:
            assert not system_dns.queries and delta == {"total": 0, "marked": 0}, (system_dns.queries, delta)
            expected = Counter({
                f"dns {protocol} ipv4.openvpn.fixture. 1": 1,
                "dns tcp truncate.openvpn.fixture. 1": 1,
            })
            if protocol == "udp":
                expected["dns udp truncate.openvpn.fixture. 1"] = 1
            assert queries == expected, queries
        assert not global_dns.queries, global_dns.queries
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    if missing_system:
        outcome = "explicit resolver emitted no DNS requests"
    elif direct:
        outcome = f"host DNS with routing mark {GLOBAL_MARK:#x}, TCP retry and cache passed"
    else:
        outcome = "DNS stays inside the tunnel, TCP and cache passed"
    print(f"{flavor}: {transport.upper()} {kind}: {outcome}", flush=True)


def isolated(args, cases=UPSTREAMS, run_case=exercise):
    if any(current == parent for current, parent in zip(SYSTEM["namespaces"](), args.isolated, strict=True)):
        raise RuntimeError("OpenVPN system DNS replay requires private mount and network namespaces")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-system-config-")))
        resolv_conf = root / "resolv.conf"
        resolv_conf.touch()
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
        subprocess.run(["ip", "addr", "add", f"{SYSTEM_IP}/32", "dev", "lo"], check=True, timeout=5)
        for address in PUBLIC_DEFAULTS:
            subprocess.run(["ip", "addr", "add", f"{address}/32", "dev", "lo"], check=True, timeout=5)
        subprocess.run(["mount", "--bind", str(resolv_conf), "/etc/resolv.conf"], check=True, timeout=5)
        observer()
        udp = socketserver.UDPServer((SYSTEM_IP, 53), SYSTEM["UdpDns"])
        tcp = socketserver.ThreadingTCPServer((SYSTEM_IP, 53), SYSTEM["TcpDns"])
        guard = socketserver.UDPServer((GLOBAL_GUARD, 53), SYSTEM["UdpDns"])
        tcp.queries = udp.queries = Counter()
        guard.queries = Counter()
        for listener in (tcp, udp, guard):
            stack.enter_context(SYSTEM["serving"](listener))
        for flavor, binary in (("go", args.original), ("native", args.build), ("front", args.front_door)):
            if binary:
                for transport in ("tcp", "udp"):
                    for kind in args.case or cases:
                        # UDP and the TCP retry share the same observer and answer.
                        run_case(str(binary.resolve()), flavor, str(args.peer.resolve()),
                                 kind, transport, resolv_conf, udp, tcp, guard)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--case", choices=UPSTREAMS, action="append")
    parser.add_argument("--isolated", nargs=2, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated:
        isolated(args)
        return
    subprocess.run([
        "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
        sys.executable, __file__, *sys.argv[1:], "--isolated", *SYSTEM["namespaces"](),
    ], check=True, timeout=90)


if __name__ == "__main__":
    main()
