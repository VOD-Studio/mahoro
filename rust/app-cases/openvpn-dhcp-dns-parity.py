#!/usr/bin/env python3
"""Check explicit OpenVPN DHCP DNS routing with a private interface and peers."""

import argparse
from collections import Counter
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
DHCP = runpy.run_path(str(CASES / "dns-dhcp-parity.py"))
VPN = runpy.run_path(str((CASES / "openvpn-outbound-parity.py").resolve()))
WG = runpy.run_path(str((CASES / "wireguard-parity.py").resolve()))
ISOLATION = runpy.run_path(str((CASES / "openvpn-system-dns-parity.py").resolve()))
MARKS = ISOLATION["MARKS"]
IFACE, CLIENT, SERVER = (DHCP[name] for name in ("CLIENT_IFACE", "CLIENT", "SERVER"))
TUNNEL_ADDRESS = "10.42.9.1"
GLOBAL_MARK, PROXY_MARK = 0x336C, 0x557C
TABLE = "mahoro_openvpn_dhcp"
PROFILES = ("interface", "named-proxy", "tunneled", "fragment")


class Offer(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        assert self.client_address == (CLIENT, 68), self.client_address
        assert query[:3] == b"\x01\x01\x06" and query[28:34] == DHCP["CLIENT_MAC"], query
        assert query[236:240] == DHCP["MAGIC"], query
        response = bytearray(300)
        response[:3] = b"\x02\x01\x06"
        response[4:8] = query[4:8]
        response[10:12] = b"\x80\x00"
        response[16:20] = socket.inet_aton(CLIENT)
        response[28:34] = query[28:34]
        response[236:240] = DHCP["MAGIC"]
        fields = (b"\x35\x01\x02\x36\x04" + socket.inet_aton(SERVER)
                  + b"\x06\x04" + socket.inet_aton(SERVER) + b"\xff")
        response[240:240 + len(fields)] = fields
        DHCP["event"]("discover", address=self.client_address[0])
        sock.sendto(response, (DHCP["LIMITED_BROADCAST"], 68))


def answer(packet, protocol, source):
    label = packet[13:13 + packet[12]].decode()
    DHCP["event"]("dns", label=label, protocol=protocol, source=source)
    reply = bytearray(DHCP["routing"]["response"](packet, TUNNEL_ADDRESS))
    if protocol == "udp" and label == "tcp-retry":
        reply[2] |= 2
    return reply


class UdpDns(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        sock.sendto(answer(query, "udp", self.client_address[0]), self.client_address)


class TcpDns(socketserver.BaseRequestHandler):
    def handle(self):
        size, = struct.unpack("!H", VPN["read"](self.request, 2))
        reply = answer(VPN["read"](self.request, size), "tcp", self.client_address[0])
        self.request.sendall(struct.pack("!H", len(reply)) + reply)


def observer(iface):
    rules = []
    for protocol in ("udp", "tcp"):
        predicate = f"ip daddr {SERVER} {protocol} dport 53"
        if protocol == "tcp":
            predicate += " tcp flags & (syn | ack) == syn"
        rules.append(f'{predicate} counter comment "{protocol}:total";')
        for mark in (GLOBAL_MARK, PROXY_MARK):
            rules.append(f'{predicate} oifname "{iface}" meta mark {mark} counter comment "{protocol}:{mark}";')
    lines = "\n".join(rules)
    subprocess.run(
        ["nft", "-f", "-"], check=True, text=True, timeout=5,
        input=f"table inet {TABLE} {{ chain observe {{ type filter hook output priority filter; policy accept;\n"
              f"{lines}\n}}\n}}\n",
    )


def check_config(binary, config, home, env):
    path = home / "validate.yaml"
    path.write_text(json.dumps(config))
    return subprocess.run(
        [binary, "-d", str(home), "-f", str(path), "-t"],
        env=os.environ | env, capture_output=True, text=True, timeout=6,
    )


def exercise(binary, flavor, fixture, kind, transport, events, guard, iface):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-dhcp-")))
        peer, details = stack.enter_context(VPN["peer"](fixture, transport, home, "dns"))
        ctl, mixed = VPN["free_ports"](2)
        v4 = details["targets"][0]
        assert v4["ip"] == TUNNEL_ADDRESS, details
        guard.queries.clear()
        guard.ip_answer = v4["ip"]
        config = VPN["make_config"](mixed, details, transport, None)
        config["routing-mark"] = GLOBAL_MARK
        config["dns"] = {
            "enable": True,
            "nameserver": [ISOLATION["GLOBAL_GUARD"]],
            "default-nameserver": [ISOLATION["GLOBAL_GUARD"]],
        }
        discovered = kind != "tunneled"
        upstream = f"dhcp://{iface}" if discovered else f"udp://{v4['ip']}:{details['dns']}#DIRECT"
        option = config["proxies"][0]
        option.update({
            "remote-dns-resolve": True, "ip-version": "ipv4", "ping": 0, "ping-restart": 0,
            "dns": [upstream],
        })
        if kind == "named-proxy":
            config["proxies"].append({
                "name": IFACE, "type": "direct", "interface-name": IFACE, "routing-mark": PROXY_MARK,
            })
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if kind == "interface" and transport == "tcp":
            # Go retains the fragment in the real interface name.
            option["dns"] = [f"dhcp://{IFACE}#DIRECT"]
            fragment_fallback = home / "fragment-fallback.log"
            fragment = check_config(binary, config, home, {"RUST_ANYTHING_FALLBACK_LOG": str(fragment_fallback)})
            assert fragment.returncode == 0, fragment
            used_fallback = fragment_fallback.exists() and bool(fragment_fallback.stat().st_size)
            assert not used_fallback, fragment_fallback
            option["dns"] = [upstream]
        wire = json.dumps(config)
        result = check_config(binary, config, home, env)
        assert result.returncode == 0, result
        before = MARKS["counters"](TABLE)
        since = len(events)
        stack.enter_context(VPN["daemon"](binary, wire, ctl, mixed, env=env))
        VPN["reload"](ctl, config)
        retry_name = "tcp-retry.openvpn.fixture" if discovered else "truncate.openvpn.fixture"
        for host in (v4["ip"], "ipv4.openvpn.fixture", retry_name, "ipv4.openvpn.fixture"):
            with VPN["socks_tcp"](mixed, host, v4["tcp"]) as client:
                VPN["echo_tcp"](client, b"resolved OpenVPN target reaches the tunnel echo service")
        udp_host = "udp-only.openvpn.fixture" if discovered else "ipv4.openvpn.fixture"
        WG["check_udp"](mixed, [dict(v4, ip=udp_host, answer=v4["ip"])])
        assert VPN["line"](peer) == "authenticated"
        trace = (home / f"peer-{transport}.log").read_text().splitlines()
        queries = Counter(line for line in trace if line.startswith("dns "))
        seen = events[since:]
        after = MARKS["counters"](TABLE)
        delta = {name: after[name] - before[name] for name in before}
        if discovered:
            assert not queries, queries
            assert [event for event in seen if event["event"] == "discover"] == [
                {"event": "discover", "address": CLIENT}
            ], seen
            assert Counter((event["label"], event["protocol"], event["source"])
                           for event in seen if event["event"] == "dns") == {
                ("ipv4", "udp", CLIENT): 1,
                ("tcp-retry", "udp", CLIENT): 1,
                ("tcp-retry", "tcp", CLIENT): 1,
                ("udp-only", "udp", CLIENT): 1,
            }, seen
            mark = PROXY_MARK if kind == "named-proxy" else GLOBAL_MARK
            counts = {"udp": 3, "tcp": 1}
            for proto, count in counts.items():
                assert delta[f"{proto}:total"] == delta[f"{proto}:{mark}"] == count, delta
        else:
            assert not seen and not any(delta.values()), (seen, delta)
            assert queries == {
                "dns udp ipv4.openvpn.fixture. 1": 1,
                "dns udp truncate.openvpn.fixture. 1": 1,
                "dns tcp truncate.openvpn.fixture. 1": 1,
            }, queries
        assert not guard.queries, guard.queries
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    route = f"host {iface} mark={mark:#x}" if discovered else "inside tunnel only"
    print(f"{flavor}: outer {transport.upper()}, {kind}, DNS {route}, UDP and TCP retry", flush=True)


def isolated(args):
    names = ISOLATION["SYSTEM"]["namespaces"]()
    if any(current == parent for current, parent in zip(names, args.isolated, strict=True)):
        raise RuntimeError("OpenVPN DHCP DNS replay requires private mount and network namespaces")
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-dhcp-config-")))
        resolv = directory / "resolv.conf"
        resolv.write_text(f"nameserver {ISOLATION['GLOBAL_GUARD']}\n")
        subprocess.run(["mount", "--bind", str(resolv), "/etc/resolv.conf"], check=True, timeout=5)
        # An actual veth with '#' in its name proves that the URL tail made it
        # to the DHCP client. Stripping the fragment would select a missing link.
        iface = f"{IFACE}#raw" if args.case == ["fragment"] else IFACE
        events, _, _ = stack.enter_context(DHCP["start_server"](str(Path(__file__).resolve()), iface))
        DHCP["ip"]("route", "replace", f"{SERVER}/32", "via", DHCP["ALT_SERVER"], "dev", DHCP["ALT_IFACE"])
        observer(iface)
        guard = socketserver.UDPServer((ISOLATION["GLOBAL_GUARD"], 53), ISOLATION["SYSTEM"]["UdpDns"])
        guard.queries = Counter()
        stack.enter_context(ISOLATION["SYSTEM"]["serving"](guard))
        for flavor, binary in (("go", args.original), ("native", args.build), ("front", args.front_door)):
            if binary:
                for transport in ("tcp", "udp"):
                    for kind in args.case or PROFILES:
                        exercise(str(binary.resolve()), flavor, str(args.peer.resolve()), kind,
                                 transport, events, guard, iface)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--case", choices=PROFILES, action="append")
    parser.add_argument("--isolated", nargs=2, help=argparse.SUPPRESS)
    parser.add_argument("--server", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.server:
        DHCP["mock_server"](args.server, Offer, UdpDns, TcpDns)
        return
    if not args.peer:
        parser.error("--peer is required")
    if args.isolated:
        isolated(args)
        return
    cases = args.case or PROFILES
    for selected in ([c for c in cases if c != "fragment"], [c for c in cases if c == "fragment"]):
        if not selected:
            continue
        options = ["--peer", args.peer, "--original", args.original]
        for name, path in (("--build", args.build), ("--front-door", args.front_door)):
            if path:
                options.extend((name, path))
        for case in selected:
            options.extend(("--case", case))
        subprocess.run([
            "unshare", "--user", "--map-root-user", "--mount", "--propagation", "private", "--net",
            sys.executable, __file__, *options, "--isolated", *ISOLATION["SYSTEM"]["namespaces"](),
        ], check=True, timeout=110)


if __name__ == "__main__":
    main()
