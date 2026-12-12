#!/usr/bin/env python3
"""Check configured DNS routes inside a local authenticated OpenVPN tunnel."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import tempfile


CASES = Path(__file__).resolve().parent
vpn = runpy.run_path(str(CASES / "openvpn-outbound-parity.py"))
wg = runpy.run_path(str(CASES / "wireguard-parity.py"))
LOCAL = "127.0.0.1"
V4_NAME = "ipv4.openvpn.fixture"
V6_NAME = "ipv6.openvpn.fixture"
TRUNCATED = "truncate.openvpn.fixture"
NAMESERVER = "openvpn.fixture"
RULE_NAME = "reroute.openvpn.fixture"
RULE_IP = "10.42.9.17"


class GlobalDNS(socketserver.BaseRequestHandler):
    def handle(self):
        packet, udp = self.request
        end = packet.index(b"\0", 12) + 5
        question = packet[12:end]
        self.server.questions.append(question)
        flags = 0x8183
        answer = b""
        if question[:-4] == self.server.rule_name:
            flags = 0x8180
            if question[-4:-2] == b"\0\1":
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(RULE_IP)
        reply = packet[:2] + struct.pack("!5H", flags, 1, bool(answer), 0, 0) + question + answer
        udp.sendto(reply, self.client_address)


def exercise(binary, flavor, fixture, protocol, transport):
    ctl, mixed = vpn["free_ports"](2)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-dns-")))
        process, details = stack.enter_context(vpn["peer"](fixture, transport, home, "dns"))
        fallback = home / "fallback.log"
        global_dns = socketserver.UDPServer((LOCAL, 0), GlobalDNS)
        global_dns.questions = []
        global_dns.rule_name = b"".join(bytes([len(label)]) + label.encode("ascii")
                                        for label in RULE_NAME.split(".")) + b"\0"
        guard_port = stack.enter_context(wg["serving"](global_dns))
        config = vpn["make_config"](mixed, details, transport, None)
        guard = f"{LOCAL}:{guard_port}"
        config["dns"] = {"enable": True, "ipv6": True, "nameserver": [guard],
                         "default-nameserver": [guard], "proxy-server-nameserver": [guard]}
        v4, v6 = details["targets"]
        nameserver = f"{protocol}://{v4['ip']}:{details['dns']}#DIRECT"
        options = config["proxies"][0]
        options.update({"remote-dns-resolve": True, "ping": 0, "ping-restart": 0})
        options["dns"] = [nameserver]
        if protocol == "tcp":
            # The first tunnel endpoint has no local DNS listener.
            options["dns"].insert(0, f"tcp://{v4['ip']}:15354")
        if protocol == "tls":
            config["hosts"][NAMESERVER] = v4["ip"]
            config["tls"] = {"custom-certifactes": [details["ca"]]}
            options["dns"] = [f"tls://{NAMESERVER}:{details['dot']}#DIRECT"]
        name = options["name"]
        config["rules"] = [
            *(f"DOMAIN,{host},{name}" for host in (V4_NAME, V6_NAME, TRUNCATED)),
            f"IP-CIDR,{v4['ip']}/32,{name},no-resolve", f"IP-CIDR,{RULE_IP}/32,{name}", "MATCH,REJECT",
        ]
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(vpn["daemon"](binary, json.dumps(config), ctl, mixed, env=env))
        vpn["reload"](ctl, config)
        peer_log = home / f"peer-{transport}.log"

        def tcp(host, port):
            with vpn["socks_tcp"](mixed, host, port) as sock:
                vpn["echo_tcp"](sock, b"resolved within the OpenVPN tunnel")

        tcp(v4["ip"], v4["tcp"])
        assert vpn["line"](process) == "authenticated"
        assert not peer_log.read_text(), "a literal destination issued a DNS request"
        tcp(V4_NAME, v4["tcp"])
        tcp(V6_NAME, v6["tcp"])
        wg["check_udp"](mixed, [dict(v4, ip=V4_NAME, answer=v4["ip"]),
                                dict(v6, ip=V6_NAME, answer=v6["ip"])])
        tcp(V4_NAME, v4["tcp"])
        if protocol == "udp":
            tcp(TRUNCATED, v4["tcp"])
        assert not global_dns.questions, ("tunnel names reached the global resolver", global_dns.questions)
        # The rule resolves to RULE_IP. The application dial must still resolve
        # this host inside the tunnel and use the echo service's address.
        tcp(RULE_NAME, v4["tcp"])
        wg["check_udp"](mixed, [dict(v4, ip=RULE_NAME, answer=v4["ip"])])
        assert global_dns.questions and all(
            question[:-4] == global_dns.rule_name for question in global_dns.questions
        ), global_dns.questions
        trace = peer_log.read_text().splitlines()
        for host, kind in [(V4_NAME, 1), (V6_NAME, 28)]:
            question = f"dns {protocol} {host}. {kind}"
            assert trace.count(question) == 1, (question, trace)
        if protocol == "udp":
            assert f"dns udp {TRUNCATED}. 1" in trace, trace
            assert f"dns tcp {TRUNCATED}. 1" in trace, trace
        assert f"dns {protocol} {RULE_NAME}. 1" in trace, trace
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    print(f"{flavor}: {protocol.upper()} DNS over OpenVPN {transport.upper()}, dual-stack TCP/UDP and cache verified", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--protocol", choices=("udp", "tcp", "tls"), action="append")
    parser.add_argument("--transport", choices=("tcp", "udp"), action="append")
    args = parser.parse_args()
    for flavor, candidate in [("go", args.original), ("native", args.build), ("front", args.front_door)]:
        if candidate:
            for transport in args.transport or ("tcp", "udp"):
                for protocol in args.protocol or ("udp", "tcp", "tls"):
                    exercise(str(candidate.resolve()), flavor, str(args.peer.resolve()), protocol, transport)


if __name__ == "__main__":
    main()
