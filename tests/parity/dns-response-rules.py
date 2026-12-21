#!/usr/bin/env python3
"""Exercise Mahoro-only DNS response rules over UDP and a persistent TCP connection."""

import argparse
from collections import Counter
from contextlib import ExitStack
import ipaddress
from pathlib import Path
import runpy
import socket
import socketserver
import struct


policy = runpy.run_path(str(Path(__file__).with_name("dns-policy-parity.py")))
dns = policy["dns"]
socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = dns["LOOPBACK"]
ENV = {"SKIP_SYSTEM_IPV6_CHECK": "1"}


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, server = self.request
        end = dns["name_end"](wire, 12)
        kind, klass = struct.unpack_from("!2H", wire, end)
        name = wire[12:end - 1].lower()
        self.server.seen[name, kind] += 1
        answer = b""
        if kind == 1:
            answer = socket.inet_aton(LOOPBACK if name == b"\x04echo\x04test" else self.server.ip)
        elif kind == 28 and name != b"\x04echo\x04test":
            answer = socket.inet_pton(socket.AF_INET6, "2001:db8::80")
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, bool(answer), 0, 0)
        if answer:
            answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, klass, 120, len(answer)) + answer
        server.sendto(header + wire[12:end + 4] + answer, self.client_address)


def upstream(stack, ip):
    server = socketserver.UDPServer((LOOPBACK, 0), Upstream)
    server.ip = ip
    server.seen = Counter()
    server.port = stack.enter_context(dns["serving"](server))
    return server


def exercise(binary, primary, special, echo):
    ctl, mixed, listen = dns["free_ports"](3)
    base = f"""
mixed-port: {mixed}
ipv6: true
log-level: warning
mode: rule
rules: ['DOMAIN,echo.test,DIRECT', 'MATCH,REJECT']
hosts:
  hosts.test: 192.0.2.14
  alias.test: fixed.test
rule-providers:
  Dynamic:
    type: file
    path: ./dynamic.txt
    format: text
    behavior: domain
  Classic:
    type: inline
    behavior: classical
    payload: ['DOMAIN,classic.test']
  IpOnly:
    type: inline
    behavior: ipcidr
    payload: [192.0.2.0/24]
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  use-system-hosts: false
  ipv6: true
  enhanced-mode: redir-host
  nameserver: [{LOOPBACK}:{primary.port}]
  default-nameserver: [{LOOPBACK}:{primary.port}]
  nameserver-policy:
    'selected.test': {LOOPBACK}:{special.port}
"""
    rules = """  response-rules:
    - {domain: '+.video.test', types: [aaaa, HTTPS, SVCB, 65401], action: nodata}
    - {domain: watch.video.test, types: [28], action: refused}
    - {domain: refused.test, action: REFUSED}
    - {domain: hosts.test, action: refused}
    - {domain: fixed.test, action: fixed, address: 192.0.2.8, ttl: 37}
    - {domain: fixed.test, action: fixed, address: '2001:db8::9', ttl: 71}
    - {geosite: cn, types: [TYPE65402], action: refused}
    - {rule-set: Dynamic, action: refused}
    - {rule-set: Classic, action: nodata}
    - {domain: selected.test, action: forward}
    - {domain: selected.test, action: refused}
"""
    fixtures = {
        "GeoSite.dat": policy["geosite"]("CN", ("geo.test",)),
        "dynamic.txt": b"old.test\n",
    }
    with dns["daemon"](binary, base, ctl, mixed, fixtures, env=ENV) as home, ExitStack() as stack:
        warm = dns["question"]("watch.video.test", 28)
        assert dns["decode"](dns["wait_for_dns"](listen, warm), warm)[1][0][0] == 28
        client = stack.enter_context(socket.create_connection((LOOPBACK, listen), timeout=3))

        def both(name, kind, *, code=0, ip=None, ttl=None, rd=True, edns=0):
            results = []
            for tcp in (False, True):
                wire = dns["question"](name, kind, identifier=91 + tcp, edns=edns)
                if not rd:
                    wire = wire[:2] + b"\0\0" + wire[4:]
                response = dns["tcp_query"](client, wire) if tcp else dns["udp_query"](listen, wire)
                flags, answers, extra = dns["decode"](response, wire)
                assert flags == 0x8480 | (rd << 8) | code, (name, kind, hex(flags))
                assert extra == ([(41, edns, 0x8000, b"")] if edns else []), extra
                if ip is None:
                    assert not answers, (name, kind, answers)
                    continue
                assert len(answers) == 1 and answers[0][:2] == (kind, 1), (name, answers)
                actual = ipaddress.ip_address(answers[0][-1])
                assert actual in ipaddress.ip_network(ip), (name, kind, actual)
                if ttl is not None:
                    assert answers[0][2] == ttl, answers
                results.append(str(actual))
            if results:
                assert results[0] == results[1], results
                return results[0]

        def reload(config, invalid=None):
            status, _, body = dns["request"](ctl, "PUT", "/configs", {"payload": config})
            if invalid:
                assert status == 400 and invalid in body["message"], (status, body)
            else:
                assert status == 204, (status, body)

        def counts():
            return primary.seen.total(), special.seen.total()

        # Omission: the TCP query shares the warm UDP answer; Hosts still wins.
        both("watch.video.test", 28, ip="2001:db8::80")
        both("hosts.test", 1, ip="192.0.2.14", ttl=10)
        assert counts() == (1, 0), counts()
        reload(base + rules)
        both("watch.video.test", 28)
        both("VIDEO.test", 65, edns=1232)
        both("watch.video.test", 64)
        both("watch.video.test", 65401)
        both("refused.test", 1, code=5, rd=False)
        both("geo.test", 65402, code=5)
        both("classic.test", 1)
        both("old.test", 1, code=5)
        both("hosts.test", 1, ip="192.0.2.14", ttl=10)
        both("fixed.test", 1, ip="192.0.2.8", ttl=37)
        both("fixed.test", 28, ip="2001:db8::9", ttl=71)
        alias = dns["question"]("alias.test")
        records = dns["decode"](dns["udp_query"](listen, alias), alias)[1]
        assert [r[0] for r in records] == [5, 1] and records[1][-1] == socket.inet_aton("192.0.2.8")
        assert counts() == (1, 0), (primary.seen, special.seen)
        both("watch.video.test", 1, ip=primary.ip)
        both("unrelated.test", 28, ip="2001:db8::80")
        both("selected.test", 1, ip=special.ip)
        both("new.test", 1, ip=primary.ip)
        assert counts() == (4, 1), (primary.seen, special.seen)

        # The live matcher takes precedence over a warm upstream cache, without a flush.
        (home / "next.txt").write_text("new.test\n")
        (home / "next.txt").replace(home / "dynamic.txt")
        assert dns["request"](ctl, "PUT", "/providers/rules/Dynamic")[0] == 204
        both("new.test", 1, code=5)
        both("old.test", 1, ip=primary.ip)
        assert counts() == (5, 1), (primary.seen, special.seen)

        # The Controller query endpoint intentionally exercises the real resolver.
        status, _, body = dns["request"](ctl, "GET", "/dns/query?name=fixed.test&type=A")
        assert status == 200 and body["Answer"][0]["data"] == primary.ip, body
        both("fixed.test", 1, ip="192.0.2.8", ttl=37)
        assert counts() == (6, 1), (primary.seen, special.seen)

        for bad, field in [
            ("domain: x.test, types: [], action: nodata", "types"),
            ("domain: x.test, types: [A, bad], action: nodata", "types[1]"),
            ("domain: x.test, types: [AAAA], action: fixed, address: 192.0.2.8", "types[0]"),
            ("domain: x.test, action: fake-ip", "action"),
            ("rule-set: IpOnly, action: refused", "rule-set"),
            ("rule-set: missing, action: refused", "rule-set"),
        ]:
            invalid = base + "  response-rules:\n    - {" + bad + "}\n"
            reload(invalid, "dns.response-rules[0]." + field)
            both("fixed.test", 1, ip="192.0.2.8", ttl=37)
        policy["check_config"](binary, home, invalid, "dns.response-rules[0].rule-set", env=ENV)

        fake = base.replace("redir-host", "fake-ip") + """  fake-ip-filter: [echo.test]
  fake-ip-range6: fd42::/96
  fake-ip-ttl: 23
""" + rules + "    - {domain: echo.test, action: fake-ip}\n"
        reload(fake)
        v4 = both("echo.test", 1, ip="198.18.0.0/16", ttl=23)
        both("echo.test", 28, ip="fd42::/96", ttl=23)
        both("watch.video.test", 28)
        both("fixed.test", 1, ip="192.0.2.8", ttl=37)
        both("selected.test", 1, ip=special.ip)
        assert counts() == (6, 2), (primary.seen, special.seen)
        # MATCH rejects everything: this echo depends on reverse lookup and on
        # DIRECT using real DNS rather than applying the forced FakeIP again.
        udp = socks["start_client"](stack, 2)
        socks["exchange"](udp, mixed, socks["target"](v4, echo), b"leased")
        meta = socks["connection"](ctl, udp)["metadata"]
        assert (meta["host"], meta["dnsMode"]) == ("echo.test", "fake-ip"), meta
        reload(base)
        both("fixed.test", 1, ip=primary.ip)
        both("watch.video.test", 28, ip="2001:db8::80")
        both("new.test", 1, ip=primary.ip)
    print(f"{binary}: ordered DNS response rules, provider refresh, reload and FakeIP passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default="target/debug/mahoro", help="Mahoro daemon to test")
    args = parser.parse_args()
    with ExitStack() as stack:
        primary = upstream(stack, "192.0.2.30")
        special = upstream(stack, "192.0.2.40")
        echo = stack.enter_context(dns["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        exercise(str(Path(args.build).resolve()), primary, special, echo)


if __name__ == "__main__":
    main()
