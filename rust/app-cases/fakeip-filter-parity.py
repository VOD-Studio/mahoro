#!/usr/bin/env python3
"""Compare ordered FakeIP filtering with the pinned mihomo daemon."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
import ipaddress
from pathlib import Path
import runpy


policy = runpy.run_path(str(Path(__file__).with_name("dns-policy-parity.py")))
dns = policy["dns"]
fallback = policy["fallback"]
daemon, free_ports, request = (dns[name] for name in ("daemon", "free_ports", "request"))
LOOPBACK = dns["LOOPBACK"]


def expect_ip(port, name, use_real_ip):
    for qtype, address, pool in (
        (1, "192.0.2.2", "198.18.0.0/16"),
        (28, "2001:db8:bad::8", "fd00:198:18::/96"),
    ):
        query = dns["question"](name, qtype)
        response = dns["wait_for_dns"](port, query)
        flags, answers, _ = dns["decode"](response, query)
        assert flags & 15 == 0 and len(answers) == 1, (name, qtype, flags, answers)
        kind, _, ttl, raw = answers[0]
        actual = ipaddress.ip_address(raw)
        assert kind == qtype, (name, qtype, kind)
        if use_real_ip:
            assert actual == ipaddress.ip_address(address), (name, address, actual)
        else:
            assert actual in ipaddress.ip_network(pool) and ttl == 17, (name, actual, ttl)


def exercise(binary, upstream, assets):
    ctl, mixed, listen = free_ports(3)
    config = f"""
mixed-port: {mixed}
ipv6: true
log-level: warning
geox-url:
  geosite: http://{LOOPBACK}:{assets.server_address[1]}/sites.dat
rule-providers:
  Domains:
    type: file
    path: ./domains.txt
    format: text
    behavior: domain
  Classic:
    type: inline
    behavior: classical
    payload: ['DOMAIN,classic.test', 'IP-CIDR,192.0.2.0/24']
  IpOnly:
    type: inline
    behavior: ipcidr
    payload: [192.0.2.0/24]
dns:
  enable: true
  ipv6: true
  use-system-hosts: false
  listen: {LOOPBACK}:{listen}
  enhanced-mode: fake-ip
  fake-ip-range6: fd00:198:18::1/96
  fake-ip-ttl: 17
  nameserver: [{LOOPBACK}:{upstream}]
  fake-ip-filter-mode: RuLe
"""
    rules = """  fake-ip-filter:
    - 'DOMAIN,keep.suffix.test,fake-ip'
    - 'DOMAIN-SUFFIX,suffix.test,REAL-IP'
    - 'DOMAIN-KEYWORD,keyword,real-ip'
    - 'DOMAIN-REGEX,^rx[0-9]{2,3}\\.test$,real-ip'
    - 'DOMAIN-WILDCARD,*.wild.test,real-ip'
    - 'GEOSITE,cn@policy,real-ip'
    - 'RULE-SET,Domains,real-ip'
    - 'RULE-SET,Classic,real-ip,no-resolve'
"""
    assets.downloads.clear()
    with daemon(binary, config + rules, ctl, mixed, {"domains.txt": b"old.test\n"}) as home:
        assert assets.downloads["/sites.dat"] == 1
        assert (home / "GeoSite.dat").read_bytes() == assets.files["/sites.dat"]
        for name, real in (
            ("keep.suffix.test", False),
            ("other.suffix.test", True),
            ("subkeyword.test", True),
            ("rx42.test", True),
            ("rx4.test", False),
            ("sub.wild.test", True),
            ("tagged.test", True),
            ("untagged.test", False),
            ("classic.test", True),
            ("old.test", True),
            ("new.test", False),
            ("unmatched.test", False),
        ):
            expect_ip(listen, name, real)

        (home / "domains.txt").write_text("new.test\n")
        assert request(ctl, "PUT", "/providers/rules/Domains")[0] == 204
        expect_ip(listen, "old.test", False)
        expect_ip(listen, "new.test", True)

        policy["check_config"](binary, home, config + rules)
        for line, message in (
            ("DOMAIN,bad.test,other", "invalid action 'other', must be 'fake-ip' or 'real-ip'"),
            ("RULE-SET,Missing,real-ip", "rule-set 'Missing' not found"),
            ("RULE-SET,IpOnly,real-ip", "rule-set behavior is IPCIDR, must be domain or classical"),
            ("IP-CIDR,192.0.2.0/24,real-ip", "rule type 'IP-CIDR' not supported"),
        ):
            rejected = config + f"  fake-ip-filter: ['{line}']\n"
            diagnostic = f"dns.fake-ip-filter[0] [{line}] error: {message}"
            status, _, response = request(ctl, "PUT", "/configs", {"payload": rejected})
            assert status == 400 and diagnostic in response["message"], (status, response)
            policy["check_config"](binary, home, rejected, diagnostic)
        expect_ip(listen, "classic.test", True)

        reload_config = config + rules + "    - 'MATCH,real-ip'\n"
        assert request(ctl, "PUT", "/configs", {"payload": reload_config})[0] == 204
        expect_ip(listen, "keep.suffix.test", False)
        expect_ip(listen, "unmatched.test", True)

        empty = config + "  fake-ip-filter: []\n"
        assert request(ctl, "PUT", "/configs", {"payload": empty})[0] == 204
        expect_ip(listen, "unmatched.test", False)
    print(f"{binary}: FakeIP rule order, IPv4/IPv6, provider refresh and config validation passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    assets = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    assets.files = {"/sites.dat": policy["geosite"](
        "CN", ("tagged.test", "untagged.test"), tagged=("tagged.test",),
    )}
    assets.downloads = Counter()
    with dns["serving"](fallback["server"](primary=True)) as upstream, dns["serving"](assets):
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), upstream, assets)


if __name__ == "__main__":
    main()
