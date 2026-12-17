#!/usr/bin/env python3
"""Compare FakeIP rule and list filtering with the pinned mihomo daemon."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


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


def exercise(binary, upstream, assets, env=None):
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
"""
    exercise_rules(binary, config + "  fake-ip-filter-mode: RuLe\n", ctl, mixed, listen, assets, env)
    exercise_lists(binary, config, ctl, mixed, listen, assets, env)
    exercise_fallback_filter(binary, config, ctl, mixed, listen, env)


def exercise_rules(binary, config, ctl, mixed, listen, assets, env=None):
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
    with daemon(binary, config + rules, ctl, mixed, {"domains.txt": b"old.test\n"}, env=env) as home:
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

        policy["check_config"](binary, home, config + rules, env=env)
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
            policy["check_config"](binary, home, rejected, diagnostic, env=env)
        expect_ip(listen, "classic.test", True)

        reload_config = config + rules + "    - 'MATCH,real-ip'\n"
        assert request(ctl, "PUT", "/configs", {"payload": reload_config})[0] == 204
        expect_ip(listen, "keep.suffix.test", False)
        expect_ip(listen, "unmatched.test", True)

        empty = config + "  fake-ip-filter: []\n"
        assert request(ctl, "PUT", "/configs", {"payload": empty})[0] == 204
        expect_ip(listen, "unmatched.test", False)
    print(f"{binary}: FakeIP rule order, IPv4/IPv6, provider refresh and config validation passed")


def exercise_lists(binary, config, ctl, mixed, listen, assets, env=None):
    entries = """  fake-ip-filter:
    - '+.suffix.test'
    - '*.wild.test'
    - 'GeoSite:cn@policy,other'
    - 'RuLe-SeT:Domains,Classic'
"""
    blacklist = config + "  fake-ip-filter-mode: blacklist\n" + entries
    whitelist = config + "  fake-ip-filter-mode: WhiteList\n" + entries
    assets.downloads.clear()
    with daemon(binary, blacklist, ctl, mixed, {"domains.txt": b"old.test\n"}, env=env) as home:
        assert assets.downloads["/sites.dat"] == 1
        geosite = home / "GeoSite.dat"
        assert geosite.read_bytes() == assets.files["/sites.dat"]
        cases = (
            ("suffix.test", True),
            ("a.b.suffix.test", True),
            ("a.wild.test", True),
            ("a.b.wild.test", False),
            ("tagged.test", True),
            ("untagged.test", False),
            ("other.test", True),
            ("classic.test", True),
            ("old.test", True),
            ("new.test", False),
            ("unmatched.test", False),
        )
        for name, listed in cases:
            expect_ip(listen, name, listed)

        geosite.unlink()
        assert request(ctl, "PUT", "/configs", {"payload": whitelist})[0] == 204
        assert assets.downloads["/sites.dat"] == 2
        for name, listed in cases:
            expect_ip(listen, name, not listed)

        updated = home / "updated.txt"
        updated.write_text("new.test\n")
        updated.replace(home / "domains.txt")
        assert request(ctl, "PUT", "/providers/rules/Domains")[0] == 204
        expect_ip(listen, "old.test", True)
        expect_ip(listen, "new.test", False)

        geosite.unlink()
        policy["check_config"](binary, home, whitelist, env=env)
        assert geosite.read_bytes() == assets.files["/sites.dat"]
        assert assets.downloads["/sites.dat"] == 3

        for entry, diagnostic in (
            ("rule-set:Domains,Missing", '"rule-set:Domains,Missing": not found rule-set: Missing'),
            ("rule-set:IpOnly", '"rule-set:IpOnly": rule provider type error, expect domain,actual IPCIDR'),
            ("trailing.test.", "trailing dot is not allowed"),
            ("bad..test", "label 2 is empty"),
        ):
            rejected = config + f"  fake-ip-filter: ['{entry}']\n"
            diagnostic = f"dns.fake-ip-filter[0] {diagnostic}" if entry.startswith("rule-set:") else diagnostic
            status, _, response = request(ctl, "PUT", "/configs", {"payload": rejected})
            assert status == 400 and diagnostic in response["message"], (status, response)
            # The CLI escapes quoted selectors in the structured log message.
            policy["check_config"](binary, home, rejected, diagnostic.replace('"', '\\"'), env=env)
        expect_ip(listen, "new.test", False)

        empty = config + "  fake-ip-filter-mode: whitelist\n  fake-ip-filter: []\n"
        assert request(ctl, "PUT", "/configs", {"payload": empty})[0] == 204
        expect_ip(listen, "tagged.test", True)
    print(f"{binary}: FakeIP blacklists, whitelists, GeoSite and rule-set selectors passed")


def config_warnings(binary, home, body, env=None):
    path = home / "fallback-filter.yaml"
    path.write_text(body)
    run_env = {**os.environ, **(env or {})}
    result = subprocess.run(
        [binary, "-d", str(home), "-f", str(path), "-t"],
        capture_output=True, text=True, env=run_env, timeout=15,
    )
    assert result.returncode == 0, (binary, result.stdout, result.stderr)
    return [line.partition("msg=")[2] for line in result.stdout.splitlines() if "level=warning" in line]


def exercise_fallback_filter(binary, config, ctl, mixed, listen, env=None):
    fallback_block = """  fallback-filter:
    geoip: false
  fallback:
    - 'system'
    - 'dhcp://system'
    - 'dhcp://ifname'
    - 'et://fallback.test'
    - 'et://+.fbwild.test'
    - 'et://192.0.2.5'
    - 'https://user+plus@example.test/dns-query'
    - 'https://example.test/a..b'
  fake-ip-filter: []
"""
    blacklist = config + "  fake-ip-filter-mode: blacklist\n" + fallback_block
    whitelist = config + "  fake-ip-filter-mode: whitelist\n" + fallback_block
    rule_mode = config + "  fake-ip-filter-mode: rule\n" + fallback_block
    expected_warnings = [
        r'"skip fallback nameserver in fake-ip filter: invalid domain \"\": domain is empty"',
        r'"skip fallback nameserver in fake-ip filter: invalid domain \"https://user+plus@example.test:443/dns-query\": \"+\" wildcard must occupy the entire label 1"',
        r'"skip fallback nameserver in fake-ip filter: invalid domain \"https://example.test:443/a..b\": label 3 is empty"',
    ]
    with daemon(binary, blacklist, ctl, mixed, env=env) as home:
        for name, real in (
            ("fallback.test", True),
            ("fbwild.test", True),
            ("sub.fbwild.test", True),
            ("ifname", True),
            ("unmatched.test", False),
        ):
            expect_ip(listen, name, real)
        assert config_warnings(binary, home, blacklist, env) == expected_warnings

        assert request(ctl, "PUT", "/configs", {"payload": whitelist})[0] == 204
        for name, real in (
            ("fallback.test", False),
            ("fbwild.test", False),
            ("sub.fbwild.test", False),
            ("ifname", False),
            ("unmatched.test", True),
        ):
            expect_ip(listen, name, real)
        assert config_warnings(binary, home, whitelist, env) == expected_warnings

        assert request(ctl, "PUT", "/configs", {"payload": rule_mode})[0] == 204
        for name in ("fallback.test", "sub.fbwild.test", "ifname", "unmatched.test"):
            expect_ip(listen, name, False)
        assert config_warnings(binary, home, rule_mode, env) == []
    print(f"{binary}: FakeIP fallback nameserver filtering and warnings passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    assets = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    assets.files = {"/sites.dat": (
        policy["geosite"]("CN", ("tagged.test", "untagged.test"), tagged=("tagged.test",))
        + policy["geosite"]("OTHER", ("other.test",))
    )}
    assets.downloads = Counter()
    with tempfile.TemporaryDirectory(prefix="mahoro-fakeip-filter-") as work:
        fallback_log = Path(work, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}
        with dns["serving"](fallback["server"](primary=True)) as upstream, dns["serving"](assets):
            for binary in (args.original, args.build, args.front_door):
                if binary:
                    exercise(str(Path(binary).resolve()), upstream, assets, env=env)
        if args.front_door:
            assert not fallback_log.exists() or fallback_log.stat().st_size == 0


if __name__ == "__main__":
    main()
