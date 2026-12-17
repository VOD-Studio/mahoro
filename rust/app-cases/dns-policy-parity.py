#!/usr/bin/env python3
"""Replay ordered DNS policy selection and rule-provider updates against mihomo."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
fallback = runpy.run_path(str(Path(__file__).with_name("dns-fallback-parity.py")))
proto_bytes = fallback["proto_bytes"]
daemon, free_ports, request = (dns[name] for name in ("daemon", "free_ports", "request"))
LOOPBACK = dns["LOOPBACK"]


def geosite(code, names, tagged=()):
    attribute = proto_bytes(1, b"policy") + b"\x10\x01"
    entries = proto_bytes(1, code.encode())
    for name in names:
        domain = b"\x08\x03" + proto_bytes(2, name.encode())
        if name in tagged:
            domain += proto_bytes(3, attribute)
        entries += proto_bytes(2, domain)
    return proto_bytes(1, entries)


def expect_dns(port, name, code, *, ready=False):
    wire = dns["question"](name, 16)
    query = dns["wait_for_dns"] if ready else dns["udp_query"]
    assert dns["decode"](query(port, wire), wire) == (0x8500 | code, [], []), name


def check_config(binary, home, config, error=None, *, env=None):
    path = home / "validate.yaml"
    path.write_text(config)
    result = subprocess.run(
        [binary, "-d", str(home), "-f", str(path), "-t"],
        capture_output=True, text=True, timeout=10, env={**os.environ, **(env or {})},
    )
    assert result.returncode == (1 if error else 0), result
    diagnostic = result.stdout + result.stderr
    assert (error or "test is successful") in diagnostic, diagnostic


def exercise(binary, env):
    ctl, mixed, listen = free_ports(3)
    config = f"""
mixed-port: {mixed}
log-level: warning
rule-providers:
  Dynamic:
    type: file
    path: ./dynamic.txt
    format: text
    behavior: domain
  Classic:
    type: inline
    behavior: classical
    payload: ['DOMAIN,classic.test', 'DOMAIN,overlap.test', 'IP-CIDR,192.0.2.0/24']
  IpOnly:
    type: inline
    behavior: ipcidr
    payload: [192.0.2.0/24]
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  enhanced-mode: redir-host
  default-nameserver: [{LOOPBACK}]
  nameserver: [rcode://success]
  nameserver-policy:
    'alpha.test,beta.test': [rcode://format_error]
    '+.group.test': rcode://format_error
    'exact.group.test': rcode://not_implemented
    '+.İ.lowercase.test': rcode://server_failure
    'GeoSite:cn@policy,other': rcode://server_failure
    'Rule-Set:Dynamic,Classic': rcode://refused
    'after.group.test,overlap.test,rule-first.test': rcode://name_error
"""
    sites = geosite("CN", ("overlap.test", "untagged.test"), tagged=("overlap.test",))
    sites += geosite("OTHER", ("other.test", "after.group.test"))
    fixtures = {"GeoSite.dat": sites, "dynamic.txt": b"old.test\nrule-first.test\n"}
    with daemon(binary, config, ctl, mixed, fixtures, env=env) as home:
        expect_dns(listen, "default.test", 0, ready=True)
        for name, code in {
            "ALPHA.test": 1,
            "beta.test": 1,
            "nested.group.test": 1,
            "exact.group.test": 4,
            "i.lowercase.test": 2,
            "child.i.lowercase.test": 2,
            "after.group.test": 1,
            "overlap.test": 2,
            "other.test": 2,
            "untagged.test": 0,
            "rule-first.test": 5,
            "classic.test": 5,
            "old.test": 5,
            "new.test": 0,
        }.items():
            expect_dns(listen, name, code)

        (home / "pending.txt").write_text("new.test\nextra.test\n")
        (home / "pending.txt").replace(home / "dynamic.txt")
        assert request(ctl, "PUT", "/providers/rules/Dynamic")[0] == 204
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        expect_dns(listen, "old.test", 0)
        expect_dns(listen, "new.test", 5)
        expect_dns(listen, "rule-first.test", 3)

        check_config(binary, home, config, env=env)
        for invalid, diagnostic in (
            ("rule-set:missing", "not found rule-set: missing"),
            ("rule-set:IpOnly", "rule provider type error, expect domain,actual IPCIDR"),
            ("valid.test,bad..test", "dns.nameserver-policy[1]"),
        ):
            rejected = config[:config.index("  nameserver-policy:")] + (
                f"  nameserver-policy:\n    '{invalid}': rcode://success\n"
            )
            status, _, response = request(ctl, "PUT", "/configs", {"payload": rejected})
            assert status == 400 and diagnostic in response["message"], (status, response)
            check_config(binary, home, rejected, diagnostic, env=env)
        expect_dns(listen, "extra.test", 5)
    print(f"{binary}: DNS policy ordering, provider refresh and config validation passed")


def exercise_download(binary, env):
    ctl, mixed, listen = free_ports(3)
    sites = geosite("CN", ("downloaded.test",))
    assets = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    assets.files = {"/sites.dat": sites}
    assets.downloads = Counter()
    with dns["serving"](assets) as source:
        config = f"""
mixed-port: {mixed}
log-level: warning
geox-url:
  geosite: http://{LOOPBACK}:{source}/sites.dat
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  nameserver: [rcode://success]
  nameserver-policy:
    'geosite:cn': rcode://name_error
"""
        with daemon(binary, config, ctl, mixed, env=env) as home:
            expect_dns(listen, "downloaded.test", 3, ready=True)
            data_file = home / "GeoSite.dat"
            assert data_file.read_bytes() == sites
            assert assets.downloads["/sites.dat"] == 1

            data_file.unlink()
            check_config(binary, home, config, env=env)
            assert data_file.read_bytes() == sites
            assert assets.downloads["/sites.dat"] == 2

            data_file.unlink()
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            expect_dns(listen, "downloaded.test", 3, ready=True)
            assert data_file.read_bytes() == sites
            assert assets.downloads["/sites.dat"] == 3
    print(f"{binary}: GeoSite policy downloads at startup, -t and reload passed")


def exercise_yaml(binary, env):
    ctl, mixed, listen = free_ports(3)
    config = f"""
mixed-port: {mixed}
log-level: warning
policy-anchor: &policy
  overlap.test: false
  'rule-set:RuleFirst': rcode://server_failure
  overlap.test: rcode://name_error
  <<: rcode://refused
dns-defaults: &dns
  enable: true
  listen: {LOOPBACK}:{listen}
rule-providers:
  RuleFirst:
    type: inline
    behavior: domain
    payload: [overlap.test, rule-only.test]
dns:
  <<: *dns
  nameserver: [rcode://success]
  nameserver-policy: *policy
"""
    with daemon(binary, config, ctl, mixed, env=env) as home:
        expect_dns(listen, "overlap.test", 3, ready=True)
        expect_dns(listen, "rule-only.test", 2)
        expect_dns(listen, "<<", 5)
        check_config(binary, home, config, env=env)

        updated = config.replace("rcode://name_error", "rcode://not_implemented")
        assert request(ctl, "PUT", "/configs", {"payload": updated})[0] == 204
        expect_dns(listen, "overlap.test", 4, ready=True)

        # The surrounding DNS map still rejects repeated fields.
        rejected = config + "  enable: true\n  enable: false\n"
        assert request(ctl, "PUT", "/configs", {"payload": rejected})[0] == 400
        expect_dns(listen, "overlap.test", 4)
    print(f"{binary}: DNS policy YAML duplicates, literal merge keys, aliases and reload passed")


def exercise_json(binary, env):
    ctl, mixed, listen = free_ports(3)
    config = {
        "mixed-port": mixed,
        "log-level": "warning",
        "rule-providers": {
            "First": {
                "type": "inline",
                "behavior": "domain",
                "payload": ["overlap.test", "rule-only.test"],
            },
        },
        "dns": {
            "enable": True,
            "listen": f"{LOOPBACK}:{listen}",
            "nameserver": ["rcode://success"],
            "nameserver-policy": {
                "overlap.test": None,
                "rule-set:First": "rcode://server_failure",
            },
        },
    }
    # JSON goes through the same config parser, including duplicate object members.
    encoded = json.dumps(config).replace(
        '"rule-set:First": "rcode://server_failure"',
        '"rule-set:First": "rcode://server_failure", "overlap.test": "rcode://name_error"',
    )
    with daemon(binary, encoded, ctl, mixed, env=env) as home:
        expect_dns(listen, "overlap.test", 3, ready=True)
        expect_dns(listen, "rule-only.test", 2)
        check_config(binary, home, encoded, env=env)
    print(f"{binary}: JSON DNS policy duplicate values retain their original positions")


def exercise_null(binary, env, *, pinned):
    # Only run the pinned parser in a disposable process for these inputs.
    # A scalar null reaches reflect.TypeOf(nil).Kind() in ToStringSlice.
    ctl, mixed, listen = free_ports(3)
    config = f"""
mixed-port: {mixed}
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  nameserver: [rcode://success]
  nameserver-policy:
    '+.keep.test': rcode://refused
"""
    invalid = (
        "hosts: {invalid.test: null}",
        "dns: {nameserver-policy: {invalid.test: null}}",
        "dns: {proxy-server-nameserver: [127.0.0.1], proxy-server-nameserver-policy: {invalid.test: null}}",
    )
    message = "value format error, must be string or array"
    with daemon(binary, config, ctl, mixed, env=env) as home:
        expect_dns(listen, "initial.keep.test", 5, ready=True)
        for index, payload in enumerate(invalid):
            result = subprocess.run(
                [binary, "-t", "-d", home, "-f", "-"], input=payload,
                capture_output=True, text=True, timeout=10, env={**os.environ, **env},
            )
            if pinned:
                assert result.returncode == 2 and "panic:" in result.stderr, result
                assert "ToStringSlice" in result.stderr, result.stderr
                continue
            assert result.returncode == 1 and message in result.stdout and not result.stderr, result
            status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
            assert (status, body) == (400, {"message": message}), (status, body)
            # Avoid the resolver cache when checking the old policy and socket.
            expect_dns(listen, f"after-{index}.keep.test", 5)
    print(f"{binary}: scalar null {'reference panic isolated' if pinned else 'rejected with active DNS preserved'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-dns-policy-") as work:
        fallback = Path(work, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        for index, binary in enumerate((args.original, args.build, args.front_door)):
            if binary:
                binary = str(Path(binary).resolve())
                exercise(binary, env)
                exercise_download(binary, env)
                exercise_yaml(binary, env)
                exercise_json(binary, env)
                exercise_null(binary, env, pinned=index == 0)
        if args.front_door:
            assert not fallback.exists() or fallback.stat().st_size == 0


if __name__ == "__main__":
    main()
