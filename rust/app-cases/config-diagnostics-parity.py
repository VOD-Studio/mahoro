#!/usr/bin/env python3
"""Compare YAML field decoding via stdin, files, Base64 and live PUT /configs."""

import argparse
import base64
import json
import os
import platform
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

normalized_output = runpy.run_path(str(Path(__file__).with_name("cli-flags-parity.py")))["normalized_output"]
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request = (controller[k] for k in ("daemon", "free_ports", "request"))


def cases():
    for loader, matcher in (
        ("memc", "hybrid"), ("standard", "mph"), ("Standard", "MPH"), ("", ""),
    ):
        fields = {"geodata-loader": loader, "geosite-matcher": matcher}
        yield json.dumps(fields), True
        yield json.dumps(fields | {"rules": ["invalid"]}), False
    invalid_host = {"hosts": {"bad..name": "127.0.0.1"}}
    yield json.dumps(invalid_host), True
    yield json.dumps(invalid_host | {"dns": {"enable": True, "nameserver": []}}), False
    yield json.dumps({"listeners": [{"type": "unknown", "name": "none"}]}), False
    for key, choices in (
        ("mode", ("rUle", "Direct", "global")),
        ("log-level", ("debug", "INFO", "Warning", "error", "Silent")),
        ("find-process-mode", ("Strict", "always", "OFF")),
        ("tun.stack", ("mips", "System", "Mixed", "gVisor")),
        ("dns.enhanced-mode", ("normal", "redir-host", "Fake-IP")),
        ("dns.fake-ip-filter-mode", ("blacklist", "WhiteList", "Rule")),
    ):
        for value in (*choices, None, "unrecognized", "", False, 0, [], {}):
            fields = value
            for field in reversed(key.split(".")):
                fields = {field: fields}
            yield json.dumps(fields), value is None or value in choices
    for payload in (
        "mode: []\nlog-level: {}\nfind-process-mode: [a]",
        "tun:\n  stack:\n    x: y\ndns:\n  fake-ip-filter-mode:\n   - invalid",
        "dns: []\ntun: 4", "port: \"42\"\nmixed-port: -2.9", "mode: bad\nmode: rule",
        "dns:\n  enhanced-mode: bad\n  enhanced-mode: redir-host",
        "mode: []\nlog-level: bad", "port: 1\nport: 2\nport: 3",
        "port: 18446744073709551616",
        "[direct]", "42", "dns:\n  listen: []\n  enhanced-mode: []",
        "port: foo bar baz very long\nlog-level: unknown", "port: abc\nmode: []",
        "bind-address: {}\nallow-lan: 1\nkeep-alive-idle: []\nproxy-groups: {}\nrules: 1",
        "p: &a [b]\nmode: *a", "p: &a {mode: []}\n<<: *a", "mode: bad\nrules: [foo,bar",
    ):
        yield payload, False
    yield "port: 0xffffffffffffffff", False
    yield "port: 1.00e+50", False
    # The Go runtime's 32-bit floating-point conversion differs on MIPS.
    yield f"port: {-(2**64)}", struct.calcsize("P") == 8 or not platform.machine().startswith("mips")
    for number in (-(2**63) - 1, 2**31, 2**63 - 1):
        yield f"port: {number}", struct.calcsize("P") == 8
    yield "dns: {enhanced-mode: hosts}", False
    yield "tun: null\ndns: ~\nmode:", True
    yield "level: &a quiet\nlog-level: *a", False
    yield "mode: bad\n---\nmode: rule", False
    yield "mode: rule\n---\nmode: bad", True
    yield from proxy_cases()
    yield from group_cases()
    yield from nameserver_cases()
    yield from policy_cases()
    yield from fakeip_cases()
    yield from fallback_cases()


def fallback_cases():
    base = {"fallback": ["127.0.0.1"]}
    for cidr in ("", "127.0.0.1", "*", "bad/32", "192.0.2.0/023", "10.0.0.0/-1",
                 "10.0.0.0/+1", "1.2.3.4/33", "::1/129", "fe80::1%lo/64", "abc:def/5"):
        filters = {"geoip": False, "ipcidr": ["192.0.2.1/24", cidr], "domain": ["bad..test"]}
        yield json.dumps({"dns": {**base, "fallback-filter": filters}}), False
    bad = {"geoip": False, "ipcidr": ["bad"]}
    for earlier in (
        {"nameserver-policy": {"test": False}},
        {"direct-nameserver": ["bad://direct"]},
        {"default-nameserver": ["invalid"]},
        {"fake-ip-range": "invalid"},
        {"enhanced-mode": "fake-ip", "fake-ip-range": "192.0.2.1/31"},
        {"enhanced-mode": "fake-ip", "fake-ip-filter": ["bad..test"]},
    ):
        yield json.dumps({"dns": {**base, **earlier, "fallback-filter": bad}}), False
    yield json.dumps({"dns": {"fallback-filter": bad}}), True
    for domain in ("", "invalid..test", "+."):
        filters = {"geoip": False, "ipcidr": ["::/0"], "domain": ["example.org", domain]}
        yield json.dumps({"dns": {**base, "fallback-filter": filters}}), False


def policy_cases():
    for field in ("nameserver-policy", "proxy-server-nameserver-policy"):
        base = {"proxy-server-nameserver": ["127.0.0.1"]}
        for value in (False, 42, 2.5, {}, {"server": "127.0.0.1"}, [{}],
                      ["127.0.0.1", {"key": True}], ["127.0.0.1", ["a", 42]], [[1.2]]):
            yield json.dumps({"dns": {**base, field: {"example.org": value}}}), False
        for value in ([], [None], [True, 42], "127.0.0.1", ["rcode://success", 42]):
            yield json.dumps({"dns": {**base, field: {"example.org": value}}}), True
        for value in (False, "bad://resolver"):
            # Resolve all upstreams before checking the first domain.
            policy = {"bad..domain": "127.0.0.1", "example.org": value}
            yield json.dumps({"dns": {**base, field: policy}}), False
        yield json.dumps({"dns": {**base, "nameserver": ["bad://first"],
                                   field: {"example.org": False}}}), False


def fakeip_cases():
    for key, invalid, tiny, valid in (
        ("fake-ip-range", ("foo", "10.0.0.1", "::1/64", "10.0.0.1/024", "10.0.0.1/+3",
                           "10.0.0.1/-1", "10.0.0.1/33", "10.0.0.1/8/16", "001.2.3.4/24",
                           "192.0.2.1/", "bad/0"), ("10.0.0.1/30", "10.0.0.1/31", "10.0.0.1/32"),
         ("10.0.0.1/29", "1.2.3.4/0")),
        ("fake-ip-range6", ("foo", "10.0.0.1/24", "::/129", "::/064", "fe80::1%lo/64"),
         ("::1/126", "::1/127", "::1/128"), ("fd00::1/125", "2001:db8::/64")),
    ):
        for mode in ("normal", "fake-ip"):
            for value in (*invalid, *tiny, *valid):
                dns = {"enhanced-mode": mode, key: value}
                yield json.dumps({"ipv6": True, "dns": dns}), (
                    value in valid or (value in tiny and mode == "normal")
                )
    base = {"enhanced-mode": "fake-ip", "fake-ip-range": ""}
    for enabled in (False, True):
        dns = {**base, "enable": enabled, "nameserver": ["127.0.0.1"]}
        yield json.dumps({"dns": dns}), False
        dns["fake-ip-range6"] = "fd00::/96"
        yield json.dumps({"ipv6": True, "dns": dns}), True
        yield json.dumps({"ipv6": False, "dns": dns}), False
        yield json.dumps({"ipv6": False, "dns": {**dns, "fake-ip-range": "192.0.2.1/29",
                                                  "fake-ip-range6": "ignored"}}), True
    for fields in (
        {"nameserver": ["bad://dns"]}, {"default-nameserver": []},
        {"enable": True, "nameserver": []}, {"fake-ip-range6": "192.0.2.1/24"},
    ):
        yield json.dumps({"dns": {**fields, "fake-ip-range": "invalid"}}), False
    yield json.dumps({"dns": {"fake-ip-range": "invalid"}, "rules": ["BAD,rule,DIRECT"]}), False


def proxy_cases():
    types = (
        "ss", "ssr", "socks5", "http", "vmess", "vless", "snell", "trojan", "hysteria",
        "hysteria2", "wireguard", "tuic", "shadowquic", "gost-relay", "direct", "dns",
        "reject", "rematch", "ssh", "mieru", "anytls", "sudoku", "masque", "trusttunnel",
        "openvpn", "tailscale", "zerotier", "easytier",
    )
    for kind in types:
        yield json.dumps({"proxies": [{"type": kind}]}), False
    for missing in (
        {"type": "no-such-type", "name": "A"},
        {"type": "no-such-type", "name": "A", "port": 443, "server": "127.0.0.1"},
        {"type": "DIRECT", "name": "B"}, {"type": 5}, {"type": None}, {"name": "A"},
        {"type": "http", "name": "A"}, {"type": "ss", "name": "A"},
        {"type": "http", "port": "?", "server": False, "tfo": "yes"},
        {"type": "ss", "server": [], "port": {}, "password": True, "cipher": []},
        {"type": "vmess", "name": {}, "server": "x", "port": "0xZZ", "alterId": True},
        {"type": "direct", "name": "DIRECT"},
        {"type": "direct", "name": "A", "routing-mark": "0xZZ", "ip-version": []},
        {"type": "socks5", "name": "A", "server": "127.0.0.1", "port": 1234,
         "dialer-proxy": "Missing"},
        {"type": "socks5", "name": "A", "server": "127.0.0.1", "port": 1234,
         "dialer-proxy": "A"},
    ):
        yield json.dumps({"proxies": [{"name": "Prefix", "type": "direct"}, missing]}), False
    yield "proxies: [{type: direct, name: A}, {type: direct, name: A}]", False
    yield "proxies: [{type: HTTP}]\nlisteners: [{type: unknown}]", False
    yield "proxies: [{type: direct, Name: 7}]\nrules: [MATCH]", False
    for proxy in (
        {"type": "direct", "Name": 7},
        {"type": "http", "name": "Null", "server": None, "port": None},
        {"type": "socks5", "Name": "Test", "Server": "127.0.0.1", "Port": "0x1f90"},
    ):
        yield json.dumps({"proxies": [proxy]}), True


def group_cases():
    base = {"name": "A", "type": "select", "proxies": ["DIRECT"]}
    for patch in (
        {"name": None}, {"name": 7}, {"name": ""}, {"name": "REJECT"},
        {"type": None}, {"type": []}, {"type": ""}, {"type": 0}, {"type": "relay"},
        {"type": "typo"}, {"proxies": [3.2]}, {"proxies": [None]}, {"proxies": []},
        {"proxies": "DIRECT"}, {"proxies": [12, True, False]}, {"use": ["Missing"]},
        {"proxies": ["Missing"], "use": ["Provider"]},
        {"proxies": [], "include_all": True}, {"url": False}, {"timeout": "1s"},
        {"use": [{}]}, {"interval": "0xZZ"}, {"max-failed-times": []},
        {"empty-fallback": "A"}, {"empty-fallback": "Missing", "proxies": []},
        {"filter": {}}, {"exclude-type": True}, {"exclude-filter": False},
        {"lazy": "true"}, {"disable-udp": []}, {"icon": True}, {"HIDDEN": "false"},
        {"include-all": 1, "include-all-providers": "true"},
        {"expected-status": "500-400/oops", "proxies": ["Missing"]},
        {"expected-status": "200-"}, {"expected-status": "/" * 28},
        {"default-selected": False}, {"type": "url-test", "tolerance": "65536"},
        {"type": "url-test", "tolerance": "-1"}, {"type": "url-test", "tolerance": []},
        {"type": "load-balance", "strategy": "round-robin", "hash-key": "in-user"},
        {"type": "load-balance", "strategy": "bad"},
        {"type": "load-balance", "strategy": [], "hash-key": True},
    ):
        yield json.dumps({"proxy-groups": [base | patch]}), False

    child = base | {"name": "B"}
    parent = base | {"proxies": ["B", "B"]}
    for groups in (
        [base, base], [{"name": "A"}], [{"name": "A"}, {"Name": "B"}],
        [{"name": "A", "proxies": False, "use": {}, "interval": "bad",
          "lazy": "true", "include-all": "no", "icon": []}],
        [base | {"proxies": ["A", "B", "Missing"]}, child],
        [parent, child | {"proxies": ["Missing"]}],
        [parent | {"empty-fallback": "B"}, child],
        [parent | {"use": ["B"]}, child],
        [parent | {"type": "unknown"}, child],
    ):
        yield json.dumps({"proxy-groups": groups}), False
    yield "proxy-groups: [{name: A, type: select, proxies: [B]}]\nlisteners: [{type: bad}]", False
    yield "proxy-groups: [{name: A, type: select, proxies: [X]}]\nrules: [bad]", False
    provider = {"type": "inline", "payload": [{"name": "node", "type": "direct"}]}
    for name in ("A", "default"):
        yield json.dumps({"proxy-groups": [base], "proxy-providers": {name: provider}}), False
    for groups in (
        [parent, child], [child, parent], [base | {"interval": 0, "timeout": "0x20"}],
        [base | {"type": "url-test", "tolerance": 65537, "expected-status": "[300-200]"}],
        [base | {"type": "load-balance", "strategy": "sticky-sessions", "hash-key": "in-user"}],
        [base | {"proxies": None, "include-all": 1, "default-selected": 5}],
        [{"name": "A", "TYPE": "select", "PROXIES": ["DIRECT"]}],
    ):
        yield json.dumps({"proxy-groups": groups}), True


def nameserver_cases():
    for address in (
        " ", "system://a b", "system://bad:port", "NoSuch://X", "h3://a", "dns://localhost",
        "https://::1/", "https://example.org/%xx", "https://example.org/a?%A#%xx",
        "udp://:x", "tcp://[bad", "tcp://[bad]b", "tcp://[bad]", "tcp://[bad]:b",
        "tcp://foo:53:bar", "tcp://foo:53:56", "udp://::1", "::1#test", "fe80::1%eth0",
        "1.1.1.1 ", "127.0.0.1#%xx", "udp://foo%2Fbar", "udp://exa%mple.org",
        "udp://not a name", "udp://[]", "udp://foo]", "udp://[::1]]", "rcode://unknown",
        "ts://", "et://", "://", "1://foo", "https://localhost:bad#tag", "udp://x\t",
        "udp://a%20b", "udp://x\\y", "foo:bar", " udp://x",
    ):
        yield json.dumps({"dns": {"nameserver": ["127.0.0.1", address]}}), False

    for address in (
        "", "udp://", "tcp://", "tls://abc:", "udp://:", "tcp://:53", "https:", "https://",
        "https://:443", "https://example.org/a?%A", "https://example.org:70000/query",
        "https://user:pass@example.org:99999/query", "udp://abc@host", "udp://[::1]:",
        "udp://%25host", "[fe80::1%25eth0]", "::1", "127.0.0.1:99999", "1.1.1.1:0",
        "localhost", "UDP://example.org", "system", "QUIC://x", "rcode://name_error",
    ):
        yield json.dumps({"dns": {"nameserver": [address]}}), True

    for key in (
        "fallback", "default-nameserver", "proxy-server-nameserver", "direct-nameserver",
        "nameserver-policy", "proxy-server-nameserver-policy",
    ):
        for address in ("unknown://x", "tcp://[bad"):
            value = {"example.org": [address]} if key.endswith("-policy") else [address]
            yield json.dumps({"dns": {key: value}}), False
    for address in (
        "udp://", "tcp://:53", "127.0.0.1:", "1.2.3.4:99999", "system://foo",
        "[fe80::1%25eth0]", "udp://[fe80::1%2517]:8053", "tls://[fe80::1%25lo0]",
        "dhcp://1.2.3.4:53", "dhcp://[::1]", "dhcp://udp://[::1]:53", "et://[::1]:53",
    ):
        yield json.dumps({"dns": {"default-nameserver": [address]}}), True
    for address in ("https://[fe80::1%25lo0]/dns-query", "ts://Team", "et://Team", "dhcp://lo"):
        yield json.dumps({"dns": {"default-nameserver": [address]}}), False
    for bad in (
        {"default-nameserver": ["https://"]},
        {"nameserver": ["first://x"], "fallback": ["second://x"], "default-nameserver": []},
        {"nameserver-policy": {"example.org": ["first://x"]}, "direct-nameserver": ["second://x"]},
        {"proxy-server-nameserver": ["first://x"], "direct-nameserver": ["second://x"]},
        {"direct-nameserver": ["first://x"], "default-nameserver": ["second://x"]},
    ):
        yield json.dumps({"dns": bad}), False


def cli(binary, home, env, payload, valid):
    config = home / "test.yaml"
    config.write_text(payload, encoding="utf-8")
    encoded = base64.b64encode(payload.encode()).decode()
    messages = []
    transcripts = []
    for flags, stdin in (
        (["-f", "-"], payload),
        (["-f", config], None),
        (["-config", encoded], None),
    ):
        result = subprocess.run(
            [binary, "-t", "-d", home, *flags], input=stdin, env={**os.environ, **env},
            capture_output=True, text=True, timeout=10,
        )
        assert result.returncode == (0 if valid else 1), (binary, payload, flags, result)
        assert not result.stderr, (binary, payload, result.stderr)
        errors = [json.loads(line.split(" level=error msg=", 1)[1])
                  for line in result.stdout.splitlines() if " level=error msg=" in line]
        assert len(errors) == int(not valid), (payload, result)
        messages.append(errors[0] if errors else None)
        transcripts.append(normalized_output(result.stdout).replace(str(config), "<file>"))
    assert messages[0] == messages[1] == messages[2], (payload, messages)
    return messages[0], transcripts


def verify(binary, expected):
    results = []
    with tempfile.TemporaryDirectory(prefix="mahoro-yaml-") as directory:
        home = Path(directory)
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "1"}
        ctl, mixed = free_ports(2)
        with daemon(binary, f"mixed-port: {mixed}\n", ctl, mixed, env=env):
            for index, (payload, valid) in enumerate(cases()):
                message, transcripts = cli(binary, home, env, payload, valid)
                status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
                assert status == (204 if valid else 400), (binary, payload, status, body)
                # The CLI passes diagnostics through the Go formatter, whereas
                # PUT returns literal percent escapes. Compare both independently.
                if not valid:
                    assert set(body) == {"message"} and isinstance(body["message"], str)
                    if "%" not in body["message"]:
                        assert body == {"message": message}, (binary, payload, body, message)
                result = (transcripts, None if valid else body["message"])
                if expected is not None:
                    assert result == expected[index], (binary, payload, result, expected[index])
                results.append(result)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(results)} YAML cases through stdin, file, Base64 and PUT passed", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", required=True)
    parser.add_argument("--front-door", required=True)
    args = parser.parse_args()
    expected = verify(args.original, None)
    for binary in (args.build, args.front_door):
        verify(binary, expected)


if __name__ == "__main__":
    main()
