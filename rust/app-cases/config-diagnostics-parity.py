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

controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request = (controller[k] for k in ("daemon", "free_ports", "request"))


def cases():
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


def cli(binary, home, env, payload, valid):
    config = home / "test.yaml"
    config.write_text(payload, encoding="utf-8")
    encoded = base64.b64encode(payload.encode()).decode()
    messages = []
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
    assert messages[0] == messages[1] == messages[2], (payload, messages)
    return messages[0]


def verify(binary, expected):
    results = []
    with tempfile.TemporaryDirectory(prefix="mahoro-yaml-") as directory:
        home = Path(directory)
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        ctl, mixed = free_ports(2)
        with daemon(binary, f"mixed-port: {mixed}\n", ctl, mixed, env=env):
            for index, (payload, valid) in enumerate(cases()):
                message = cli(binary, home, env, payload, valid)
                status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
                assert status == (204 if valid else 400), (binary, payload, status, body)
                if not valid:
                    assert body == {"message": message}, (binary, payload, body, message)
                if expected is not None:
                    assert message == expected[index], (binary, payload, message, expected[index])
                results.append(message)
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
