#!/usr/bin/env python3
"""Compare named TUN validation and diagnostics with the pinned Go decoder."""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile


def named(**options):
    return {"type": "tun", "name": "named-tun"} | options


CASES = (
    ("defaults", [named()], True),
    ("blank-name", [named(name="")], True),
    ("missing-name", [{"type": "tun"}], False),
    ("other-listener-name", [named(), {"type": "http", "name": "named-tun", "port": 0}], False),
    ("duplicate-tun", [named(), named(device="tun2")], False),
    ("valid-dual-stack", [named(**{
        "device": "named0", "stack": "MiPS", "auto-route": True, "mtu": "1400",
        "inet4-address": ["198.19.0.1/30"], "inet6-address": ["2001:db8:12::1/64"],
        "route-address": ["203.0.113.8/32", "2001:db8:12::/64"],
        "route-exclude-address": ["2001:db8:12::1/128"],
        "loopback-address": ["fe80::1%named0", "192.0.2.1"],
        "icmp-timeout": "-1", "iproute2-rule-index": "0x12b0",
        "exclude-uid": [None, "0x44", -1], "exclude-dst-port": [443, "65535"],
    })], True),
    ("default-prefix-values", [named(**{"inet4-address": [None, "", {"bitsPlusOne": 1, "ip": ""}],
                                       "dns-hijack": []})], True),
    ("prefix-map-unset-fields", [named(**{"inet4-address": [{}]})], False),
    ("address-map-unset-fields", [named(**{"loopback-address": [{}]})], False),
    ("float-invalid-prefix", [named(**{"inet4-address": [1.5]})], False),
    ("null-option-fields", [named(**{"stack": None, "dns-hijack": None, "auto-route": None})], True),
    ("go-number-wrap", [named(mtu=-1, **{"exclude-dst-port": [-1, 70000]})], True),
    ("bool-and-list", [named(**{"auto-route": "true", "inet4-address": "198.19.0.1/30"})], False),
    ("prefix-list-order", [named(stack="typo", mtu="BAD", **{"inet4-address": ["bad"]})], False),
    ("uint16-overflow", [named(**{"exclude-src-port": ["65536"]})], False),
    ("uint32-overflow", [named(**{"iproute2-table-index": "0xb6", "include-uid": ["0x100000000"]})], False),
    ("int64-overflow", [named(**{"udp-timeout": "9223372036854775808"})], False),
    ("typed-invalid-stack", [named(stack=True)], False),
    ("numeric-invalid-stack", [named(stack=42)], False),
    ("invalid-address-family", [named(**{"loopback-address": ["fe80::1%"]})], False),
    ("invalid-prefix-object-type", [named(**{"inet6-address": [True]})], False),
    ("wrong-prefix-scope", [named(**{"inet6-route-address": ["fe80::1%tuna/64"]})], False),
    ("invalid-base", [named(listen="not-an-ip", port="also-bad")], False),
    ("deferred-routing-target", [named(rule="late-rule", proxy="late-proxy")], True),
)


def run(binary, directory):
    cases = []
    path = directory / "config.yaml"
    fallback = directory / "fallback.log"
    environment = os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    for name, listeners, valid in CASES:
        body = json.dumps({"mode": "rule", "listeners": listeners, "rules": ["MATCH,DIRECT"]}).encode()
        path.write_bytes(body)
        for flags, data in ((["-f", path], None), (["-f", "-"], body),
                            (["-config", base64.b64encode(body).decode()], None)):
            result = subprocess.run([binary, "-t", "-d", directory, *flags], input=data,
                                    env=environment, capture_output=True, timeout=5)
            lines = result.stdout.decode().splitlines()
            assert result.returncode == int(not valid), (binary, name, result)
            errors = [json.loads(line.split(" level=error msg=", 1)[1])
                      for line in lines if " level=error msg=" in line]
            assert len(errors) == int(not valid), (binary, name, result)
            cases.append((name, flags[0], result.returncode, errors))
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    expected = None
    with tempfile.TemporaryDirectory(prefix="mahoro-named-tun-") as directory:
        for binary in (args.original, args.build, args.front_door):
            if binary is None:
                continue
            observed = run(str(Path(binary).resolve()), Path(directory))
            if expected is None:
                expected = observed
            else:
                for want, got in zip(expected, observed, strict=True):
                    assert got == want, (binary, want, got)
            print(f"{binary}: {len(observed)} named TUN configuration checks passed", flush=True)


if __name__ == "__main__":
    main()
