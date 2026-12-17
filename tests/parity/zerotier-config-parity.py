#!/usr/bin/env python3
"""Compare ZeroTier configuration diagnostics and verify that validation is side-effect free."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def profiles():
    seed = {"world": "0000000000000001", "seed": "0102030405"}
    yield {}
    for key, values in {
        "network": ["", "123456789abcdef", "123456789abcdef01", "0000000000000001",
                    "ff0050ffff000000", "0123456789abcdef", "0123456789abcdeG", None, True],
        "identity-secret": ["bad", "0102030405:0:" + "00" * 64,
                            "0102030405:0:" + "00" * 64 + ":" + "00" * 64],
        "state-dir": ["private", "../outside", {}],
        "planet": ["missing.planet", "invalid.planet", "../outside", ".", []],
        "mtu": [-1, 0, 1279, 1280, 10000, 10001, "0x500", "invalid"],
        "physical-mtu": [-1, 0, 509, 510, 10324, 10325],
        "ip-stack": ["mips", {"mode": "gVisor"}, {"mode": "MiPs"}, {"mode": "slow"},
                     {"mode": "BAD\x01"}, {"mode": True, "congestion-controller": True},
                     {"congestion-controller": "BBR3"}, {"congestion_controller": "invalid"}],
        "primary-port": [-1, 0, 65535, 65536],
        "secondary-port": [-2, -1, 0, 65535, 65536],
        "tcp-fallback-mode": ["auto", "force", "disable", "disabled", "AUTO", " "],
        "tcp-fallback-relay": ["", "127.0.0.1:80", "[]:80", "[::1]:65535",
                               "localhost", "localhost:0", "localhost:abc", "[::1]:65536"],
        "orbit": ["bad", [False], [None], [{}], [{"seed": "123"}], [{"world": True, "seed": False}],
                  [seed], [seed, seed], [{**seed, "world": "0000000000000000"}],
                  [{**seed, "seed": "ff00000001"}]],
        "remote-trace-target": ["bad", "0000000000", "ff01020304", "0102030405"],
        "remote-trace-level": [-1, 0, 15, 30, 31, "-1", "0x1e", True],
        "dns": ["bad", [False], ["bad-scheme://unavailable"]],
        "udp": ["false", 0, True],
    }.items():
        for value in values:
            yield {key: value}
    yield {"primary-port": 1234, "secondary-port": 1234}
    yield {"remote-dns-resolve": True, "dns": ["192.0.2.1", "tcp://[2001:db8::1]:53"]}
    yield {"remote_dns_resolve": True, "dns": ["bad-scheme://unavailable"]}
    yield {"udp": "yes", "mtu": "bad", "dns": [False], "tfo": "true", "network": False}
    yield {"mtu": 10000, "physical-mtu": 10324, "orbit": [seed], "remote-trace-target": "0102030405",
           "remote-trace-level": 30, "tcp-fallback-mode": "force", "tcp-fallback-relay": "192.0.2.4:443"}
    yield {"low_bandwidth": 1, "encrypted_hello": 0, "ip_stack": {"congestion_controller": "bbr"}}


def validate(binary, path, env):
    result = subprocess.run([binary, "-d", path.parent, "-f", path, "-t"], env=env, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    errors = [line.partition("msg=")[2] for line in result.stdout.splitlines() if "level=error" in line]
    assert result.returncode in (0, 1), (binary, result.returncode)
    assert bool(errors) == bool(result.returncode), (binary, result.returncode, errors)
    return result.returncode, errors


def compare(reference, builds, work):
    env = dict(os.environ)
    for key in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK"):
        env.pop(key, None)
    path = work / "config.yaml"
    (work / "invalid.planet").write_bytes(b"\0" * 17)
    cases = list(profiles())
    differences = []
    for i, fields in enumerate(cases):
        proxy = {"name": "Overlay", "type": "zerotier", "network": "ff0050ffff000000", **fields}
        path.write_text(json.dumps({"proxies": [proxy]}))
        expected = validate(reference, path, env)
        for build in builds:
            actual = validate(build, path, env)
            if actual != expected:
                differences.append((i, tuple(fields), build.name, expected, actual))
            assert not (work / "zerotier").exists() and not (work / "private").exists()
    for difference in differences:
        print(difference)
    assert not differences, len(differences)
    print(f"{len(cases)} profiles matched across {len(builds)} native builds, no state or fallbacks")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path)
    parser.add_argument("--build", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-zt-profiles-") as work:
        builds = [args.build]
        compare(args.original, builds, Path(work))


if __name__ == "__main__":
    main()
