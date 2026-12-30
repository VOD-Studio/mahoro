#!/usr/bin/env python3
"""Compare reading the first YAML configuration document across CLI sources."""

import argparse
import base64
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))

CASES = (
    ("empty", b"", False),
    ("null", b"null\n", True),
    ("empty-sections", b"proxies:\nproxy-groups: ~\nrules:\nproxy-providers: null\nrule-providers:\n"
                       b"sub-rules:\nlisteners:\nprofile:\nsniffer:\n", True),
    ("provider-only", b"proxies:\n  # no static proxies\nproxy-providers:\n"
                      b"  local: {type: inline, payload: [{type: direct, name: NO}]}\n"
                      b"proxy-groups: [{name: pick, type: select, use: [local]}]\nrules: ['MATCH,pick']\n", True),
    ("nested-null", b"dns: {listen: ~, fallback: null, fake-ip-filter: null, fallback-filter: {domain: ~}}\n"
                    b"sniffer: {skip-domain: null, sniff: ~}\n", True),
    ("wrong-collection", b"proxies: {}\n", False),
    ("quoted-null", b"dns: {fallback: 'null'}\n", False),
    ("legacy-flags", b"ipv6: yes\ndns: {enable: On, use-hosts: 'OFF'}\n"
                     b"sniffer: {enable: off}\ntun: {auto-route: Y, enable: n}\n", True),
    ("non-boolean", b"ipv6: yEs\n", False),
    ("quoted-boolean", b"dns: {use-hosts: 'true'}\n", False),
    ("quoted-ttl", b"dns: {fake-ip-ttl: '-1'}\n", False),
    ("first-null", b"null\n---\nmixed-port: [\n", True),
    ("first-empty", b"---\n---\nmixed-port: [\n", True),
    ("valid-first", b"mixed-port: 0\n---\nmixed-port: [\n", True),
    ("end-marker", b"mixed-port: 0\n...\n---\nmixed-port: [\n", True),
    ("invalid-first", b"mixed-port: [\n---\nmixed-port: 0\n", False),
    ("explicit-marker", b"--- {mixed-port: 0}\n--- {mixed-port: [}\n", True),
    ("indented-markers", b"ignored: |\n  ---\n  ...\nmixed-port: 0\n---\ninvalid: [\n", True),
    ("unicode-prefix", "ignored: 配置\nmixed-port: 0\n---\ninvalid: [\n".encode(), True),
    ("utf8-bom", b"\xef\xbb\xbfmixed-port: 0\n---\ninvalid: [\n", True),
    ("utf16-le", b"\xff\xfe" + "mixed-port: 0\nignored: 配置\n".encode("utf-16-le"), True),
    ("utf16-be-first", b"\xfe\xff" + "mixed-port: 0\n---\ninvalid: [\n".encode("utf-16-be"), True),
    ("unknown-named-listener", b"listeners: [{name: typo, type: misspelled-listener}]\n", False),
)


def verify_test_command(binary, root, valid_only):
    env = dict(os.environ, TZ="UTC")
    for name, payload, success in CASES:
        if valid_only and not success and payload:
            continue
        path = root / (name + ".yaml")
        path.write_bytes(payload)
        sources = [(["-f", str(path)], None)]
        if payload:
            sources.append((["-f", "-"], payload))
            sources.append((["-config", base64.b64encode(payload).decode("ascii")], None))
        for flags, input_bytes in sources:
            result = subprocess.run(
                [binary, "-t", "-d", root, *flags], input=input_bytes,
                capture_output=True, env=env, timeout=8,
            )
            expected_code = 0 if success else 1
            expected_message = b"test is successful" if success else b"test failed"
            assert result.returncode == expected_code and expected_message in result.stdout, (
                binary, name, flags, result.returncode, result.stdout, result.stderr,
            )


def verify_starter_config(binary, root):
    for flags, path in (([], root / "config.yaml"), (["-f", root / "custom.yaml"], root / "custom.yaml")):
        result = subprocess.run([binary, "-t", "-d", root, *flags], capture_output=True, timeout=8)
        assert result.returncode == 0 and path.read_bytes() == b"mixed-port: 7890", result


def verify_running_config(binary):
    control, mixed = free_ports(2)
    text = f"mixed-port: {mixed}\nlog-level: silent\n---\nmixed-port: 0\n"
    with daemon(binary, text, control, mixed) as home:
        port, = free_ports(1)
        reload = home / "replacement.yaml"
        payload = f"mixed-port: {port}\n---\nignored: [\n"
        reload.write_bytes(b"\xff\xfe" + payload.encode("utf-16-le"))
        response = request(control, "PUT", "/configs?force=true", {"path": str(reload)})
        assert response[0] == 204, response
        _, _, config = request(control, "GET", "/configs")
        assert config["mixed-port"] == port, config
        reload.write_bytes(b"")
        status, _, error = request(control, "PUT", "/configs?force=true", {"path": str(reload)})
        assert status == 400 and error["message"] == f"configuration file {reload} is empty", error
    control, mixed = free_ports(2)
    with daemon(binary, f"null\n---\nmixed-port: {mixed}\n", control, 0):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--valid-only", action="store_true", help="skip malformed YAML")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-yaml-config-") as directory:
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                verify_test_command(binary, Path(directory), args.valid_only)
                with tempfile.TemporaryDirectory(dir=directory) as startup:
                    verify_starter_config(binary, Path(startup))
                verify_running_config(binary)
                print(f"{binary}: YAML first document, null defaults and UTF-16 across CLI sources passed")


if __name__ == "__main__":
    main()
