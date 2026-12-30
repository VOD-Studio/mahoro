#!/usr/bin/env python3
"""Replay main and bootstrap DNS nameserver validation."""

import argparse
from pathlib import Path
import runpy


policy = runpy.run_path(str(Path(__file__).with_name("dns-policy-parity.py")))
daemon, free_ports, request, check_config = (
    policy[name] for name in ("daemon", "free_ports", "request", "check_config")
)


def exercise(binary):
    ctl, mixed = free_ports(2)
    base = f"mixed-port: {mixed}\nlog-level: warning\ndns:\n"
    enabled = base + "  enable: true\n"
    disabled = base + "  enable: false\n"
    primary = "  nameserver: [127.0.0.1]\n"
    bootstrap = "  default-nameserver: [127.0.0.1]\n"
    valid = enabled + primary + bootstrap
    with daemon(binary, valid, ctl, mixed) as home:
        for config, diagnostic in (
            (enabled + "  nameserver: []\n" + bootstrap, "if DNS configuration is turned on, NameServer cannot be empty"),
            (enabled + "  nameserver: ~\n" + bootstrap, "if DNS configuration is turned on, NameServer cannot be empty"),
            (disabled + primary + "  default-nameserver: null\n", "default nameserver should have at least one nameserver"),
            (enabled + primary + "  default-nameserver: []\n", "default nameserver should have at least one nameserver"),
            (disabled + primary + "  default-nameserver: []\n", "default nameserver should have at least one nameserver"),
            (enabled + primary + "  default-nameserver: [tcp://example.invalid:53]\n", "default nameserver should be pure IP"),
            (disabled + primary + "  default-nameserver: [https://example.invalid/dns-query]\n", "default nameserver should be pure IP"),
            (enabled + primary + "  default-nameserver: [rcode://success]\n", "default nameserver should be pure IP"),
            (enabled + primary + "  default-nameserver: [dhcp://lo]\n", "default nameserver should be pure IP"),
        ):
            status, _, body = request(ctl, "PUT", "/configs", {"payload": config})
            assert status == 400 and body["message"] == diagnostic, (status, body)
            check_config(binary, home, config, diagnostic)

        for config in (
            enabled + primary + "  default-nameserver: ['::1', 'tcp://127.0.0.1:53', 'https://[::1]/dns-query']\n",
            enabled + primary + "  default-nameserver: ['system', 'system://', 'dhcp://system']\n",
            disabled + "  nameserver: []\n" + bootstrap,
            enabled + "  nameserver: ['tls://primary.example.invalid']\n" + bootstrap,
        ):
            status, _, body = request(ctl, "PUT", "/configs", {"payload": config})
            assert status == 204, (status, body)
            check_config(binary, home, config)
    print(f"{binary}: DNS nameserver and bootstrap validation passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    for binary in (args.original, args.build):
        if binary:
            exercise(str(Path(binary).resolve()))


if __name__ == "__main__":
    main()
