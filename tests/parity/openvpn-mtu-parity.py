#!/usr/bin/env python3
"""Check OpenVPN MTU validation after a local authenticated PUSH_REPLY."""

import argparse
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
VPN = runpy.run_path(str(CASES / "openvpn-outbound-parity.py"))
BOUNDS = "mipstack: MTU must be between 68 and 65535"
MINIMUM_V6 = "mipstack: IPv6 requires an MTU of at least 1280"
PROFILES = [
    ("default", None, False, 1500),
    ("zero", 0, False, 1500),
    ("ipv4-below-minimum", 67, False, BOUNDS),
    ("ipv4-minimum", 68, False, 68),
    ("ipv4-99", 99, False, 99),
    ("ipv4-100", 100, False, 100),
    ("ipv4-127", 127, False, 127),
    ("ipv4-128", 128, False, 128),
    ("ipv6-below-minimum", 1279, True, MINIMUM_V6),
    ("ipv6-minimum", 1280, True, 1280),
    ("maximum", 65535, False, 65535),
    ("above-maximum", 65536, False, BOUNDS),
    ("negative", -1, False, BOUNDS),
    ("wrapped-zero", 1 << 32, False, 1500),
]


def echo_small_ipv4_udp(mixed, destination, mtu):
    address = VPN["target"](destination["ip"], destination["udp"])
    datagram = b"\0\0\0" + address + bytes(range(mtu - 28))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect((VPN["LOCAL"], mixed))
        client.send(datagram)
        assert client.recv(4096) == datagram


def exercise(binary, flavor, fixture, outer, name, mtu, ipv6, expected):
    ctl, mixed = VPN["free_ports"](2)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-mtu-")))
        profile = "mtu-dual-stack" if ipv6 else "mtu-v4"
        peer, details = stack.enter_context(VPN["peer"](fixture, outer, home, profile))
        config = VPN["make_config"](mixed, details, outer, None)
        outbound = config["proxies"][0]
        outbound.update({"ping": 0, "ping-restart": 0})
        if mtu is not None:
            outbound["mtu"] = mtu
        config_file = home / "config-check.yaml"
        config_file.write_text(json.dumps(config))
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        report = subprocess.run(
            [binary, "-d", str(home), "-f", str(config_file), "-t"],
            env=os.environ | env, capture_output=True, text=True, timeout=6,
        )
        tiny_ipv4 = isinstance(expected, int) and expected < 100
        assert report.returncode == 0, (name, report.stdout, report.stderr)
        assert not fallback.exists() or not fallback.stat().st_size, fallback

        daemon_home = stack.enter_context(VPN["daemon"](binary, json.dumps(config), ctl, mixed, env=env))
        VPN["reload"](ctl, config)
        destination = details["targets"][int(ipv6)]
        with VPN["socks_tcp"](mixed, destination["ip"], destination["tcp"]) as client:
            if isinstance(expected, int):
                VPN["echo_tcp"](client, bytes(range(256)) * 16)
            else:
                client.settimeout(8)
                with suppress(ConnectionResetError, BrokenPipeError):
                    client.sendall(b"link should fail after OpenVPN authentication")
                    assert not client.recv(1), "unexpected IP traffic after rejected MTU"
                daemon_log = (daemon_home / "process.log").read_text()
                assert f"create OpenVPN stack device: {expected}" in daemon_log, daemon_log
        if tiny_ipv4:
            echo_small_ipv4_udp(mixed, destination, expected)
        assert VPN["line"](peer) == "authenticated"
        received = [
            int(line.split()[-1])
            for line in (home / f"peer-{outer}.log").read_text().splitlines()
            if line.startswith("ip packet ")
        ]
        if isinstance(expected, int):
            assert received and max(received) <= expected, (name, received)
            if tiny_ipv4:
                assert max(received) == expected, (name, received)
            if expected < 4096:
                assert sum(received) > expected, (name, received)
        else:
            assert not received, received
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    print(f"{flavor}: {outer}/{name} matches pinned MTU behavior", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--outer", action="append", choices=("tcp", "udp"))
    parser.add_argument("--case", action="append", choices=[profile[0] for profile in PROFILES])
    args = parser.parse_args()
    fixture = str(args.peer.resolve())
    for flavor, candidate in [("go", args.original), ("native", args.build), ("front", args.front_door)]:
        if candidate:
            for outer in args.outer or ["tcp"]:
                for profile in PROFILES:
                    if not args.case or profile[0] in args.case:
                        exercise(str(candidate.resolve()), flavor, fixture, outer, *profile)


if __name__ == "__main__":
    main()
