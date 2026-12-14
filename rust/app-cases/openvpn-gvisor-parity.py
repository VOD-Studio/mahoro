#!/usr/bin/env python3
"""Replay explicit OpenVPN gVisor-mode traffic against a local pinned peer."""

import argparse
from contextlib import ExitStack, suppress
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time


VPN = runpy.run_path(str(Path(__file__).resolve().with_name("openvpn-outbound-parity.py")))
STREAM = bytes(range(256)) * 512


def config(mixed, details, transport, mtu):
    value = VPN["make_config"](mixed, details, transport, None)
    outbound = value["proxies"][0]
    outbound.update({
        "ip-stack": {"mode": "gViSoR", "congestion-controller": "bBr3"},
        "ping": 0, "ping-restart": 0,
    })
    if mtu is not None:
        outbound["mtu"] = mtu
    return value


def validate(binary, value, home, env, error=""):
    path = home / "validate.yaml"
    path.write_text(json.dumps(value))
    result = subprocess.run(
        [binary, "-d", str(home), "-f", str(path), "-t"],
        capture_output=True, text=True, env=os.environ | env, timeout=6,
    )
    assert result.returncode == bool(error) and error in result.stdout + result.stderr, result


def echo_udp(mixed, targets, mtu, ipv6):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect((VPN["LOCAL"], mixed))
        for turn, index in enumerate((0, 1, 0)):
            destination = targets[index]
            header = b"\0\0\0" + VPN["target"](destination["ip"], destination["udp"])
            header_size = (28, 48)[index]
            payload = bytes([turn]) + STREAM[:mtu - header_size - 1]
            client.send(header + payload)
            if index == 1 and not ipv6:
                client.settimeout(0.35)
                with suppress(socket.timeout):
                    reply = client.recv(4096)
                    raise AssertionError(("unexpected IPv6 UDP reply below the link MTU minimum", reply[:30]))
            else:
                client.settimeout(3)
                assert client.recv(4096) == header + payload, destination
                # Exceed both the configured link MTU and the peer's 1500-byte
                # MTU. Both ends must split and reassemble the same datagram.
                large = header + bytes([turn]) + STREAM[:4219]
                client.send(large)
                assert client.recv(8192) == large, (destination, "fragmented UDP")


def exercise(binary, flavor, fixture, transport, mtu):
    ctl, mixed = VPN["free_ports"](2)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-gvisor-")))
        old_peer, details = stack.enter_context(VPN["peer"](fixture, transport, home, "mtu-dual-stack"))
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        value = config(mixed, details, transport, mtu)
        validate(binary, value, home, env)
        if transport == "tcp" and mtu is None:
            options = value["proxies"][0]["ip-stack"]
            options["congestion-controller"] = "unlisted"
            validate(binary, value, home, env, "invalid IP stack congestion controller")
            options["congestion-controller"] = "bBr3"
        stack.enter_context(VPN["daemon"](binary, json.dumps(value), ctl, mixed, env=env))
        VPN["reload"](ctl, value)
        status, _, proxy = VPN["request"](ctl, "GET", "/proxies/Local%20VPN")
        assert status == 200 and proxy["type"] == "OpenVPN" and proxy["udp"], proxy

        v4, v6 = details["targets"]
        effective_mtu = mtu or 1500
        ipv6 = effective_mtu >= 1280
        blocked_dial = None
        with VPN["socks_tcp"](mixed, VPN["HOST"], v4["tcp"]) as active:
            VPN["echo_tcp"](active, STREAM)
            assert VPN["line"](old_peer) == "authenticated"
            start = time.monotonic()
            with VPN["socks_tcp"](mixed, v6["ip"], v6["tcp"]) as other:
                if ipv6:
                    VPN["echo_tcp"](other, STREAM)
                else:
                    with suppress(ConnectionResetError, BrokenPipeError):
                        other.sendall(b"IPv6 needs an MTU of at least 1280")
                        assert not other.recv(1), "unexpected IPv6 TCP echo below the link MTU minimum"
                    blocked_dial = time.monotonic() - start
                    assert 4.5 <= blocked_dial < 7.5, blocked_dial
            echo_udp(mixed, details["targets"], effective_mtu, ipv6)
            VPN["echo_tcp"](active, b"IPv4 stays usable through the same OpenVPN peer")
            trace = (home / f"peer-{transport}.log").read_text().splitlines()
            packets = [line.split()[-2:] for line in trace if line.startswith("ip packet ")]
            assert {family for family, _ in packets} == ({"v4", "v6"} if ipv6 else {"v4"}), packets
            assert max(int(size) for _, size in packets) == effective_mtu, packets
            if transport == "tcp" and mtu is None:
                directory = home / "replacement"
                directory.mkdir()
                new_peer, replacement = stack.enter_context(
                    VPN["peer"](fixture, transport, directory, "mtu-dual-stack")
                )
                VPN["reload"](ctl, config(mixed, replacement, transport, mtu))
                with VPN["socks_tcp"](mixed, VPN["HOST"], replacement["targets"][0]["tcp"]) as new:
                    VPN["echo_tcp"](new, b"stream on the replacement OpenVPN peer")
                assert VPN["line"](new_peer) == "authenticated"
                VPN["echo_tcp"](active, b"stream on the original OpenVPN peer")
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    result = "dual-stack TCP and UDP" if ipv6 else f"IPv4 stays usable, IPv6 stops at {blocked_dial:.2f}s"
    print(f"{flavor}: gVisor mode, outer {transport.upper()}, MTU {effective_mtu}, {result}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--mtu", type=int, action="append")
    args = parser.parse_args()
    for flavor, candidate in (("go", args.original), ("native", args.build), ("front", args.front_door)):
        if candidate:
            for transport in ("tcp", "udp"):
                for mtu in args.mtu or (None, 1279, 1280):
                    exercise(str(candidate.resolve()), flavor, str(args.peer.resolve()), transport, mtu)


if __name__ == "__main__":
    main()
