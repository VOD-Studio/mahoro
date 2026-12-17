#!/usr/bin/env python3
"""Compare Shadowsocks UDP egress against mihomo using real local relays."""

import argparse
import base64
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import time


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = socks["LOOPBACK"]
Echo = socks["Echo"]
EchoV6 = socks["EchoV6"]
connection = socks["connection"]
daemon = socks["daemon"]
exchange = socks["exchange"]
free_ports = socks["free_ports"]
request = socks["request"]
serving = socks["serving"]
snapshot = socks["snapshot"]
start_client = socks["start_client"]
target = socks["target"]

LEGACY = (
    ("aes-128-gcm", "loopback-aead-128"),
    ("aes-256-gcm", "loopback-aead-256"),
    ("chacha20-ietf-poly1305", "loopback-aead-chacha"),
    ("xchacha8-ietf-poly1305", "loopback-aead-xchacha8"),
)
PLAIN = ("none", "")

PSK16 = base64.b64encode(bytes(range(16))).decode()
PSK32 = base64.b64encode(bytes(range(32))).decode()
USER16 = base64.b64encode(bytes(range(16, 32))).decode()
USER32 = base64.b64encode(bytes(range(32, 64))).decode()
SS2022 = (
    ("2022-blake3-aes-128-gcm", PSK16),
    ("2022-blake3-aes-256-gcm", PSK32),
    ("2022-blake3-chacha20-poly1305", PSK32),
    ("2022-blake3-aes-128-gcm", f"{PSK16}:{USER16}"),
    ("2022-blake3-aes-256-gcm", f"{PSK32}:{USER32}"),
    ("2022-blake3-aes-128-ccm", PSK16),
    ("2022-blake3-aes-256-ccm", PSK32),
    ("2022-blake3-chacha8-poly1305", PSK32),
    ("2022-blake3-aes-128-ccm", f"{PSK16}:{USER16}"),
    ("2022-blake3-aes-256-ccm", f"{PSK32}:{USER32}"),
)


def listener(name, cipher, password, port):
    server, _, user = password.partition(":")
    if cipher == "none":
        server = "unused"
    config = f"""
  - name: {name}
    type: shadowsocks
    listen: {LOOPBACK}
    port: {port}
    udp: true
    cipher: {cipher}
    password: "{server}"
"""
    if user:
        config += f'    users: {{fixture: "{user}"}}\n'
    return config


def proxy(name, cipher, password, port, dialer=None):
    node = f"""
  - name: {name}
    type: ss
    server: {LOOPBACK}
    port: {port}
    udp: true
    cipher: {cipher}
    password: "{password}"
"""
    if dialer is not None:
        node += f"    dialer-proxy: {dialer}\n"
    return node


def verify(binary, original, methods, primary, alternate, ipv6, via_socks):
    ctl, mixed, relay_ctl, relay_mixed, *relay_ports = free_ports(4 + len(methods))
    cases = [
        (f"ss-{index}", cipher, password, port)
        for index, ((cipher, password), port) in enumerate(zip(methods, relay_ports, strict=True))
    ]
    relay_config = f"mixed-port: {relay_mixed}\nmode: direct\nlog-level: warning\nlisteners:"
    relay_config += "".join(listener(*case) for case in cases)
    selectors = ", ".join(name for name, *_ in cases)
    candidate_config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
hosts:
  udp-target.test: {LOOPBACK}
proxies:
"""
    candidate_config += "".join(proxy(*case) for case in cases)
    if via_socks:
        hop_ctl, hop_port = free_ports(2)
        candidate_config += f"""
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop_port}, udp: true}}
"""
        candidate_config += proxy("ss-chained", *cases[0][1:], dialer="hop")
        selectors += ", ss-chained"
    candidate_config += f"""
proxy-groups:
  - {{name: Choose, type: select, proxies: [{selectors}]}}
rules: ["MATCH,Choose"]
"""
    with ExitStack() as stack:
        stack.enter_context(daemon(original, relay_config, relay_ctl, relay_mixed))
        if via_socks:
            hop_config = f"mixed-port: {hop_port}\nmode: direct\nlog-level: warning\n"
            stack.enter_context(daemon(original, hop_config, hop_ctl, hop_port))
        stack.enter_context(daemon(binary, candidate_config, ctl, mixed))
        tests = cases + ([("ss-chained", *cases[0][1:])] if via_socks else [])
        for name, cipher, _, port in tests:
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            client = start_client(stack)
            first, other = target(LOOPBACK, primary), target(LOOPBACK, alternate)
            source = exchange(client, mixed, first, b"ping")
            assert exchange(client, mixed, other, b"") == source
            assert exchange(
                client, mixed, target("udp-target.test", primary), b"hosts", origin=first,
            ) == source
            payload_count, uploaded = 3, 9
            if ipv6 is not None:
                assert exchange(client, mixed, target("::1", ipv6), b"v6") == source
                payload_count += 1
                uploaded += 2
            entry = connection(ctl, client)
            assert entry["chains"] == [name, "Choose"], entry
            assert entry["providerChains"] == ["", ""], entry
            assert entry["metadata"]["remoteDestination"] == LOOPBACK, entry
            assert entry["rule"] == "Match", entry
            assert (entry["upload"], entry["download"]) == (
                uploaded, uploaded + 2 * payload_count,
            ), entry
            if name == "ss-chained":
                inner = [
                    row for row in snapshot(ctl)["connections"]
                    if row["metadata"]["type"] == "Inner"
                ]
                assert len(inner) == 1, inner
                assert inner[0]["metadata"]["network"] == "udp", inner
                assert inner[0]["metadata"]["destinationPort"] == str(port), inner
                assert inner[0]["chains"] == ["hop"], inner
                assert inner[0]["upload"] > uploaded, inner
            assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
            connection(ctl, client, wanted=False)
            print(f"{binary}: {cipher} ({name}) UDP parity assertions passed", flush=True)


def verify_uot(binary, original, primary, alternate, ipv6):
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_port, legacy_port, current_port, plain_port = free_ports(9)
    legacy = (*LEGACY[0], legacy_port)
    current = (*SS2022[3], current_port)
    plain = (*PLAIN, plain_port)
    relay = f"mixed-port: {relay_mixed}\nmode: direct\nlog-level: warning\nlisteners:"
    relay += listener("legacy", *legacy).replace("udp: true", "udp: false")
    relay += listener("ss2022", *current).replace("udp: true", "udp: false")
    relay += listener("plain", *plain).replace("udp: true", "udp: false")
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop_port}}}
"""
    configs = [
        ("legacy-default", legacy, None, None),
        ("legacy-v2", legacy, 2, None),
        ("2022-v1", current, 1, None),
        ("2022-v2-chained", current, 2, "hop"),
        ("plain-v1", plain, 1, None),
        ("plain-v2", plain, 2, None),
    ]
    for name, case, version, dialer in configs:
        config += proxy(name, *case, dialer=dialer)
        config += "    udp-over-tcp: true\n"
        if version is not None:
            config += f"    udp-over-tcp-version: {version}\n"
    selectors = ", ".join(name for name, *_ in configs)
    config += f"""
proxy-groups:
  - {{name: Choose, type: select, proxies: [{selectors}]}}
rules: ["MATCH,Choose"]
"""
    with ExitStack() as stack:
        stack.enter_context(daemon(original, relay, relay_ctl, relay_mixed))
        hop_config = f"mixed-port: {hop_port}\nmode: direct\nlog-level: warning\n"
        stack.enter_context(daemon(original, hop_config, hop_ctl, hop_port))
        stack.enter_context(daemon(binary, config, ctl, mixed))
        for name, (_, _, port), version, dialer in configs:
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            client = start_client(stack)
            first = target(LOOPBACK, primary)
            large = bytes(range(256)) * 31
            source = exchange(client, mixed, first, large)
            assert exchange(client, mixed, target(LOOPBACK, alternate), b"") == source
            assert exchange(client, mixed, first, b"next") == source
            # The legacy writer includes address and length headers in its byte count.
            uploaded, downloaded = len(large) + 4, len(large) + 10
            if version != 2:
                uploaded += 3 * 9
            if ipv6 is not None:
                assert exchange(client, mixed, target("::1", ipv6), b"v6") == source
                uploaded += 2 + (21 if version != 2 else 0)
                downloaded += 4
            entry = connection(ctl, client)
            assert entry["chains"] == [name, "Choose"], entry
            assert (entry["upload"], entry["download"]) == (uploaded, downloaded), entry
            if dialer:
                inner = [
                    row for row in snapshot(ctl)["connections"]
                    if row["metadata"]["type"] == "Inner"
                ]
                assert len(inner) == 1 and inner[0]["chains"] == [dialer], inner
                assert inner[0]["metadata"]["network"] == "tcp", inner
                assert inner[0]["metadata"]["destinationPort"] == str(port), inner
                assert inner[0]["upload"] > uploaded, inner
            assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
            connection(ctl, client, wanted=False)
            if dialer:
                closed_id = inner[0]["id"]
                for _ in range(100):
                    if all(
                        row["id"] != closed_id for row in snapshot(ctl)["connections"] or []
                    ):
                        break
                    time.sleep(0.02)
                else:
                    raise AssertionError("the UDP-over-TCP transport was not closed")
            print(f"{binary}: {name} UDP-over-TCP parity assertions passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--suite", choices=("all", "legacy", "2022", "uot"), default="all")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [original]
    if not args.reference_only:
        binaries.append(str(Path(args.build).resolve()))
    with ExitStack() as stack:
        primary = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        alternate = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), Echo)))
        try:
            ipv6 = stack.enter_context(serving(EchoV6(("::1", 0), Echo)))
        except OSError:
            ipv6 = None
        for binary in binaries:
            if args.suite in ("all", "legacy"):
                verify(binary, original, LEGACY + (PLAIN,), primary, alternate, ipv6, via_socks=True)
            if args.suite in ("all", "2022"):
                verify(binary, original, SS2022, primary, alternate, ipv6, via_socks=True)
            if args.suite in ("all", "uot"):
                verify_uot(binary, original, primary, alternate, ipv6)


if __name__ == "__main__":
    main()
