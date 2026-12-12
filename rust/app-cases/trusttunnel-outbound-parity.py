#!/usr/bin/env python3
"""Replay authenticated TrustTunnel TLS/H2 TCP through the pinned Go listener."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
daemon, free_ports, request, serving = (
    controller[key] for key in ("daemon", "free_ports", "request", "serving")
)
socks_tcp, read = vision["socks_tcp"], vision["read"]
LOOPBACK = "127.0.0.1"
SERVER_NAME = "tls.trusttunnel.test"
TARGET_NAME = "echo.trusttunnel.test"
USER, PASSWORD = "fixture", "local-test-password"
INBOUND, OUTBOUND = "TrustServer", "TrustClient"


class EchoV6(vision["ThreadedTCPServer"]):
    address_family = socket.AF_INET6


def assert_pinned_tls(port, certificate):
    context = ssl.create_default_context(cafile=str(certificate))
    context.set_alpn_protocols(["h2"])
    deadline = time.monotonic() + 5
    while True:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=1) as raw:
                with context.wrap_socket(raw, server_hostname=SERVER_NAME) as tls:
                    assert tls.selected_alpn_protocol() is None
                    return
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.025)


def exercise(binary, backend_ctl, backend_port, echo, banner, echo6, certificate, *,
             quic=False, proxy_options=None, extra_proxies=()):
    ctl, mixed = free_ports(2)
    config = {
        "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
        "tls": {"custom-certifactes": [certificate.read_text()]},
        "proxies": [*extra_proxies, {
            "name": OUTBOUND, "type": "trusttunnel", "server": LOOPBACK, "port": backend_port,
            "username": USER, "password": PASSWORD, "sni": SERVER_NAME,
            "quic": quic, "udp": False, "health-check": False,
        } | (proxy_options or {})],
        "rules": [f"MATCH,{OUTBOUND}"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-client-") as folder:
        fallback = Path(folder, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if quic:
            env["SSL_CERT_FILE"] = str(certificate)
        with daemon(binary, json.dumps(config), ctl, mixed, env=env):
            status, _, proxy = request(ctl, "GET", f"/proxies/{OUTBOUND}")
            assert (status, proxy["type"], proxy["udp"], proxy["uot"]) == (
                200, "TrustTunnel", False, True,
            ), proxy

            # Routed readiness lets the pinned daemon finish applying its initial tunnel.
            deadline = time.monotonic() + 5
            while True:
                try:
                    vision["banner_roundtrip"](mixed, LOOPBACK, banner)
                    break
                except (OSError, AssertionError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.025)

            with socks_tcp(mixed, TARGET_NAME, echo) as stream, socks_tcp(mixed, LOOPBACK, echo) as sibling:
                payload = bytes(range(256)) * 512
                marker = b"independent stream"
                with ThreadPoolExecutor(max_workers=1) as transfer:
                    upload = transfer.submit(stream.sendall, payload)
                    sibling.sendall(marker)
                    assert read(sibling, len(marker)) == marker
                    assert read(stream, len(payload)) == payload
                    upload.result(timeout=10)

                _, _, body = request(backend_ctl, "GET", "/connections")
                active = [entry for entry in body["connections"] or []
                          if entry["metadata"]["destinationPort"] == str(echo)]
                assert len(active) == 2, active
                assert {entry["metadata"]["host"] for entry in active} == {"", TARGET_NAME}, active
                # Both CONNECT streams are live over the same connection.
                source_port, = {entry["metadata"]["sourcePort"] for entry in active}
                assert int(source_port) > 0 and {
                    entry["metadata"]["sourceIP"] for entry in active
                } == {LOOPBACK}, active
                for entry in active:
                    metadata = entry["metadata"]
                    assert (metadata["type"], metadata["inboundName"], metadata["inboundUser"],
                            metadata["inboundPort"]) == (
                        "TrustTunnel", INBOUND, USER, str(backend_port),
                    ), entry
                    assert (entry["rule"], entry["rulePayload"], entry["chains"]) == (
                        "InUser", USER, ["DIRECT"],
                    ), entry

            vision["banner_roundtrip"](mixed, LOOPBACK, banner)
            with socks_tcp(mixed, "::1", echo6) as ipv6:
                marker = b"IPv6 TrustTunnel"
                ipv6.sendall(marker)
                assert read(ipv6, len(marker)) == marker
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    transport = "QUIC/H3" if quic else "TLS/H2"
    print(f"{binary}: TrustTunnel {transport} TCP, named routing, 128 KiB, server-first, IPv6 and carrier reuse passed",
          flush=True)


def check_profiles(binary, backend_port, implementation):
    proxy = {"name": OUTBOUND, "type": "trusttunnel", "server": LOOPBACK, "port": backend_port}
    profiles = [
        ("h2", {"alpn": ["h2", "http/1.1"]}, False),
        ("missing-h2", {"alpn": ["http/1.1"]}, False),
        ("udp", {"udp": True}, False),
        ("quic", {"quic": True}, False),
        ("missing-h3", {"quic": True, "alpn": ["h2"]}, False),
        ("health-check", {"health-check": True}, True),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-config-") as directory:
        home = Path(directory)
        for name, options, pending in profiles:
            config = home / f"{name}.json"
            log = home / f"{name}.fallback"
            env = os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(log)}
            config.write_text(json.dumps({"proxies": [proxy | options], "rules": [f"MATCH,{OUTBOUND}"]}))
            result = subprocess.run(
                [binary, "-d", directory, "-f", str(config), "-t"],
                env=env, capture_output=True, text=True, timeout=6,
            )
            if name.startswith("missing-"):
                expected = f"require alpn {name.removeprefix('missing-')}"
            elif pending and implementation == "native":
                expected = "trusttunnel outbound is unavailable"
            else:
                expected = "test is successful"
            assert result.returncode == int(expected != "test is successful"), (binary, name, result)
            assert expected in result.stdout + result.stderr, (binary, name, result)
            assert (log.exists() and log.stat().st_size > 0) == (
                implementation == "front-door" and pending
            ), (binary, name)
    print(f"{binary}: {len(profiles)} TrustTunnel configuration and dispatch checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [("reference", original)]
    if not args.reference_only:
        binaries.extend(
            (implementation, str(Path(binary).resolve()))
            for implementation, binary in [("native", args.build), ("front-door", args.front_door)]
            if binary
        )

    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-tls-"))
        cert, key, _ = vision["make_cert"](folder, "server", cn=SERVER_NAME, san=f"DNS:{SERVER_NAME}")
        echo = stack.enter_context(serving(vision["ThreadedTCPServer"]((LOOPBACK, 0), vision["PlainEcho"])))
        banner = stack.enter_context(serving(vision["ThreadedTCPServer"]((LOOPBACK, 0), vision["BannerEcho"])))
        echo6 = stack.enter_context(serving(EchoV6(("::1", 0), vision["PlainEcho"])))
        ctl, mixed, port = free_ports(3)
        config = {
            "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
            "hosts": {TARGET_NAME: LOOPBACK},
            "listeners": [{
                "name": INBOUND, "type": "trusttunnel", "listen": LOOPBACK, "port": port,
                "network": ["tcp"], "certificate": "cert.pem", "private-key": "key.pem",
                "users": [{"username": USER, "password": PASSWORD}],
            }],
            "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
        }
        stack.enter_context(daemon(original, json.dumps(config), ctl, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }))
        assert_pinned_tls(port, cert)
        for implementation, binary in binaries:
            check_profiles(binary, port, implementation)
            exercise(binary, ctl, port, echo, banner, echo6, cert)


if __name__ == "__main__":
    main()
