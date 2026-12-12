#!/usr/bin/env python3
"""Replay local OpenVPN outbound traffic against the pinned Go protocol peer."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, suppress
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
socks = runpy.run_path(str(CASES / "vless-vision-parity.py"))
daemon, free_ports, request = (controller[key] for key in ("daemon", "free_ports", "request"))
read, socks_tcp, target = (socks[key] for key in ("read", "socks_tcp", "target"))
LOCAL = "127.0.0.1"
NAME = "Local VPN"
HOST = "inside.openvpn.fixture"
RELAY = "Carrier relay"


def line(process, timeout=5):
    deadline = time.monotonic() + timeout
    result = bytearray()
    while time.monotonic() < deadline:
        if not select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        value = process.stdout.read(1)
        if not value:
            raise AssertionError("OpenVPN peer exited")
        if value == b"\n":
            return result.decode()
        result.extend(value)
    raise AssertionError(f"OpenVPN peer did not emit a complete line: {result!r}")


@contextmanager
def peer(binary, transport, home, *options):
    log_path = home / f"peer-{transport}.log"
    with log_path.open("wb") as log:
        process = subprocess.Popen([binary, transport, *options], stdout=subprocess.PIPE, stderr=log, bufsize=0)
        try:
            yield process, json.loads(line(process))
        except Exception:
            print(f"{transport} OpenVPN peer log\n{log_path.read_text()}")
            raise
        finally:
            process.terminate()
            try:
                process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()


def options(details, transport):
    return {
        "name": NAME, "type": "openvpn", "server": LOCAL, "port": details["port"],
        "proto": transport, "cipher": details["cipher"], "ca": details["ca"],
        "username": "local-openvpn-fixture", "password": "local-fixture-password",
        "ping": 1, "ping-restart": 3, "handshake-timeout": 8, "ip-stack": {"mode": "mips"},
        # The reference advertises UDP and forwards packets independently of this option.
        "udp": False,
    }


def make_config(mixed, details, transport, relay):
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
        "hosts": {HOST: details["targets"][0]["ip"]},
        "proxies": [options(details, transport)],
        "rules": [f"MATCH,{NAME}"],
    }
    if relay:
        config["proxies"][0]["dialer-proxy"] = RELAY
        config["proxies"].append({
            "name": RELAY, "type": "socks5", "server": LOCAL,
            "port": relay, "udp": True,
        })
    return config


def reload(controller_port, config):
    status, _, reply = request(controller_port, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
    assert status == 204, (status, reply)


def echo_tcp(sock, body):
    with ThreadPoolExecutor(max_workers=1) as workers:
        send = workers.submit(sock.sendall, body)
        actual = read(sock, len(body))
        send.result(timeout=10)
    assert actual == body


def echo_udp(mixed, targets):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.connect((LOCAL, mixed))
        client.settimeout(3)
        for turn, destination in enumerate((targets[0], targets[1], targets[0])):
            header = b"\0\0\0" + target(destination["ip"], destination["udp"])
            payload = (b"UDP inside OpenVPN " + bytes([turn])) * (turn + 1)
            client.send(header + payload)
            assert client.recv(4096) == header + payload, destination


def validate(binary, flavor, configured, home):
    fixture_key = subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        check=True, capture_output=True, text=True, timeout=5,
    ).stdout
    unsupported_system = "OpenVPN System nameserver is unavailable" if flavor == "native" else ""
    fallback_cases = {"remote-dns-system-host", "remote-dns-dhcp-interface"}
    for name, changes, error in (
        ("valid", {}, ""),
        ("defer-identity-check", {"cert": configured["ca"], "key": fixture_key}, ""),
        ("ca", {"ca": ""}, "openvpn config requires inline <ca> block"),
        ("timeout", {"handshake-timeout": -1}, "openvpn handshake timeout must be non-negative"),
        ("transition", {"tran-window": -1}, "openvpn tran-window must be non-negative"),
        ("remote-dns-empty", {"remote-dns-resolve": True}, ""),
        ("remote-dns", {"remote-dns-resolve": True, "dns": ["10.42.9.1"]}, ""),
        ("remote-dns-system", {"remote-dns-resolve": True, "dns": ["system"]}, ""),
        ("remote-dns-system-host", {"remote-dns-resolve": True, "dns": ["system#DIRECT"]}, unsupported_system),
        ("remote-dns-dhcp-interface", {"remote-dns-resolve": True, "dns": ["dhcp://system#DIRECT"]}, unsupported_system),
    ):
        proxies = [configured | changes]
        config = home / f"{name}.yaml"
        config.write_text(json.dumps({"proxies": proxies, "rules": [f"MATCH,{NAME}"]}))
        fallback = home / f"{name}.fallback"
        result = subprocess.run(
            [binary, "-d", str(home), "-f", str(config), "-t"], capture_output=True, text=True,
            env=os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}, timeout=6,
        )
        assert result.returncode == bool(error) and error in result.stdout + result.stderr, (name, result)
        used_fallback = fallback.exists() and bool(fallback.stat().st_size)
        assert used_fallback == (name in fallback_cases and flavor == "front"), (name, result)


def exercise(binary, flavor, original, fixture, transport, proxied):
    controller_port, mixed, relay_ctl, relay_mixed = free_ports(4)
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-openvpn-")))
        process, details = stack.enter_context(peer(fixture, transport, directory))
        if transport == "tcp" and not proxied:
            validate(binary, flavor, options(details, transport), directory)
        if proxied:
            relay = {"mixed-port": relay_mixed, "mode": "rule", "log-level": "warning",
                     "rules": ["MATCH,DIRECT"]}
            stack.enter_context(daemon(original, json.dumps(relay), relay_ctl, relay_mixed))
            reload(relay_ctl, relay)
        configured = make_config(mixed, details, transport, relay_mixed if proxied else None)
        fallback = directory / "live.fallback"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(configured), controller_port, mixed, env=env))
        reload(controller_port, configured)
        status, _, info = request(controller_port, "GET", "/proxies/Local%20VPN")
        assert status == 200 and info["type"] == "OpenVPN" and info["udp"], info
        v4, v6 = details["targets"]
        with socks_tcp(mixed, HOST, v4["tcp"]) as first:
            echo_tcp(first, bytes(range(256)) * 512)
            assert line(process) == "authenticated"
            with socks_tcp(mixed, v6["ip"], v6["tcp"]) as sibling:
                echo_tcp(sibling, b"another TCP connection through the same OpenVPN session")
                echo_udp(mixed, details["targets"])
            echo_tcp(first, b"first stream outlived its sibling")
            if transport == "tcp" and not proxied:
                reloaded = directory / "reloaded"
                reloaded.mkdir()
                next_peer, replacement = stack.enter_context(peer(fixture, transport, reloaded))
                reload(controller_port, make_config(mixed, replacement, transport, None))
                with socks_tcp(mixed, HOST, replacement["targets"][0]["tcp"]) as new:
                    echo_tcp(new, b"new stream uses the reloaded OpenVPN peer")
                assert line(next_peer) == "authenticated"
                echo_tcp(first, b"existing stream keeps its OpenVPN session across reload")
            assert line(process, 3) == "ping"
            first.settimeout(6)
            with suppress(ConnectionResetError):
                assert first.recv(1) == b"", "ping-restart must close an idle tunnel"
        assert not fallback.exists() or not fallback.stat().st_size, fallback
    mode = "via SOCKS5" if proxied else "direct"
    print(f"{flavor} {transport} {mode}: authenticated shared dual-stack TCP and UDP, 128 KiB, ping and idle closure", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True, type=Path)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    fixture, original = str(args.peer.resolve()), str(args.original.resolve())
    for flavor, candidate in [("go", args.original), ("native", args.build), ("front", args.front_door)]:
        if candidate:
            binary = str(candidate.resolve())
            # Cover both connected carriers and named dialer-proxy chaining.
            for transport in ("tcp", "udp"):
                for proxied in (False, True):
                    exercise(binary, flavor, original, fixture, transport, proxied)


if __name__ == "__main__":
    main()
