#!/usr/bin/env python3
"""Compare Mieru TCP outbound and UDP associations against the pinned Mihomo listener."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
udp = runpy.run_path(str(CASES / "udp-receive-window-parity.py"))
free_ports, request, serving = (
    controller[key] for key in ("free_ports", "request", "serving")
)
socks_tcp, read = vision["socks_tcp"], vision["read"]
LOCAL = "127.0.0.1"
CARRIER = "::1"
SERVER = "carrier.mieru.fixture"
TARGET = "echo.mieru.fixture"
UDP_TARGET = "packets.mieru.fixture"
USER, PASSWORD = "outbound-fixture", "local-fixture-password"
OUTBOUND, INBOUND = "Mieru-client", "Mieru-peer"
PREFIX = bytes(3)


class Binary:
    def __init__(self, path, wine):
        self.path = str(Path(path).resolve())
        self.prefix = (wine,) if wine else ()

    def native_path(self, path):
        if self.prefix:
            return "Z:" + str(Path(path).resolve()).replace("/", "\\")
        return os.fspath(path)

    def environment(self, env):
        result = dict(env or {})
        if "RUST_ANYTHING_FALLBACK_LOG" in result:
            result["RUST_ANYTHING_FALLBACK_LOG"] = self.native_path(result["RUST_ANYTHING_FALLBACK_LOG"])
        return result

    def test_config(self, home, config, fallback):
        return subprocess.run(
            [*self.prefix, self.path, "-d", self.native_path(home), "-f", self.native_path(config), "-t"],
            env=os.environ | self.environment({"RUST_ANYTHING_FALLBACK_LOG": fallback}),
            capture_output=True, text=True, timeout=12,
        )


def parse_binaries(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--wine", help="run x86-64 Windows .exe files with this Wine executable")
    args = parser.parse_args()
    paths = {"go": args.original, "native": args.build, "front": args.front_door}
    if args.wine and any(Path(path).suffix.lower() != ".exe" for path in paths.values() if path):
        parser.error("--wine requires Windows .exe candidates")
    return {name: Binary(path, args.wine) for name, path in paths.items() if path}


def daemon(binary, config, ctl, mixed, *, env=None):
    return controller["daemon"](
        binary.path, config, ctl, mixed, env=binary.environment(env),
        prefix=binary.prefix, native_path=binary.native_path,
    )


def nearby_ports():
    for _ in range(16):
        with socket.socket(socket.AF_INET6) as first, socket.socket(socket.AF_INET6) as second:
            first.bind((CARRIER, 0))
            port = first.getsockname()[1]
            try:
                second.bind((CARRIER, port + 1))
            except OSError:
                continue
            return port, port + 1
    raise AssertionError("could not reserve a private fixture port range")


def reload(ctl, config):
    result = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
    assert result[0] == 204, result


def proxy(port):
    return {
        "type": "mieru", "name": OUTBOUND, "server": CARRIER, "port": port,
        "username": USER, "password": PASSWORD, "transport": "TCP", "udp": True,
    }


def check_profiles(binary, flavor, port):
    profiles = [
        ("default", {}, ""),
        ("off", {"multiplexing": "MULTIPLEXING_OFF", "udp": False}, ""),
        ("middle", {"multiplexing": "MULTIPLEXING_MIDDLE", "handshake-mode": "HANDSHAKE_STANDARD"}, ""),
        ("high", {"multiplexing": "MULTIPLEXING_HIGH", "handshake-mode": "HANDSHAKE_DEFAULT"}, ""),
        ("port-range", {"port": 0, "port-range": f"{port}-{port + 1}"}, ""),
        ("transport", {"transport": "tcp"}, "transport must be TCP or UDP"),
        ("both-ports", {"port-range": f"{port}-{port + 1}"}, "port and port-range cannot be set at the same time"),
        ("password", {"password": "p" * 65}, "user password exceeds 64 bytes"),
        ("multiplexing", {"multiplexing": "high"}, "invalid multiplexing level: high"),
        ("handshake", {"handshake-mode": "standard"}, "invalid handshake mode: standard"),
        ("raw-udp", {"transport": "UDP"}, ""),
        ("no-wait", {"handshake-mode": "HANDSHAKE_NO_WAIT"}, ""),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-outbound-config-") as home:
        for name, options, diagnostic in profiles:
            fallback = Path(home, f"{name}.fallback")
            config = Path(home, f"{name}.yaml")
            config.write_text(json.dumps({"proxies": [proxy(port) | options], "rules": [f"MATCH,{OUTBOUND}"]}))
            result = binary.test_config(home, config, fallback)
            assert result.returncode == int(bool(diagnostic)) and diagnostic in result.stdout + result.stderr, (
                name, diagnostic, result,
            )
            assert not fallback.exists() or not fallback.read_bytes(), (
                name, flavor, fallback.read_text() if fallback.exists() else "",
            )
    print(f"{flavor}: {len(profiles)} Mieru configuration and dispatch checks", flush=True)


def connections(ctl):
    status, _, result = request(ctl, "GET", "/connections")
    assert status == 200, result
    return result["connections"] or []


def tracked(ctl, deadline, predicate, count):
    while True:
        entries = [row for row in connections(ctl) if predicate(row)]
        if len(entries) == count:
            return entries
        if time.monotonic() >= deadline:
            raise AssertionError(("active connection count", count, len(entries), entries[:2]))
        time.sleep(0.025)


def roundtrip(stream, payload):
    stream.sendall(payload)
    assert read(stream, len(payload)) == payload


def check_udp(ctl, mixed, destinations, server):
    def through_mieru(row):
        return row["metadata"]["network"] == "udp" and row["chains"][-1] == OUTBOUND

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as socket_udp:
        socket_udp.connect((LOCAL, mixed))
        socket_udp.settimeout(4)
        for host, port, payload in [
            (UDP_TARGET, destinations[0], b"first target is locally resolved"),
            (LOCAL, destinations[1], bytes(range(256)) * 16),
            (LOCAL, destinations[0], b""),
            (LOCAL, destinations[1], b"after empty payload"),
        ]:
            socket_udp.send(PREFIX + udp["target"](host, port) + payload)
            response = socket_udp.recv(128)
            expected = PREFIX + udp["target"](LOCAL, port) + udp["fingerprint"](payload)
            assert response == expected, (host, port, len(payload), response)
        association, = tracked(ctl, time.monotonic() + 3, through_mieru, 1)
        assert association["metadata"]["remoteDestination"] == server, association
        header = PREFIX + udp["target"](LOCAL, destinations[1])
        socket_udp.settimeout(0.35)
        socket_udp.send(header + b"\xff\0\0\0\0")  # The fixture sends a valid empty reply.
        try:
            reply = socket_udp.recv(128)
        except TimeoutError:
            pass
        else:
            raise AssertionError(("the pinned outbound treats an empty UDP reply as EOF", reply))
        tracked(ctl, time.monotonic() + 3, through_mieru, 0)
        socket_udp.settimeout(4)
        payload = b"new association after the empty reply"
        socket_udp.send(header + payload)
        assert socket_udp.recv(128) == header + udp["fingerprint"](payload)
        replacement, = tracked(ctl, time.monotonic() + 3, through_mieru, 1)
        assert association["id"] != replacement["id"]


def exercise(binary, flavor, backend_ctl, ports, echo, datagrams, profile, hop=None, *, transport="TCP"):
    ctl, mixed = free_ports(2)
    entry = proxy(ports[0]) | {"transport": transport}
    count = 12
    if profile == "off":
        entry.update({"port": 0, "port-range": f"{ports[0]}-{ports[1]}", "multiplexing": "MULTIPLEXING_OFF"})
    elif profile == "high":
        entry.update({"server": SERVER, "handshake-mode": "HANDSHAKE_STANDARD", "multiplexing": "MULTIPLEXING_HIGH", "dialer-proxy": "hop"})
    else:
        entry["server"] = SERVER
    chain = [] if hop is None else [{"name": "hop", "type": "socks5", "server": LOCAL, "port": hop[1],
                                      "udp": transport == "UDP"}]
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
        "hosts": {UDP_TARGET: LOCAL} | ({} if hop and transport == "TCP" else {SERVER: CARRIER}),
        "proxies": [*chain, entry], "rules": [f"MATCH,{OUTBOUND}"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-mieru-outbound-") as home:
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, json.dumps(config), ctl, mixed, env=env), ExitStack() as clients:
            reload(ctl, config)
            old_remote = {entry["id"] for entry in connections(backend_ctl)}
            old_hop = {entry["id"] for entry in connections(hop[0])} if hop else set()

            def current_tcp(entry):
                metadata = entry["metadata"]
                return entry["id"] not in old_remote and (
                    metadata["network"], metadata["destinationPort"], metadata["inboundName"],
                ) == ("tcp", str(echo), INBOUND)

            status, _, info = request(ctl, "GET", f"/proxies/{OUTBOUND}")
            assert (status, info["type"], info["udp"], info["uot"]) == (200, "Mieru", True, True), info
            streams = [clients.enter_context(socks_tcp(mixed, TARGET if i == 0 else LOCAL, echo)) for i in range(count)]
            for i, stream in enumerate(streams):
                roundtrip(stream, f"logical stream {i}".encode())
            with ThreadPoolExecutor(max_workers=1) as transfers:
                large = transfers.submit(roundtrip, streams[0], bytes(range(256)) * 512)
                roundtrip(streams[1], b"independent stream")
                large.result(timeout=10)
            remote = tracked(backend_ctl, time.monotonic() + 4, current_tcp, count)
            metadata = [row["metadata"] for row in remote]
            links = {(row["sourcePort"], row["inboundPort"]) for row in metadata}
            assert {int(row["inboundPort"]) for row in metadata} <= set(ports), metadata
            hosts = {row["host"] for row in metadata}
            assert hosts == {"", TARGET}, hosts
            assert {(row["type"], row["inboundUser"], row["sourceIP"]) for row in metadata} == {
                ("Mieru", USER, CARRIER),
            }, metadata
            if profile == "off":
                assert len(links) == count, links
            else:
                assert len(links) < count, links
            tracked(ctl, time.monotonic() + 4,
                    lambda row: row["metadata"]["network"] == "tcp" and row["chains"][-1] == OUTBOUND, count)
            if hop:
                tracked(hop[0], time.monotonic() + 4,
                        lambda row: row["id"] not in old_hop and row["metadata"]["destinationPort"] == str(ports[0])
                        and row["upload"] > 0 and row["download"] > 0,
                        len(links))

            check_udp(ctl, mixed, datagrams, entry["server"])
            streams[0].close()
            roundtrip(streams[-1], b"live after sibling closes")
            tracked(backend_ctl, time.monotonic() + 4, current_tcp, count - 1)
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{flavor}: {profile} {len(links)}/{count} {transport} carriers, 128 KiB, sibling closure, UDP A/B/A/B and reacquisition", flush=True)


def main():
    binaries = parse_binaries(__doc__)
    original = binaries["go"]
    with ExitStack() as stack:
        echo = stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])))
        datagrams = [stack.enter_context(serving(udp["UdpServer"]((LOCAL, 0), udp["DatagramPeer"]))) for _ in range(2)]
        ports = nearby_ports()
        backend_ctl, mixed, hop_ctl, hop_mixed = free_ports(4)
        backend = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
            "hosts": {TARGET: LOCAL}, "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
            # Separate carrier and target address families so the Go loopback detector
            # can distinguish the two local daemons' TCP source addresses.
            "listeners": [{"name": INBOUND, "type": "mieru", "listen": CARRIER,
                           "port": f"{ports[0]}-{ports[1]}", "transport": "TCP", "users": {USER: PASSWORD}}],
        }
        stack.enter_context(daemon(original, json.dumps(backend), backend_ctl, mixed))
        reload(backend_ctl, backend)
        hop = {"mixed-port": hop_mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
               "hosts": {SERVER: CARRIER}, "rules": ["MATCH,DIRECT"]}
        stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_mixed))
        reload(hop_ctl, hop)
        for flavor, binary in binaries.items():
            check_profiles(binary, flavor, ports[0])
            for profile in ("off", "default", "high"):
                exercise(binary, flavor, backend_ctl, ports, echo, datagrams, profile,
                         (hop_ctl, hop_mixed) if profile == "high" else None)


if __name__ == "__main__":
    main()
