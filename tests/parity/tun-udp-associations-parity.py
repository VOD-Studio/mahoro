#!/usr/bin/env python3
"""Compare TUN UDP association scope and explicit close in two private Linux networks."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import sys
import tempfile
import time

CASES = Path(__file__).resolve().parent
strict = runpy.run_path(str(CASES / "tun-strict-route-parity.py"))
base = strict["base"]
controller, tun = base["controller"], base["tun"]
TARGETS = [
    (socket.AF_INET, strict["TARGET4"], "203.0.113.11"),
    (socket.AF_INET6, strict["TARGET6"], "2001:db8:99::11"),
]
PORT = 7012


def namespace():
    return str(Path("/proc/self/ns/net").readlink())


def serve(parent):
    assert namespace() != parent
    assert socket.if_nametoindex("veth-b") > 0
    with ExitStack() as stack:
        sockets = []
        for family, address, alternate in TARGETS:
            suffix = "/32" if family == socket.AF_INET else "/128"
            base["ip"]("addr", "add", alternate + suffix, "dev", "lo")
            for host in (address, alternate):
                for port in (PORT, PORT + 1):
                    sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                    sock.bind((host, port))
                    sockets.append(sock)
        print("ready", flush=True)
        while True:
            for sock in select.select([*sockets, sys.stdin], [], [])[0]:
                if sock == sys.stdin:
                    return
                packet, peer = sock.recvfrom(4096)
                sock.sendto(json.dumps([peer[:2], packet.hex()]).encode(), peer)


@contextmanager
def responders():
    with base["network"]() as peer, subprocess.Popen(
        ["nsenter", "--net", "--target", str(peer), sys.executable, __file__, "--serve", namespace()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as child:
        try:
            assert select.select([child.stdout], [], [], 5)[0]
            assert child.stdout.readline().strip() == "ready"
            yield
        finally:
            child.stdin.close()
            assert child.wait(timeout=5) == 0


def associations(ctl, port):
    status, _, data = controller["request"](ctl, "GET", "/connections")
    assert status == 200, status
    return [row for row in data["connections"] or [] if
            row["metadata"]["network"] == "udp" and row["metadata"]["sourcePort"] == str(port)]


def exchange(ctl, sock, host, port, payload):
    sock.sendto(payload, (host, port))
    packet, from_addr = sock.recvfrom(4096)
    origin, echoed = json.loads(packet)
    outbound = tun["CLIENT"] if sock.family == socket.AF_INET else base["V6_LOCAL"]
    assert origin[0] == outbound and 0 < origin[1] <= 65535, origin
    assert from_addr[:2] == (host, port) and echoed == payload.hex(), (from_addr, packet)
    rows = associations(ctl, sock.getsockname()[1])
    assert len(rows) == 1, rows
    row = rows[0]
    meta = row["metadata"]
    assert meta["type"] == "Tun" and row["chains"] == ["DIRECT"], row
    fields = ("sourceIP", "sourcePort", "destinationIP", "destinationPort", "inboundName", "host")
    return row["id"], origin, {key: meta.get(key) for key in fields}


def swap_descriptor(binary, env):
    owner = runpy.run_path(str(CASES / "tun-inherited-fd-parity.py"))
    ctl, mixed = controller["free_ports"](2)
    with (open("/dev/net/tun", "r+b", buffering=0,
               opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK)) as channel,
          os.fdopen(os.dup(channel.fileno()), "r+b", buffering=0) as replacement):
        old, new = channel.fileno(), replacement.fileno()
        owner["prepare_interface"](old)
        profile = strict["config"](mixed, device=owner["CONFIGURED_NAME"], mtu=1600, stack="gvisor",
                                   **{"file-descriptor": old, "inet6-address": [owner["IPV6"]]})
        profile["interface-name"] = base["VETH"]
        with (controller["daemon"](binary, json.dumps(profile), ctl, mixed, env=env,
                                   pass_fds=(old, new)), ExitStack() as sockets):
            flows = []
            for local, (family, host, _) in enumerate(TARGETS, 21996):
                sock = sockets.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                sock.bind(("0.0.0.0" if family == socket.AF_INET else "::", local))
                sock.settimeout(3)
                first = exchange(ctl, sock, host, PORT, b"owned")
                flows.append((sock, host, first))
            profile["tun"]["file-descriptor"] = new
            switched = strict["update"](ctl, profile)
            assert switched["enable"] and switched["file-descriptor"] == new, switched
            for sock, host, first in flows:
                assert exchange(ctl, sock, host, PORT + 1, b"replacement") == first
                print(json.dumps(["inherited", first[2]["sourceIP"], host]), flush=True)
        assert base["device"](owner["NAME"])["mtu"] == 1500
    assert base["device"](owner["NAME"]) is None


def mixed_handoff(binary, env):
    # A SOCKS datagram sent from the same client IP and port as a TUN
    # packet uses the tunnel's existing association. Its reply framing
    # follows the latest ingress, while metadata belongs to the first.
    ctl, mixed = controller["free_ports"](2)
    profile = strict["config"](mixed, stack="gvisor")
    profile["allow-lan"] = True
    host = strict["TARGET4"]
    target = b"\x01" + socket.inet_aton(host) + PORT.to_bytes(2, "big")
    header = b"\0\0\0" + target
    with controller["daemon"](binary, json.dumps(profile), ctl, mixed, env=env):
        tun["wait_for"](strict["startup_tun_ready"], "TUN and echo peer")
        for local, first in enumerate(("Tun", "Socks5"), 21998):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("198.18.0.1", local))
                sock.settimeout(3)
                expected = None
                for inbound in (first, "Socks5" if first == "Tun" else "Tun", first):
                    prefix = header if inbound == "Socks5" else b""
                    destination = ("127.0.0.1", mixed) if prefix else (host, PORT)
                    payload = (first + inbound).encode()
                    sock.sendto(prefix + payload, destination)
                    reply, source = sock.recvfrom(4096)
                    assert source[1] == destination[1] and reply.startswith(prefix), (source, reply)
                    origin, echoed = json.loads(reply[len(prefix):])
                    assert origin[0] == tun["CLIENT"] and echoed == payload.hex(), (origin, echoed)
                    rows = associations(ctl, sock.getsockname()[1])
                    assert len(rows) == 1 and rows[0]["metadata"]["type"] == first, rows
                    assert rows[0]["metadata"]["sourceIP"] == sock.getsockname()[0], rows[0]
                    observed = rows[0]["id"], origin
                    if expected is None:
                        expected = observed
                    assert observed == expected, (inbound, expected, observed)
                print(json.dumps(["mixed", first]), flush=True)


def exercise(binary, parent):
    assert namespace() != parent
    with responders(), tempfile.TemporaryDirectory(prefix="mahoro-tun-udp-") as directory:
        ctl, mixed = controller["free_ports"](2)
        initial = strict["config"](mixed, enabled=False)
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        baseline = strict["policy"]()
        mixed_handoff(binary, env)
        assert base["device"]() is None and strict["policy"]() == baseline
        swap_descriptor(binary, env)
        assert strict["policy"]() == baseline
        with controller["daemon"](binary, json.dumps(initial), ctl, mixed, env=env):
            number = 0
            cases = [(stack, independent, False)
                     for stack in ("gvisor", "mixed", "system", "mips")
                     for independent in (False, True)]
            cases.extend([("gvisor", False, True), ("mips", True, True)])
            for stack, independent, named in cases:
                profile = strict["config"](mixed, stack=stack, **{
                    "endpoint-independent-nat": independent,
                    "udp-timeout": 1,
                })
                options = profile["tun"]
                if named:
                    profile["tun"] = {"enable": False}
                    profile["interface-name"] = base["VETH"]
                    profile["listeners"] = [options]
                    options.update({
                        "name": "udp-tun", "type": "tun",
                        "inet4-address": ["198.19.0.1/30"],
                        "inet6-address": ["fd0a:ca11:33::1/126"],
                        "route-address": ["203.0.113.0/24", "2001:db8:99::/48"],
                    })
                active = strict["update"](ctl, profile)
                assert base["device"](), active
                if named:
                    assert not active["enable"], active
                else:
                    assert active["enable"] and active["udp-timeout"] == 1, active
                    assert active.get("endpoint-independent-nat", False) == independent, active
                with ExitStack() as sockets:
                    flows = []
                    for family, host, other in TARGETS:
                        sock = sockets.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                        sock.settimeout(3)
                        number += 1
                        local = 22000 + number
                        sock.bind(("0.0.0.0" if family == socket.AF_INET else "::", local))
                        first = exchange(ctl, sock, host, PORT, b"first")
                        assert first[2]["inboundName"] == ("udp-tun" if named else "DEFAULT-TUN"), first
                        assert exchange(ctl, sock, host, PORT + 1, b"next-port") == first
                        assert exchange(ctl, sock, other, PORT, b"next-host") == first
                        flows.append((sock, host, other, local, first))
                    # The listener setting is shorter than the tunnel's own association timer.
                    time.sleep(1.3)
                    for sock, _, other, _, first in flows:
                        assert exchange(ctl, sock, other, PORT + 1, b"after-idle") == first
                    assert strict["update"](ctl, profile) == active
                    for sock, _, other, _, first in flows:
                        assert exchange(ctl, sock, other, PORT + 1, b"after-reload") == first
                    old = base["device"]()["ifindex"]
                    options["mtu"] = 1480
                    changed = strict["update"](ctl, profile)
                    assert base["device"]()["mtu"] == 1480 and old != base["device"]()["ifindex"]
                    if not named:
                        assert changed["mtu"] == 1480, changed
                    for sock, _, other, _, first in flows:
                        resumed = exchange(ctl, sock, other, PORT + 1, b"after-recreate")
                        assert resumed == first, (stack, independent, resumed, first)
                    strict["update"](ctl, initial)
                    assert base["device"]() is None and strict["policy"]() == baseline
                    assert strict["update"](ctl, profile) == changed
                    for sock, host, other, local, first in flows:
                        assert exchange(ctl, sock, host, PORT, b"after-restore") == first
                        status, _, _ = controller["request"](ctl, "DELETE", "/connections/" + first[0])
                        assert status == 204, status
                        tun["wait_for"](lambda: not associations(ctl, local), "UDP connection removal")
                        rebound = exchange(ctl, sock, other, PORT + 1, b"reopened")
                        assert rebound[0] != first[0], rebound
                        assert first[2]["destinationIP"] == host and rebound[2]["destinationIP"] == other
                        assert first[2]["destinationPort"] == str(PORT)
                        assert rebound[2]["destinationPort"] == str(PORT + 1)
                        print(json.dumps([stack, independent, named, first[2], rebound[2]]), flush=True)
                strict["update"](ctl, initial)
                assert base["device"]() is None and strict["policy"]() == baseline
        assert strict["policy"]() == baseline
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if not binary:
            continue
        proc = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                               __file__, "--isolated", str(Path(binary).resolve()), namespace()],
                              stdout=subprocess.PIPE, text=True)
        if proc.returncode:
            print(proc.stdout, file=sys.stderr)
            proc.check_returncode()
        actual = [json.loads(row) for row in proc.stdout.splitlines()]
        if expected is None:
            expected = actual
        assert actual == expected, (binary, actual, expected)
        print(f"{binary}: {len(actual)} TUN UDP association cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent]:
            exercise(binary, parent)
        case ["--serve", parent]:
            serve(parent)
        case _:
            main()
