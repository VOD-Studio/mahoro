#!/usr/bin/env python3
"""Compare active sockets with /configs after top-level bind failures and retries."""

import argparse
from contextlib import ExitStack
import errno
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


ctl = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request, local = (ctl[key] for key in ("daemon", "free_ports", "request", "LOOPBACK"))
udp_case = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
KEYS = ("port", "socks-port", "mixed-port")


def sockets(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family) as tcp, socket.socket(family, socket.SOCK_DGRAM) as udp:
        tcp.settimeout(1)
        listening = tcp.connect_ex((host, port)) == 0
        try:
            udp.bind((host, port))
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            return listening, True
        return listening, False


def dual_stack_traffic(ports):
    # A wildcard row in the Windows UDP table cannot tell us IPV6_V6ONLY.
    # Check both families against the same private IPv4 echo target.
    with ExitStack() as stack:
        echo = stack.enter_context(ctl["serving"](socketserver.UDPServer((local, 0), udp_case["Echo"])))
        target = udp_case["target"](local, echo)
        for host in (local, "::1"):
            for port in ports:
                with socket.create_connection((host, port), timeout=3) as tcp:
                    tcp.sendall(b"\x05\x01\x00")
                    assert ctl["read_exact"](tcp, 2) == b"\x05\x00"
                client = udp_case["start_client"](stack, seconds=4, listen=host)
                udp_case["exchange"](client, port, target, b"dual-stack", listen=host)


def occupy(port, transport):
    busy = socket.socket(socket.AF_INET, transport)
    try:
        # A closed listener can briefly retain its port on Windows. Wait for
        # exclusive ownership before inducing the next bind failure.
        deadline = time.monotonic() + 1
        while True:
            try:
                busy.bind((local, port))
                break
            except OSError as error:
                if error.errno != errno.EADDRINUSE or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
        if transport == socket.SOCK_STREAM:
            busy.listen()
        return busy
    except OSError:
        busy.close()
        raise


def conflict_state(base, key, port, transport):
    # SOCKS only publishes both sockets together. Mixed publishes its TCP
    # address even when a failed UDP bind closes the TCP socket.
    disabled = base | {key: 0}
    moved = base | {key: port}
    if transport == socket.SOCK_STREAM or key == "socks-port":
        return disabled, disabled
    return moved, moved if key == "port" else disabled


def exercise(binary, fallback):
    control, http, socks, mixed, other = free_ports(5)
    ports = (http, socks, mixed)
    base = dict(zip(KEYS, ports, strict=True))
    options = {"log-level": "warning", "rules": ["IP-CIDR,127.0.0.1/32,DIRECT,no-resolve", "MATCH,REJECT"]}
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    count = 0

    def payload(config):
        return json.dumps(options | config)

    def change(method, config):
        if method == "PATCH":
            status, _, data = request(control, method, "/configs", config)
        else:
            path = "/configs?force=true" if method == "force" else "/configs"
            status, _, data = request(control, "PUT", path, {"payload": payload(config)})
        assert status == 204, (binary, method, config, status, data)

    def verify(reported, *, active=None, hosts=(local,), named=()):
        nonlocal count
        if active is None:
            active = reported
        status, _, current = request(control, "GET", "/configs")
        got = {key: current[key] for key in KEYS}
        assert status == 200 and got == reported, (binary, count, got, reported)
        check = ctl["listener_snapshot"](process, control) or sockets
        for host in (local, "::1"):
            for port in (*ports, other):
                expected = (host in hosts and port in active.values() or host == local and port in named,
                            host in hosts and port in (active["socks-port"], active["mixed-port"]))
                bound = check(host, port)
                assert bound == expected, (binary, count, host, port, got, bound, expected)
        count += 1

    for key in KEYS:
        for transport in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            conflict = base | {key: other}
            reported, active = conflict_state(base, key, other, transport)
            with occupy(other, transport) as held, daemon(
                binary, payload(conflict), control, reported["mixed-port"], env=env, with_process=True,
            ) as (home, process):
                # When the expected Mixed port is zero the controller starts
                # answering before the listener attempts its first bind.
                if not reported["mixed-port"]:
                    until = time.monotonic() + 3
                    while "Start Mixed(http+socks) server error:" not in (home / "process.log").read_text():
                        assert time.monotonic() < until, binary
                        time.sleep(0.01)
                held.close()
                verify(reported, active=active)
                change("PUT", base)
                verify(reported, active=active)
                change("PATCH", {"mode": "rule"})
                verify(reported)
                change("force", base)
                verify(base)

    with daemon(binary, payload(base), control, mixed, env=env, with_process=True) as (_, process):
        for method in ("PATCH", "force"):
            for key in KEYS:
                for transport in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                    conflict = base | {key: other}
                    with occupy(other, transport):
                        change("PUT", conflict)
                    verify(base)
                    with occupy(other, transport):
                        change(method, conflict)
                    reported, active = conflict_state(base, key, other, transport)
                    verify(reported, active=active)
                    change("PUT", base)
                    verify(reported, active=active)
                    change("PATCH", {"mode": "rule"})
                    verify(reported)
                    change(method, conflict)
                    verify(conflict)
                    change(method, base)
                    verify(base)

        change("PATCH", dict.fromkeys(KEYS + ("redir-port", "tproxy-port"), other))
        verify({"port": other, "socks-port": 0, "mixed-port": 0})
        change("PATCH", base)
        verify(base)
        # ReCreateHTTP runs before ReCreateMixed. An old Mixed socket still
        # owns the port during an HTTP takeover but the reverse order succeeds.
        takeover = base | {"port": mixed, "mixed-port": 0}
        change("PATCH", takeover)
        verify(takeover | {"port": 0})
        change("PATCH", takeover)
        verify(takeover)
        change("PATCH", base)
        change("PATCH", {"port": 0, "mixed-port": http})
        verify(base | {"port": 0, "mixed-port": http})
        change("PATCH", base)
        verify(base | {"port": 0})
        change("PATCH", base)
        verify(base)
        for host, expected in (("::1", ()), ("[::1]", ("::1",)), ("localhost", (local,)),
                               ("[localhost]", (local,)), ("LOCALHOST", ()), ("localhost.", ()), ("127.1", ()),
                               ("[127.0.0.1]", (local,)), ("bad host", ()), ("[broken", ()),
                               ("*", (local, "::1")), (local, (local,))):
            change("PATCH", base | {"allow-lan": True, "bind-address": host})
            verify(base if expected else dict.fromkeys(KEYS, 0), hosts=expected)
            if host == "*":
                dual_stack_traffic((socks, mixed))

        named = {"listeners": [{"type": "http", "name": "extra", "listen": local, "port": http}]}
        rest = base | {"port": 0}
        change("force", rest | named)
        verify(rest)
        change("force", rest | named)
        verify(rest, named=(http,))
        change("force", base)
        verify(base)

    with daemon(binary, payload(base | named), control, mixed, env=env, with_process=True) as (_, process):
        verify(rest, named=(http,))
        change("PUT", base)
        verify(rest)
        change("force", base)
        verify(base)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {count} /configs and IPv4/IPv6 socket checks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-top-listeners-") as directory:
        for path in filter(None, (args.original, args.build, args.front_door)):
            exercise(str(Path(path).resolve(strict=True)), Path(directory, "fallback.log"))


if __name__ == "__main__":
    main()
