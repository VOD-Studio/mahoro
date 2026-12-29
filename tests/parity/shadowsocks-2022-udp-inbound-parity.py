#!/usr/bin/env python3
"""Compare Shadowsocks 2022 UDP ingress using live mihomo client sessions."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import struct
import tempfile
import time


cases = Path(__file__).resolve().parent
outbound = runpy.run_path(str(cases / "shadowsocks-udp-parity.py"))
socks = outbound["socks"]
classic = runpy.run_path(str(cases / "shadowsocks-inbound-parity.py"))
daemon, free_ports, request, serving, start_client, target = (
    outbound[name] for name in ("daemon", "free_ports", "request", "serving", "start_client", "target")
)
LOOPBACK = outbound["LOOPBACK"]
METHODS = outbound["SS2022"]
SELECT = classic["select"]
SESSION = classic["session"]


def capture(client, mixed, wire, destination, payload):
    client.sendto(b"\0\0\0" + destination + payload, (LOOPBACK, mixed))
    return wire.recvfrom(65535)


def exchange(client, mixed, wire, ingress, upstream, dest, payload, bound, expected_bound):
    packet, outbound_peer = upstream
    ingress.sendto(packet, (LOOPBACK, bound))
    encrypted, sender = ingress.recvfrom(65535)
    assert sender == (LOOPBACK, expected_bound), sender
    wire.sendto(encrypted, outbound_peer)
    data, sender = client.recvfrom(65535)
    header = b"\0\0\0" + dest
    assert sender == (LOOPBACK, mixed) and data.startswith(header), (sender, data)
    assert data[len(header) + 2:] == payload, data
    return struct.unpack("!H", data[len(header):len(header) + 2])[0]


def no_reply(ingress, port, packet):
    ingress.settimeout(0.15)
    try:
        socks["no_reply"](ingress, port, packet)
    finally:
        ingress.settimeout(2)


def verify(binary, original, destinations):
    ctl, mixed, client_ctl, client_mixed, *ports = free_ports(4 + 2 * len(METHODS))
    with (tempfile.TemporaryDirectory(prefix="mahoro-ss2022-udp-inbound-"),
          ExitStack() as stack):
        wire = start_client(stack)
        proxies = []
        listeners = []
        for index, (method, password) in enumerate(METHODS):
            first, next_port = ports[2 * index:2 * index + 2]
            key, _, user = password.partition(":")
            node = {"name": f"ss-{index}", "type": "ss", "server": LOOPBACK, "port": wire.getsockname()[1],
                    "cipher": method, "password": password, "udp": True}
            listener = {"name": node["name"], "type": "shadowsocks", "listen": LOOPBACK,
                        "port": f"{first}/{next_port}", "cipher": method, "password": key}
            if user:
                listener.update(users={"account": user}, rule="known")
            else:
                listener["proxy"] = "Forced"
            proxies.append(node)
            listeners.append(listener)

        server = f"""mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
proxies: [{{name: Forced, type: direct}}, {{name: Allowed, type: direct}}]
sub-rules:
  known: ["IN-USER,account,Allowed", "MATCH,REJECT"]
rules: ["MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
        names = [proxy["name"] for proxy in proxies]
        client = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]
rules: ["MATCH,Choose"]
"""
        env = {}
        stack.enter_context(daemon(binary, server, ctl, mixed, env=env))
        stack.enter_context(daemon(original, client, client_ctl, client_mixed))

        main, second = destinations
        for index, (method, password) in enumerate(METHODS):
            name = f"ss-{index}"
            bound, other = ports[2 * index:2 * index + 2]
            user, chain, rule = ("account", "Allowed", "InUser") if ":" in password else ("", "Forced", "")
            SELECT(client_ctl, name)
            with ExitStack() as sessions:
                first, separate, at, moved = (start_client(sessions) for _ in range(4))
                original_payload = b"first"
                opening = capture(first, client_mixed, wire, main, original_payload)
                source = exchange(first, client_mixed, wire, at, opening, main, original_payload, bound, bound)
                old = SESSION(ctl, name, "udp", user, chain, rule,
                              inbound_port=bound, sourcePort=str(at.getsockname()[1]))

                # A captured datagram from this local test session is rejected on
                # both ports, and an authentication failure does not consume its ID.
                no_reply(moved, other, opening[0])
                later = capture(first, client_mixed, wire, second, b"")
                corrupted = later[0][:-1] + bytes([later[0][-1] ^ 1])
                no_reply(moved, other, corrupted)
                assert exchange(first, client_mixed, wire, moved, later, second, b"", other, bound) == source
                current = SESSION(ctl, name, "udp", user, chain, rule,
                                  inbound_port=bound, sourcePort=str(at.getsockname()[1]))
                assert current["id"] == old["id"], current
                assert (current["upload"], current["download"]) == (5, 9), current

                assert request(ctl, "DELETE", "/connections/" + old["id"])[0] == 204
                time.sleep(0.05)
                renewed = capture(first, client_mixed, wire, main, b"renewed")
                exchange(first, client_mixed, wire, moved, renewed, main, b"renewed", other, bound)
                reopened = SESSION(ctl, name, "udp", user, chain, rule,
                                   inbound_port=bound, sourcePort=str(at.getsockname()[1]))
                assert reopened["id"] != old["id"], reopened

                independent = capture(separate, client_mixed, wire, main, b"independent")
                exchange(separate, client_mixed, wire, at, independent, main,
                         b"independent", bound, bound)
                _, _, snapshot = request(ctl, "GET", "/connections")
                connections = [row for row in snapshot["connections"] or []
                               if row["metadata"]["inboundName"] == name]
                assert len(connections) == 2, connections
            print(f"{binary}: {method} {name} UDP, authentication, replay and roaming passed", flush=True)


def retention(binary, original, dest):
    """No new packets should be necessary to reclaim the 300-second session state."""
    bench = runpy.run_path(str(cases / "benchmark-connection-memory.py"))
    ctl, mixed, client_ctl, client_mixed, port = free_ports(5)
    method, password = METHODS[0]
    server = f"mixed-port: {mixed}\nmode: direct\nfind-process-mode: off\nlog-level: warning\nlisteners:"
    server += outbound["listener"]("local", method, password, port)
    client = f"mixed-port: {client_mixed}\nmode: rule\nfind-process-mode: off\nlog-level: warning\nproxies:"
    client += outbound["proxy"]("Test", method, password, port) + '\nrules: ["MATCH,Test"]\n'
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        counter = stack.enter_context(bench["probe"]["measure"](bench["probe"]["build"](tmp)))
        _, process = stack.enter_context(daemon(binary, server, ctl, mixed, env=counter.env, with_process=True))
        stack.enter_context(daemon(original, client, client_ctl, client_mixed))
        clients = [start_client(stack, listen="127.0.0.2") for _ in range(256)]
        idle = bench["sample"](process.pid, counter)
        for i, sock in enumerate(clients):
            outbound["exchange"](sock, client_mixed, dest, i.to_bytes(4, "big"))
        last = time.monotonic()
        assert len(outbound["snapshot"](ctl)["connections"]) == len(clients)

        def quiet(age):
            time.sleep(max(0, last + age - time.monotonic()))
            assert time.monotonic() - last < age + 2
            assert process.poll() is None
            row = bench["sample"](process.pid, counter)
            assert row["socket_fds"] == idle["socket_fds"]
            assert not outbound["snapshot"](ctl)["connections"]
            return row["live_usable_bytes"]

        settled, retained, expired = quiet(75), quiet(290), quiet(375)
        print(f"{binary}: SS2022 live heap after 75/290/375 idle seconds: "
              f"{settled}/{retained}/{expired} bytes", flush=True)
        # The forwarding sockets are gone at all three checkpoints. The
        # client state must survive until its own deadline, then be freed.
        growth = settled - idle["live_usable_bytes"]
        assert growth > 0 and retained - idle["live_usable_bytes"] >= growth * 0.9
        assert expired - idle["live_usable_bytes"] < growth / 2
        outbound["exchange"](clients[0], client_mixed, dest, b"resume")
        assert len(outbound["snapshot"](ctl)["connections"]) == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--retention", action="store_true", help="check 375 seconds of real silence on Linux/glibc")
    args = parser.parse_args()
    if args.retention and (not args.build or not __debug__):
        parser.error("--retention needs a build and assertions enabled")
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        udp = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
               for _ in range(2)]
        for binary in (original, args.build):
            if binary:
                verify(str(Path(binary).resolve()), original, [target(LOOPBACK, port) for port in udp])
        if args.retention:
            retention(str(Path(args.build).resolve()), original, target(LOOPBACK, udp[0]))


if __name__ == "__main__":
    main()
