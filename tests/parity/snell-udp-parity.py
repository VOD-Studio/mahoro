#!/usr/bin/env python3
"""Check Snell datagram relay against live mihomo listeners."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, request, serving, target, exchange, connection, start_client, no_reply = (
    socks[name] for name in ("daemon", "free_ports", "request", "serving", "target", "exchange",
                             "connection", "start_client", "no_reply")
)
LOOPBACK = socks["LOOPBACK"]


class UdpEndpoint(socketserver.UDPServer):
    max_packet_size = 65535


class UdpEndpointV6(UdpEndpoint):
    address_family = socket.AF_INET6


def wait_for_route(mixed, destination, name):
    deadline = time.monotonic() + 5
    while True:
        # The controller can answer before the UDP route is ready. Keep the
        # probe on its own source socket so it does not affect traffic counters.
        with ExitStack() as probes:
            probe = start_client(probes, seconds=0.2)
            try:
                exchange(probe, mixed, destination, b"ready")
            except TimeoutError:
                if time.monotonic() >= deadline:
                    raise AssertionError(f"Snell route {name} did not relay a readiness datagram") from None
            else:
                return


def verify(binary, original, primary, alternate, ipv6, version, inbound):
    client_binary, relay_binary = (original, binary) if inbound else (binary, original)
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_mixed, disabled_port, *ports = free_ports(10)
    listeners = []
    nodes = []
    modes = ("default", "unshaped", "unsafe-raw") if version == 6 else ("plain", "http", "tls")
    for mode, port in zip(modes, ports, strict=True):
        options = {"name": mode, "type": "snell", "version": version, "udp": True,
                   "psk": "snell-loopback-测试", "port": port}
        if version == 6:
            options["mode"] = mode
        elif mode != "plain":
            options["obfs-opts"] = {"mode": mode, "host": "fixture.test"}
        nodes.append(options | {"server": LOOPBACK})
        listener = options | {"listen": LOOPBACK, "proxy": "Relay"}
        if port == ports[0]:
            del listener["udp"]
        listeners.append(listener)
    disabled = {"name": "disabled", "port": disabled_port}
    listeners.append(listeners[0] | disabled | {"udp": False})
    nodes.append(nodes[0] | {"name": "chained", "dialer-proxy": "hop"})
    names = [node["name"] for node in nodes]
    nodes.append(nodes[0] | disabled)
    nodes.append({"type": "socks5", "name": "hop", "server": LOOPBACK, "port": hop_mixed})
    relay = f"""mixed-port: {relay_mixed}
mode: rule
log-level: warning
proxies: [{{name: Relay, type: direct}}]
rules: ['MATCH,REJECT']
listeners: {json.dumps(listeners)}
"""
    config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
hosts: {{udp-target.test: {LOOPBACK}}}
proxies: {json.dumps(nodes)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([*names, "disabled"])}}}]
rules: ['MATCH,Choose']
"""
    hop = f"mixed-port: {hop_mixed}\nmode: direct\nlog-level: warning\n"
    with tempfile.TemporaryDirectory(prefix="mahoro-snell-udp-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(relay_binary, relay, relay_ctl, relay_mixed, env=env))
        stack.enter_context(daemon(original, hop, hop_ctl, hop_mixed))
        stack.enter_context(daemon(client_binary, config, ctl, mixed, env=env))
        first, second = target(LOOPBACK, primary), target(LOOPBACK, alternate)
        max_ipv4_payload = 0x3FFF - 9
        largest = (bytes(range(256)) * 64)[:max_ipv4_payload]
        for name in names:
            status, _, info = request(ctl, "GET", f"/proxies/{name}")
            assert status == 200 and info["udp"] and info["uot"], info
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            wait_for_route(mixed, first, name)
            with ExitStack() as clients:
                client = start_client(clients)
                source = exchange(client, mixed, first, largest)
                assert exchange(client, mixed, second, b"") == source
                assert exchange(client, mixed, target("udp-target.test", primary), b"host", origin=first) == source
                if ipv6 is not None:
                    assert exchange(client, mixed, target("::1", ipv6), b"v6") == source
                tracked = connection(ctl, client)
                assert tracked["chains"] == [name, "Choose"], tracked
                assert tracked["metadata"]["remoteDestination"] == LOOPBACK, tracked
                count = 3 + (ipv6 is not None)
                uploaded = len(largest) + 4 + (2 if ipv6 is not None else 0)
                assert (tracked["upload"], tracked["download"]) == (uploaded, uploaded + 2 * count), tracked
                if name == "chained":
                    status, _, hop_state = request(hop_ctl, "GET", "/connections")
                    assert status == 200 and any(
                        row["metadata"]["network"] == "tcp"
                        and row["metadata"]["destinationPort"] == str(ports[0])
                        for row in hop_state["connections"]
                    ), hop_state
                assert request(ctl, "DELETE", "/connections/" + tracked["id"])[0] == 204
                connection(ctl, client, wanted=False)
                exchange(client, mixed, first, b"reopen")
                assert connection(ctl, client)["id"] != tracked["id"]
            detail = " (listener default)" if name in {modes[0], "chained"} else ""
            print(f"{binary}: {name} Snell v{version} UDP passed{detail}", flush=True)
        with socket.create_connection((LOOPBACK, disabled_port), timeout=2):
            pass  # The listener is bound with UDP explicitly disabled.
        assert request(ctl, "PUT", "/proxies/Choose", {"name": "disabled"})[0] == 204
        with ExitStack() as clients:
            client = start_client(clients, seconds=0.3)
            no_reply(client, mixed, b"\0\0\0" + first + b"UDP explicitly disabled")
        print(f"{binary}: Snell v{version} explicit UDP disable passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--versions", type=int, nargs="+", choices=(3, 4, 5, 6), default=(3,))
    parser.add_argument("--inbound", action="store_true", help="Run mihomo as the client and check the Rust listener")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as resources:
        primary, alternate = [resources.enter_context(serving(UdpEndpoint((LOOPBACK, 0), socks["Echo"])))
                              for _ in range(2)]
        try:
            ipv6 = resources.enter_context(serving(UdpEndpointV6(("::1", 0), socks["Echo"])))
        except OSError:
            ipv6 = None
        for binary in (original, args.build, args.front_door):
            if binary:
                for version in args.versions:
                    verify(str(Path(binary).resolve()), original, primary, alternate, ipv6, version, args.inbound)


if __name__ == "__main__":
    main()
