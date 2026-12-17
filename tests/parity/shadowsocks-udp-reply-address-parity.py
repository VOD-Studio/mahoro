#!/usr/bin/env python3
"""Check reply addresses through a local plaintext Shadowsocks peer."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, request, target = (socks[key] for key in ("daemon", "free_ports", "request", "target"))
LOCAL = "127.0.0.1"
PREFIX = b"\0\0\0"


def exercise(binary):
    ctl, mixed = free_ports(2)
    checks = 0
    with ExitStack() as stack:
        peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        peer.bind((LOCAL, 0))
        common = {"server": LOCAL, "port": peer.getsockname()[1], "password": "local-peer", "udp": True}
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
            "rules": ["MATCH,Choose"],
            "proxies": [
                common | {"name": "ss", "type": "ss", "cipher": "none"},
                common | {"name": "ssr", "type": "ssr", "cipher": "dummy", "protocol": "origin", "obfs": "plain"},
            ],
            "proxy-groups": [{"name": "Choose", "type": "select", "proxies": ["ss", "ssr"]}],
        }
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ss-reply-address-")))
        fallback = folder / "fallback.log"
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        named = target("datagram-peer.test", 13053)
        for kind in ("ss", "ssr"):
            assert request(ctl, "PUT", "/proxies/Choose", {"name": kind})[0] == 204
            for address in (LOCAL, "::1"):
                first = target(address, 14000)
                other = target(address, 14001)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.connect((LOCAL, mixed))
                    client.settimeout(0.15)
                    peer.settimeout(0.15)
                    # Confirm the data plane has left its startup state.
                    for _ in range(20):
                        client.send(PREFIX + first + b"ready")
                        try:
                            query, relay = peer.recvfrom(128)
                        except TimeoutError:
                            continue
                        assert query == first + b"ready", query
                        peer.sendto(query, relay)
                        assert client.recv(128) == PREFIX + query
                        break
                    else:
                        raise AssertionError("Shadowsocks UDP peer did not receive an initial request")
                    client.settimeout(2)
                    peer.settimeout(2)
                    client.send(PREFIX + other + b"named")
                    query, same_relay = peer.recvfrom(128)
                    assert query == other + b"named" and same_relay == relay, (kind, address, query, same_relay)
                    peer.sendto(named + b"named reply", relay)
                    if kind == "ss":
                        observed = client.recv(128)
                        assert observed == PREFIX + first + b"named reply", (kind, address, observed)
                    else:
                        client.settimeout(0.25)
                        try:
                            observed = client.recv(128)
                        except TimeoutError:
                            pass
                        else:
                            raise AssertionError((kind, address, observed))
                    checks += 1
                    client.send(PREFIX + other + b"numeric")
                    query, next_relay = peer.recvfrom(128)
                    assert query == other + b"numeric", (kind, address, query)
                    if kind == "ss":
                        assert next_relay == relay, (kind, address, next_relay, relay)
                    peer.sendto(other + b"numeric reply", next_relay)
                    client.settimeout(2)
                    assert client.recv(128) == PREFIX + other + b"numeric reply"
                    checks += 1
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {checks} Shadowsocks UDP reply address checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    for binary in (args.original, args.build, args.front_door):
        if binary is not None:
            exercise(str(Path(binary).resolve()))


if __name__ == "__main__":
    main()
