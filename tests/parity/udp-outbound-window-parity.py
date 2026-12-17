#!/usr/bin/env python3
"""Compare UDP relay reply sizes through a local SOCKS5 or Shadowsocks peer."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile


ss = runpy.run_path(str(Path(__file__).with_name("shadowsocks-udp-receive-window-parity.py")))
udp = ss["udp_cases"]
daemon, payload_bytes, fingerprint, free_ports, serving, target, local = (
    ss[key] for key in ("daemon", "payload_bytes", "fingerprint", "free_ports", "serving", "target", "LOCAL")
)
ready = udp["wait_for_udp"]
select = ss["request"]


def check_reply(client, header, size, expected_size):
    client.send(header + b"\xff" + size.to_bytes(4, "big"))
    client.settimeout(0.3 if expected_size is None else 3)
    expected = None if expected_size is None else header + payload_bytes(expected_size)
    try:
        observed = client.recv(65535)
    except TimeoutError:
        if expected is None:
            return
        raise
    assert observed == expected, (size, expected_size, len(observed) - len(header), observed[:len(header)])


def exercise(binary, original, limit):
    peer_ctl, peer_socks, p_plain, p_aead, p_2022, ctl, mixed = free_ports(7)
    methods = [
        ("plain", p_plain, "none", ss["PASSWORD"], 0),
        ("aead", p_aead, ss["AEAD"], ss["PASSWORD"], 32),
        ("2022", p_2022, ss["CURRENT"], ss["PSK"], 51),
    ]
    common = {"mode": "rule", "log-level": "warning", "ipv6": True}
    peer_config = common | {
        "socks-port": peer_socks,
        "rules": ["MATCH,DIRECT"],
        "listeners": [
            {"type": "shadowsocks", "name": name, "listen": local, "port": port,
             "cipher": method, "password": password, "udp": True}
            for name, port, method, password, _ in methods
        ],
    }
    proxies = [{"name": "socks", "type": "socks5", "server": local, "port": peer_socks, "udp": True}]
    proxies.extend(
        {"name": name, "type": "ss", "server": local, "port": port,
         "cipher": method, "password": password, "udp": True}
        for name, port, method, password, _ in methods
    )
    config = common | {
        "mixed-port": mixed, "proxies": proxies, "rules": ["MATCH,Choose"],
        "proxy-groups": [{"name": "Choose", "type": "select", "proxies": [p["name"] for p in proxies]}],
    }
    checks = 0
    with ExitStack() as stack:
        echo4 = stack.enter_context(serving(udp["UdpServer"]((local, 0), udp["DatagramPeer"])))
        echo6 = stack.enter_context(serving(udp["UdpServerV6"](("::1", 0), udp["DatagramPeer"])))
        stack.enter_context(daemon(original, json.dumps(peer_config), peer_ctl, 0))
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-udp-outbound-window-")))
        fallback = folder / "fallback.log"
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        # SOCKS5 adds a three-byte prefix. Shadowsocks AEAD adds a salt and tag.
        # Shadowsocks 2022 replies add a session header, response metadata and tag.
        framing = [("socks", 3, False)]
        framing.extend((name, overhead, overhead != 0) for name, _, _, _, overhead in methods)
        for name, preamble, authenticated in framing:
            assert select(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            for address, echo in [(local, echo4), ("::1", echo6)]:
                dest = target(address, echo)
                header = b"\0\0\0" + dest
                ready(mixed, header)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                    client.connect((local, mixed))
                    client.settimeout(3)
                    client.send(header + b"association ready")
                    assert client.recv(128) == header + fingerprint(b"association ready")
                    window = limit - len(dest) - preamble
                    for size in [0, 1, window - 1, window, window + 1, 4]:
                        expected = None if authenticated and size > window else min(size, window)
                        try:
                            check_reply(client, header, size, expected)
                        except (OSError, AssertionError) as error:
                            raise AssertionError((binary, name, address, size, window)) from error
                        checks += 1
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    for binary in (args.original, args.build, args.front_door):
        if binary is not None:
            checks = exercise(str(Path(binary).resolve()), original, args.limit)
            print(f"{binary}: {checks} UDP relay reply size checks passed", flush=True)


if __name__ == "__main__":
    main()
