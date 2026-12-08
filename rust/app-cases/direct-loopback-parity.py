#!/usr/bin/env python3
"""Verify direct outbound loopback detection using a two-listener path that terminates at an echo server."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]


def verify(binary, tcp_target, udp_target, proxy, disabled, fallback=None):
    ctl, mixed, tcp_entry, tcp_end, udp_entry, udp_end = tunnel["free_ports"](6)
    config = f"""
mixed-port: {mixed}
log-level: warning
find-process-mode: off
rules:
  - "NETWORK,TCP,{proxy}"
  - "NETWORK,UDP,{proxy}"
tunnels:
  - "tcp,{LOOPBACK}:{tcp_entry},{LOOPBACK}:{tcp_end}"
  - "tcp,{LOOPBACK}:{tcp_end},{LOOPBACK}:{tcp_target}"
  - "udp,{LOOPBACK}:{udp_entry},{LOOPBACK}:{udp_end}"
  - "udp,{LOOPBACK}:{udp_end},{LOOPBACK}:{udp_target}"
"""
    if proxy == "NamedDirect":
        config += "proxies: [{name: NamedDirect, type: direct}]\n"
    env = {"DISABLE_LOOPBACK_DETECTOR": "True" if disabled else ""}
    if fallback is not None:
        env["RUST_ANYTHING_FALLBACK_LOG"] = str(fallback)

    with tunnel["daemon"](binary, config, ctl, mixed, env=env):
        with socket.create_connection((LOOPBACK, tcp_end), timeout=2) as ordinary:
            tunnel["tcp_echo"](ordinary, b"A", b"ordinary TCP relay")
        with socket.create_connection((LOOPBACK, tcp_entry), timeout=2) as via_direct:
            if disabled:
                tunnel["tcp_echo"](via_direct, b"A", b"chained TCP relay")
            else:
                try:
                    via_direct.sendall(b"chained TCP relay")
                    assert via_direct.recv(1) == b"", "traffic reached the second relay"
                except ConnectionResetError:
                    pass

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ordinary:
            ordinary.settimeout(2)
            tunnel["udp_echo"](ordinary, udp_end, b"A", b"ordinary UDP relay")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as via_direct:
            via_direct.settimeout(2 if disabled else 0.25)
            if disabled:
                tunnel["udp_echo"](via_direct, udp_entry, b"A", b"chained UDP relay")
            else:
                via_direct.sendto(b"chained UDP relay", (LOOPBACK, udp_entry))
                try:
                    data, peer = via_direct.recvfrom(2048)
                    raise AssertionError((data, peer))
                except TimeoutError:
                    pass

        status, _, rules = tunnel["request"](ctl, "GET", "/rules")
        assert status == 200, rules
        assert [rule["extra"]["hitCount"] for rule in rules["rules"]] == [3, 3], rules
    print(f"{binary}: {proxy} TCP/UDP loopback {'disabled' if disabled else 'detected'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
    udp = socketserver.ThreadingUDPServer((LOOPBACK, 0), tunnel["UdpEcho"])
    tcp.tag = udp.tag = b"A"
    with ExitStack() as stack:
        tcp_port = stack.enter_context(tunnel["serving"](tcp))
        udp_port = stack.enter_context(tunnel["serving"](udp))
        for binary in (args.original, args.build, args.front_door):
            if binary is None:
                continue
            fallback = None
            if binary == args.front_door:
                directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-loopback-"))
                fallback = Path(directory, "fallback.jsonl")
            for proxy, disabled in (
                ("DIRECT", False), ("COMPATIBLE", False), ("DIRECT", True), ("NamedDirect", False),
            ):
                verify(binary, tcp_port, udp_port, proxy, disabled, fallback)
            if fallback is not None:
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
