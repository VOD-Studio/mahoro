#!/usr/bin/env python3
"""Exercise TCP Brutal on a Linux guest with the congestion module loaded.

Run with the guest's loopback interface up and no external connectivity.
Use --probe-dir for prebuilt trojan-grpc-probe.go and trojan-ss-probe.go
binaries named grpc and ss. No socket option shims are used.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import re
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
outbound = runpy.run_path(str(CASES / "sing-mux-outbound-brutal-parity.py"))
trojan = runpy.run_path(str(CASES / "trojan-brutal-parity.py"))
vless = runpy.run_path(str(CASES / "vless-brutal-parity.py"))
mux = outbound["mux"]
LOOPBACK, daemon, free_ports, request, serving = (
    mux[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)


def pacing(port):
    """Read both kernel pacing rates on this one loopback connection."""
    info = subprocess.check_output(
        ["ss", "-tinOH", "state", "established", f"( sport = :{port} or dport = :{port} )"], text=True,
    )
    rates = {}
    for line in info.splitlines():
        assert "brutal" in line, info
        match = re.search(r"pacing_rate ([0-9.]+)([KMG]?)bps", line)
        assert match, info
        scale = {"": 1, "K": 1000, "M": 1000000, "G": 1000000000}[match[2]]
        local = int(line.split()[2].rsplit(":", 1)[1])
        rates["server" if local == port else "client"] = round(float(match[1]) * scale / 8)
    return rates


def verify_rates(client, server, echo, identity):
    protocols = outbound["PROTOCOLS"]
    client_ctl, mixed, server_ctl, server_mixed, *ports = free_ports(4 + len(protocols))
    client_config = outbound["configuration"](mixed, ports, client=True, padding=True, accepted=True)
    server_config = outbound["configuration"](server_mixed, ports, client=False, padding=True, accepted=True)
    cert, key = identity
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    data = bytes(range(256)) * 2048
    with ExitStack() as stack:
        fallback = Path(stack.enter_context(tempfile.TemporaryDirectory()), "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, server_config, server_ctl, server_mixed, files, env=env))
        stack.enter_context(daemon(client, client_config, client_ctl, mixed, env=env))
        for protocol, port in zip(protocols, ports, strict=True):
            assert request(client_ctl, "PUT", "/proxies/Route", {"name": protocol})[0] == 204
            with mux["grpc"]["tunnel"](mixed, echo, b"warmup") as wire:
                start = time.monotonic()
                with ThreadPoolExecutor(max_workers=1) as pool:
                    sent = pool.submit(wire.sendall, data)
                    assert mux["read"](wire, len(data)) == data
                    sent.result()
                elapsed = time.monotonic() - start
                # The lower of the local upload and the peer's download wins.
                upload = 500_000 if protocol == "smux" else 1_250_000
                rates = pacing(port)
                assert rates == {"server": 2_000_000, "client": upload}, (protocol, rates)
                print(f"{client} -> {server}: {protocol} rates {rates}, {len(data)} bytes in {elapsed:.3f}s",
                      flush=True)
        assert not fallback.exists() or not fallback.read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--probe-dir", type=Path)
    args = parser.parse_args()
    binaries = [str(Path(value).resolve()) for value in (args.original, args.build, args.front_door) if value]
    original = binaries[0]
    with socket.socket() as probe:
        probe.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, b"brutal")
        assert probe.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16).rstrip(b"\0") == b"brutal"
    with ExitStack() as stack:
        probes = args.probe_dir or Path(stack.enter_context(tempfile.TemporaryDirectory()))
        tools = {name: (probes / name).resolve() for name in ("grpc", "ss")}
        if not args.probe_dir:
            for name, binary in tools.items():
                subprocess.run(["go", "build", "-mod=readonly", "-o", binary,
                                CASES.parent / f"fixtures/trojan-{name}-probe.go"],
                               cwd=trojan["grpc"]["h2"]["REFERENCE"], check=True, timeout=60)
        identity = stack.enter_context(mux["trojan"]["mtls"]["provider"]["loopback_certificate"]("localhost"))
        target = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["trojan"]["tunnel"]["TcpEcho"])
        target.tag = b"T"
        tcp = stack.enter_context(serving(target))
        expected_trojan, expected_vless = None, None
        for binary in binaries:
            expected_trojan = trojan["exercise"](binary, tools, tcp, identity, expected_trojan)
            assert all(expected_trojan[name] == 2_500_000 for name in trojan["PHYSICAL"])
            values, _ = vless["exercise"](binary, original, tools["grpc"], identity, tcp)
            assert all(values[name] == 2_500_000 for name in ("raw", "tls", "ws", "upgrade")), values
            if expected_vless is None:
                expected_vless = values
            assert values == expected_vless, (values, expected_vless)
            print(f"{binary}: {len(values)} VLESS TCP Brutal carriers passed", flush=True)
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0),
                                                                          mux["h2"]["shared"]["TcpEcho"])))
        verify_rates(original, original, echo, identity)
        for binary in binaries[1:]:
            verify_rates(binary, original, echo, identity)
            verify_rates(original, binary, echo, identity)
            verify_rates(binary, binary, echo, identity)


if __name__ == "__main__":
    main()
