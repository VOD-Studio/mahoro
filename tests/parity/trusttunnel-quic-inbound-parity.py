#!/usr/bin/env python3
"""Exercise the named TrustTunnel QUIC listener with the pinned Mihomo client."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile


cases = runpy.run_path(str(Path(__file__).with_name("trusttunnel-inbound-parity.py")))
tcp, udp, udp_cases = (cases[key] for key in ("tcp", "udp", "udp_cases"))
daemon, free_ports, request, serving = (
    cases[key] for key in ("daemon", "free_ports", "request", "serving")
)
LOCAL, SERVER, TARGET, USER, PASSWORD, LISTENER = (
    cases[key] for key in ("LOCAL", "SERVER", "TARGET", "USER", "PASSWORD", "LISTENER")
)
vision = tcp["vision"]


def assert_tcp_unbound(port):
    try:
        with socket.create_connection((LOCAL, port), timeout=1):
            raise AssertionError(f"TCP listener unexpectedly active on {port}")
    except ConnectionRefusedError:
        pass


def listener_config(port, network, **options):
    return {
        "name": LISTENER, "type": "trusttunnel", "listen": LOCAL, "port": port,
        "network": network, "certificate": "cert.pem", "private-key": "key.pem",
        "users": [{"username": USER, "password": PASSWORD}],
    } | options


def reload_listener(controller, config, listener):
    payload = json.dumps(config | {"listeners": [listener]})
    result = request(controller, "PUT", "/configs", {"payload": payload})
    assert result[0] == 204, result


def exercise(runtime, original, cert, key, echo, banner, echo6, dest4, alternate, dest6, limit, probe):
    controller, mixed, port = free_ports(3)
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-quic-inbound-") as directory:
        fallback = Path(directory, "fallback")
        config = {
            "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
            "hosts": {TARGET: LOCAL}, "rules": cases["FORWARD"],
        }
        start = config | {"listeners": [listener_config(port, ["udp"])]}
        with daemon(runtime, json.dumps(start), controller, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            tcp["exercise"](original, controller, port, echo, banner, echo6, cert, quic=True)
            assert_tcp_unbound(port)
            udp_cases["exercise"](original, port, dest4, alternate, dest6, cert, limit, quic=True)

            reload_listener(controller, config, listener_config(
                port, ["TCP", "UDP"], **{"congestion-controller": "bbr_meta_v2", "cwnd": 32},
            ))
            tcp["assert_pinned_tls"](port, cert)
            tcp["exercise"](original, controller, port, echo, banner, echo6, cert, quic=True)
            tcp["exercise"](original, controller, port, echo, banner, echo6, cert)

            reload_listener(controller, config, listener_config(port, ["tcp"]))
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as released:
                released.bind((LOCAL, port))
                tcp["assert_pinned_tls"](port, cert)

            reload_listener(controller, config, listener_config(
                port, ["udp"], **{"congestion-controller": "cubic"},
            ))
            assert_tcp_unbound(port)
            udp_cases["exercise"](original, port, dest4, alternate, dest6, cert, limit, quic=True)
            if probe:
                subprocess.run(
                    [probe, f"{LOCAL}:{port}", SERVER, str(cert), f"{LOCAL}:{banner}"],
                    check=True, timeout=76,
                )
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{runtime}: QUIC-only and dual-transport TrustTunnel routing and reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--probe", type=lambda binary: str(Path(binary).resolve()))
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-h3-certs-"))
        cert, key, _ = vision["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        echo, banner = [
            stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), handler)))
            for handler in (vision["PlainEcho"], vision["BannerEcho"])
        ]
        echo6 = stack.enter_context(serving(tcp["EchoV6"](("::1", 0), vision["PlainEcho"])))
        dest4, alternate = [
            stack.enter_context(serving(udp["UdpServer"]((LOCAL, 0), udp["DatagramPeer"])))
            for _ in range(2)
        ]
        dest6 = stack.enter_context(serving(udp["UdpServerV6"](("::1", 0), udp["DatagramPeer"])))
        for runtime in (original, args.build, args.front_door):
            if runtime:
                exercise(
                    str(Path(runtime).resolve()), original, cert, key, echo, banner, echo6,
                    dest4, alternate, dest6, args.limit, args.probe,
                )


if __name__ == "__main__":
    main()
