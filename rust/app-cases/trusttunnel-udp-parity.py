#!/usr/bin/env python3
"""Compare TrustTunnel UDP over HTTP/2 with the pinned local listener."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile


cases = runpy.run_path(str(Path(__file__).with_name("trusttunnel-outbound-parity.py")))
udp = runpy.run_path(str(Path(__file__).with_name("udp-receive-window-parity.py")))
daemon, free_ports, request, serving = (cases[key] for key in ("daemon", "free_ports", "request", "serving"))
LOCAL, SERVER = cases["LOOPBACK"], cases["SERVER_NAME"]
TARGET = cases["TARGET_NAME"]
PREFIX = b"\0\0\0"


def exercise(binary, peer_port, dest4, alternate, dest6, certificate, limit, *,
             quic=False, proxy_options=None, extra_proxies=()):
    ctl, mixed = free_ports(2)
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
        "hosts": {TARGET: LOCAL},
        "tls": {"custom-certifactes": [certificate.read_text()]},
        "proxies": [*extra_proxies,
            {"type": "trusttunnel", "name": "Tunnel", "server": LOCAL, "port": peer_port,
             "sni": SERVER, "username": cases["USER"], "password": cases["PASSWORD"],
             "udp": True, "quic": quic} | (proxy_options or {}),
        ],
        "rules": ["MATCH,Tunnel"],
    }
    checks = 0
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-udp-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if quic:
            env["SSL_CERT_FILE"] = str(certificate)
        with daemon(binary, json.dumps(config), ctl, mixed, env=env):
            status, _, proxy = request(ctl, "GET", "/proxies/Tunnel")
            assert (status, proxy["type"], proxy["udp"], proxy["uot"]) == (
                200, "TrustTunnel", True, True,
            ), proxy
            target = udp["target"]
            header4 = PREFIX + target(LOCAL, dest4)
            udp["wait_for_udp"](mixed, header4)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as fresh:
                fresh.connect((LOCAL, mixed))
                fresh.settimeout(0.3)
                fresh.send(header4)
                try:
                    unexpected = fresh.recv(128)
                except TimeoutError:
                    pass
                else:
                    raise AssertionError((binary, "empty first packet", unexpected))
                fresh.settimeout(3)
                fresh.send(header4 + b"after empty first packet")
                assert fresh.recv(128) == header4 + udp["fingerprint"](b"after empty first packet")
                checks += 2
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.connect((LOCAL, mixed))
                client.settimeout(3)
                for address, resolved, port in [
                    (LOCAL, LOCAL, dest4),
                    (TARGET, LOCAL, alternate),
                    ("::1", "::1", dest6),
                ]:
                    outgoing = PREFIX + target(address, port)
                    returned = PREFIX + target(resolved, port)
                    for length in (1, 4096, limit - len(outgoing), limit + 1 - len(outgoing), 0, 3):
                        payload = udp["payload_bytes"](length)
                        client.send(outgoing + payload)
                        try:
                            observed = client.recv(128)
                        except OSError as error:
                            raise AssertionError((binary, address, port, length)) from error
                        expected = returned + udp["fingerprint"](payload[:limit - len(outgoing)])
                        assert observed == expected, (binary, address, length, observed.hex())
                        checks += 1
                    for length in (0, 1, limit - 1, limit, limit + 1, 3):
                        client.send(outgoing + b"\xff" + length.to_bytes(4, "big"))
                        observed = client.recv(65535)
                        expected = returned + udp["payload_bytes"](min(length, limit))
                        assert observed == expected, (binary, address, length, len(observed) - len(returned))
                        checks += 1
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    version = "HTTP/3" if quic else "HTTP/2"
    print(f"{binary}: {checks} TrustTunnel UDP over {version} checks passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-udp-tls-"))
        cert, key, _ = cases["vision"]["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        dest4, alternate = [
            stack.enter_context(serving(udp["UdpServer"]((LOCAL, 0), udp["DatagramPeer"])))
            for _ in range(2)
        ]
        dest6 = stack.enter_context(serving(udp["UdpServerV6"](("::1", 0), udp["DatagramPeer"])))
        ctl, mixed, port = free_ports(3)
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
            "listeners": [
                {"type": "trusttunnel", "name": "Peer", "listen": LOCAL, "port": port,
                 "network": ["tcp"], "certificate": "cert.pem", "private-key": "key.pem",
                 "users": [{"username": cases["USER"], "password": cases["PASSWORD"]}]},
            ],
            "rules": [f"IN-USER,{cases['USER']},DIRECT", "MATCH,REJECT"],
        }
        stack.enter_context(daemon(original, json.dumps(config), ctl, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }))
        cases["assert_pinned_tls"](port, cert)
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), port, dest4, alternate, dest6, cert, args.limit)


if __name__ == "__main__":
    main()
