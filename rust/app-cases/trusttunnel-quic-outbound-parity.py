#!/usr/bin/env python3
"""Exercise TrustTunnel HTTP/3 outbound routing, pooling and UDP dialer proxies."""

import argparse
from collections import Counter
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import subprocess
import tempfile
import time


quic = runpy.run_path(str(Path(__file__).with_name("trusttunnel-quic-inbound-parity.py")))
tcp, udp, udp_cases, vision = (quic[key] for key in ("tcp", "udp", "udp_cases", "vision"))
daemon, free_ports, request, serving = (
    tcp[key] for key in ("daemon", "free_ports", "request", "serving")
)
LOCAL, SERVER, TARGET, USER, PASSWORD = (
    quic[key] for key in ("LOCAL", "SERVER", "TARGET", "USER", "PASSWORD")
)
OUTBOUND = tcp["OUTBOUND"]


def active_echo_streams(controller, port):
    _, _, body = request(controller, "GET", "/connections")
    return Counter(
        entry["metadata"]["sourcePort"] for entry in body["connections"] or []
        if entry["metadata"]["destinationPort"] == str(port)
    )


def exercise_pool(binary, peer_controller, peer_port, cert, echo_servers):
    profiles = [
        ("default", {}, {5: (5,), 6: (5, 1), 10: (5, 5), 11: (5, 5, 1)}),
        ("connection limit", {"max-connections": 2, "min-streams": 1},
         {1: (1,), 2: (1, 1), 3: (2, 1), 4: (2, 2)}),
        ("stream limit", {"max-streams": 2}, {2: (2,), 3: (2, 1), 4: (2, 2), 5: (2, 2, 1)}),
    ]
    for profile, options, expected in profiles:
        echo = echo_servers.enter_context(serving(
            vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])
        ))
        ctl, mixed = free_ports(2)
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "tls": {"custom-certifactes": [cert.read_text()]},
            "proxies": [{
                "name": OUTBOUND, "type": "trusttunnel", "server": LOCAL, "port": peer_port,
                "sni": SERVER, "username": USER, "password": PASSWORD, "quic": True,
            } | options],
            "rules": [f"MATCH,{OUTBOUND}"],
        }
        with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-pool-") as directory, ExitStack() as stack:
            fallback = Path(directory, "fallback")
            stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env={
                "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
                "SSL_CERT_FILE": str(cert),
            }))
            deadline = time.monotonic() + 5
            for count in range(1, max(expected) + 1):
                marker = f"TrustTunnel stream {count}".encode()
                while True:
                    try:
                        with ExitStack() as opening:
                            stream = opening.enter_context(tcp["socks_tcp"](mixed, LOCAL, echo))
                            stream.sendall(marker)
                            assert tcp["read"](stream, len(marker)) == marker
                            stack.enter_context(opening.pop_all())
                        break
                    except (OSError, AssertionError):
                        if count != 1 or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.025)
                if count in expected:
                    counts = active_echo_streams(peer_controller, echo)
                    observed = tuple(sorted(counts.values(), reverse=True))
                    assert observed == expected[count], (binary, profile, count, observed, expected[count])
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: default, max-connections and max-streams QUIC pool distributions passed", flush=True)


def exercise_delayed_response(binary, port, cert):
    ctl, mixed = free_ports(2)
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "tls": {"custom-certifactes": [cert.read_text()]},
        "proxies": [{
            "name": OUTBOUND, "type": "trusttunnel", "server": LOCAL, "port": port,
            "sni": SERVER, "username": USER, "password": PASSWORD, "quic": True,
        }],
        "rules": [f"MATCH,{OUTBOUND}"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-early-upload-") as directory:
        fallback = Path(directory, "fallback")
        with daemon(binary, json.dumps(config), ctl, mixed, env={
            "SSL_CERT_FILE": str(cert), "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        }):
            deadline = time.monotonic() + 5
            payload = bytes(range(256)) * 128
            while True:
                try:
                    with tcp["socks_tcp"](mixed, LOCAL, 14000) as stream:
                        stream.sendall(payload)
                        assert tcp["read"](stream, len(payload)) == payload
                        assert stream.recv(1) == b""
                    break
                except (OSError, AssertionError):
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.025)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: HTTP/3 upload completed before the peer sent response headers", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--peer", help="listener executable, defaulting to the pinned Mihomo")
    parser.add_argument("--delayed-peer", help="built fixtures/trusttunnel-quic-delayed-peer.go")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    peer = str(Path(args.peer).resolve()) if args.peer else original
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-h3-outbound-")))
        cert, key, _ = vision["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        banner = stack.enter_context(serving(
            vision["ThreadedTCPServer"]((LOCAL, 0), vision["BannerEcho"])
        ))
        echo6 = stack.enter_context(serving(tcp["EchoV6"](("::1", 0), vision["PlainEcho"])))
        dest4, alternate = [
            stack.enter_context(serving(udp["UdpServer"]((LOCAL, 0), udp["DatagramPeer"])))
            for _ in range(2)
        ]
        dest6 = stack.enter_context(serving(udp["UdpServerV6"](("::1", 0), udp["DatagramPeer"])))
        ctl, mixed, port, hop_ctl, hop_mixed = free_ports(5)
        config = {
            "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
            "hosts": {TARGET: LOCAL}, "rules": quic["cases"]["FORWARD"],
            "listeners": [quic["listener_config"](port, ["udp"])],
        }
        fallback = folder / "listener.fallback"
        stack.enter_context(daemon(peer, json.dumps(config), ctl, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        hop = {"mixed-port": hop_mixed, "mode": "direct", "log-level": "warning"}
        stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_mixed))
        proxies = [{"name": "Hop", "type": "socks5", "server": LOCAL, "port": hop_mixed, "udp": True}]
        routed = {"dialer-proxy": "Hop", "alpn": ["h2", "h3"],
                  "congestion-controller": "bbr_meta_v2", "cwnd": 32}
        delayed_port = None
        if args.delayed_peer:
            delayed = stack.enter_context(subprocess.Popen(
                [str(Path(args.delayed_peer).resolve()), str(cert), str(key)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
            ))
            assert select.select([delayed.stdout], [], [], 3)[0], "delayed HTTP/3 peer failed to start"
            delayed_port = int(delayed.stdout.readline())
        for implementation, binary in [
            ("reference", original), ("native", args.build), ("front-door", args.front_door),
        ]:
            if not binary:
                continue
            binary = str(Path(binary).resolve())
            echo, routed_echo = [
                stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])))
                for _ in range(2)
            ]
            tcp["check_profiles"](binary, port, implementation)
            tcp["exercise"](binary, ctl, port, echo, banner, echo6, cert, quic=True)
            exercise_pool(binary, ctl, port, cert, stack)
            if delayed_port is not None:
                exercise_delayed_response(binary, delayed_port, cert)
            tcp["exercise"](
                binary, ctl, port, routed_echo, banner, echo6, cert, quic=True,
                proxy_options=routed, extra_proxies=proxies,
            )
            for options, extra in [({}, ()), (routed, proxies)]:
                udp_cases["exercise"](
                    binary, port, dest4, alternate, dest6, cert, args.limit,
                    quic=True, proxy_options=options, extra_proxies=extra,
                )
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


if __name__ == "__main__":
    main()
