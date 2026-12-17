#!/usr/bin/env python3
"""Verify real ECH with a browser ClientHello on live TLSMirror carriers."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import queue
import runpy
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
fixture = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
ech = runpy.run_path(str(CASES / "proxy-ech-parity.py"))
wire = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
LOOPBACK, UUID, daemon, serving, free_ports, config, inspect = (
    fixture[name] for name in ("LOOPBACK", "UUID", "daemon", "serving", "free_ports", "config", "inspect")
)
mux, udp, vmess = fixture["mux"], fixture["udp"], fixture["vmess"]


def exercise(client, original, peer, cert, key, ech_keys, tcp, target, fingerprint, active, stale,
             *, retry_group=None):
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-tlsmirror-ech-") as home, ExitStack() as stack:
        relay, cover = stack.enter_context(ech["relay"](peer, tcp, cert, key, ech_keys, group=retry_group))
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), wire["Capture"])
        capture.daemon_threads = True
        capture.upstream = LOOPBACK, cover
        capture.hellos = queue.Queue()
        capture.fingerprint = fingerprint
        capture.alerts = None
        capture.real_ech = True
        capture_port = stack.enter_context(serving(capture))
        ctl, mixed, remote_ctl, remote_mixed, port = free_ports(5)
        listener = {"type": "vmess", "name": "Mirror", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "inside", "uuid": UUID}], "tlsmirror-config": {
                        "primary-key": fixture["KEY"], "dest": f"{LOOPBACK}:{capture_port}", "proxy": "DIRECT",
                    }}
        pin = ech["controller_ech"]["fingerprint"](cert)
        node = fixture["node"]("ECH", port) | {
            "client-fingerprint": fingerprint, "fingerprint": pin, "servername": ech["INNER"],
            "ech-opts": {"enable": True, "config": active},
        }
        expired = node | {"name": "Stale", "ech-opts": {"enable": True, "config": stale}}
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(original, config(remote_mixed, listeners=[listener],
                                                   rules=["IN-USER,inside,DIRECT", "MATCH,REJECT"]),
                                   remote_ctl, remote_mixed, env=env))
        group = {"name": "Route", "type": "select", "proxies": ["ECH", "Stale"]}
        client_config = config(mixed, proxies=[node, expired], rules=["MATCH,Route"], **{"proxy-groups": [group]})
        stack.enter_context(daemon(client, client_config, ctl, mixed, env=env))
        if retry_group:
            ech["h2"]["expect_rejected"](mixed, tcp)
            event = ech["h2"]["read_event"](relay)
            assert event == {
                "event": "handshake", "outer": ech["OUTER"], "accepted": False,
                "error": "tls: client didn't send one key share in second ClientHello",
            }, event
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            return capture.hellos.get(timeout=5)[0]
        with mux["grpc"]["tunnel"](mixed, tcp, b"VMess over TLSMirror and ECH"), ExitStack() as association:
            ech["accepted"](relay)
            hello, tcp_order = capture.hellos.get(timeout=5)
            inspect(remote_ctl, "tcp", "Mirror", "inside", tcp)
            sock = udp["start_client"](association, seconds=5)
            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, target), b"ECH datagram")
            ech["accepted"](relay)
            udp_hello, udp_order = capture.hellos.get(timeout=5)
            assert udp_hello == hello, (udp_hello, hello)
            if fingerprint in wire["CHROME_FINGERPRINTS"]:
                assert tcp_order != udp_order, tcp_order
            inspect(remote_ctl, "udp", "Mirror", "inside", target)
        fixture["select"](ctl, "Stale")
        ech["h2"]["expect_rejected"](mixed, tcp)
        event = ech["h2"]["read_event"](relay)
        assert event["outer"] == ech["OUTER"] and not event["accepted"], event
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        return hello


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--client-fingerprint", default="firefox120")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with tempfile.TemporaryDirectory(prefix="mahoro-tlsmirror-ech-peer-") as home, ExitStack() as stack:
        directory = Path(home)
        peer = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer, CASES.parent / "fixtures/proxy-ech-relay.go"],
                       cwd=fixture["ROOT"] / "reference/mihomo", check=True)
        controller = ech["controller_ech"]
        active, active_key = controller["ech_key"](original)
        stale, _ = controller["ech_key"](original)
        ech_keys = directory / "ech.pem"
        ech_keys.write_text(active_key)
        cert, key = controller["certificate"](directory, "tlsmirror")
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        target = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        expected = exercise(original, original, peer, cert, key, ech_keys, tcp, target, args.client_fingerprint, active, stale)
        print(f"{original}: {args.client_fingerprint} ECH TCP, UDP and stale-key rejection passed", flush=True)
        for binary in (args.build, args.front_door):
            if binary:
                client = str(Path(binary).resolve())
                actual = exercise(client, original, peer, cert, key, ech_keys, tcp, target, args.client_fingerprint, active, stale)
                assert actual == expected, (actual, expected)
                print(f"{client}: {args.client_fingerprint} ECH TCP, UDP and stale-key rejection passed", flush=True)
        retry_group = (
            "p256" if args.client_fingerprint in wire["CHROME_FINGERPRINTS"] else
            "p384" if args.client_fingerprint == "firefox" else None
        )
        if retry_group:
            for binary in (original, args.build, args.front_door):
                if binary:
                    client = str(Path(binary).resolve())
                    actual = exercise(client, original, peer, cert, key, ech_keys, tcp, target,
                                      args.client_fingerprint, active, stale, retry_group=retry_group)
                    assert actual == expected, (actual, expected)
                    print(f"{client}: {args.client_fingerprint} ECH {retry_group} retry rejection passed", flush=True)


if __name__ == "__main__":
    main()
