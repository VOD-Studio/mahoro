#!/usr/bin/env python3
"""Compare TrustTunnel listener removal with active HTTP/2 and HTTP/3 requests."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile
import time


quic = runpy.run_path(str(Path(__file__).with_name("trusttunnel-quic-inbound-parity.py")))
daemon, free_ports, request, serving = (
    quic[key] for key in ("daemon", "free_ports", "request", "serving")
)
LOCAL, SERVER, USER, PASSWORD, tcp, vision = (
    quic[key] for key in ("LOCAL", "SERVER", "USER", "PASSWORD", "tcp", "vision")
)


def echo(stream, marker):
    stream.sendall(marker)
    assert tcp["read"](stream, len(marker)) == marker


def expect_closed(stream):
    stream.settimeout(2)
    try:
        assert not stream.recv(1)
    except ConnectionResetError:
        pass


def exercise(server, client, network, ports, cert, key, pin):
    ctl, mixed, port, peer_ctl, peer_mixed = free_ports(5)
    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "rules": quic["cases"]["FORWARD"],
        "listeners": [quic["listener_config"](port, network)],
    }
    peer = {
        "type": "trusttunnel", "server": LOCAL, "port": port, "sni": SERVER,
        "username": USER, "password": PASSWORD, "fingerprint": pin, "health-check": False,
    }
    client_config = {
        "mixed-port": peer_mixed, "mode": "rule", "log-level": "warning",
        "proxies": [peer | {"name": "H2"}, peer | {"name": "H3", "quic": True}],
        "rules": [f"DST-PORT,{ports[1]},H3", "MATCH,H2"],
    }
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-drain-"))
        fallback = Path(folder, "fallback")
        stack.enter_context(daemon(server, json.dumps(config), ctl, mixed, {
            "cert.pem": cert.read_bytes(), "key.pem": key.read_bytes(),
        }, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        stack.enter_context(daemon(client, json.dumps(client_config), peer_ctl, peer_mixed))
        assert request(peer_ctl, "PUT", "/configs", {"payload": json.dumps(client_config)})[0] == 204
        streams = {}
        for protocol, target in zip(("tcp", "udp"), ports):
            if protocol in network:
                stream = stack.enter_context(tcp["socks_tcp"](peer_mixed, LOCAL, target))
                echo(stream, b"before removal")
                streams[protocol] = stream
        if "tcp" in network:
            http1 = quic["cases"]
            idle = stack.enter_context(http1["connect"](port, cert))
            idle.sendall(http1["head"]("_check"))
            assert http1["response"](idle, 200, chunked=True).read() == b""
        with ThreadPoolExecutor(max_workers=1) as executor:
            start = time.monotonic()
            removal = executor.submit(
                request, ctl, "PUT", "/configs",
                {"payload": json.dumps(config | {"listeners": []})}, timeout=9,
            )
            if "tcp" in network:
                # The idle HTTP/1 connection is closed as soon as shutdown starts.
                expect_closed(idle)
                assert not removal.done(), "active HTTP/2 stream was cut off"
                quic["assert_tcp_unbound"](port)
                for stream in streams.values():
                    echo(stream, b"while draining")
                if "udp" in network:
                    # Closing the final HTTP/2 stream releases the paired QUIC listener.
                    streams.pop("tcp").close()
            assert removal.result(timeout=8)[0] == 204
            elapsed = time.monotonic() - start
            if network == ["tcp"]:
                assert 4.8 <= elapsed < 7, elapsed
            else:
                assert elapsed < 3, elapsed
            for stream in streams.values():
                expect_closed(stream)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{server}: TrustTunnel {network} listener removed in {elapsed:.2f}s", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    original = str(Path(args.original).resolve(strict=True))
    with ExitStack() as stack:
        folder = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trusttunnel-certs-"))
        cert, key, pin = vision["make_cert"](folder, "server", cn=SERVER, san=f"DNS:{SERVER}")
        ports = [
            stack.enter_context(serving(vision["ThreadedTCPServer"]((LOCAL, 0), vision["PlainEcho"])))
            for _ in range(2)
        ]
        for binary in filter(None, (original, args.build, args.front_door)):
            for network in (["tcp", "udp"], ["tcp"], ["udp"]):
                exercise(str(Path(binary).resolve(strict=True)), original, network, ports, cert, key, pin)


if __name__ == "__main__":
    main()
