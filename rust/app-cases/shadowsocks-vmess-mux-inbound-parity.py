#!/usr/bin/env python3
"""Verify VMess Mux.Cool on an embedded Shadowsocks TCP listener."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import time


CASES = Path(__file__).resolve().parent
mux = runpy.run_path(str(CASES / "trojan-vmess-mux-inbound-parity.py"))
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
LOOPBACK, daemon, free_ports, request, serving, mux_address, Session = (
    mux[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving", "mux_address", "Session")
)
TCP, UDP, NEW, KEEP, END = (mux[key] for key in ("TCP", "UDP", "NEW", "KEEP", "END"))
socks_tcp = vision["socks_tcp"]
NAME, CIPHER, PASSWORD = "EmbeddedMux", "aes-128-cfb", "fixture-password"


def probe_routed_stream(stack, mixed, host, port, check):
    deadline = time.monotonic() + 5
    while True:
        with ExitStack() as attempt:
            try:
                stream = attempt.enter_context(socks_tcp(mixed, host, port))
                result = check(stream)
            except (AssertionError, OSError):
                if time.monotonic() >= deadline:
                    raise
            else:
                stack.enter_context(attempt.pop_all())
                return result
        time.sleep(0.025)


def check_tcp(stream):
    payload = b"ordinary TCP over embedded Shadowsocks"
    stream.sendall(payload)
    assert mux["read"](stream, len(payload) + 1) == b"A" + payload


def verify_mux(stack, ctl, mixed, first, second, udp):
    def start(stream):
        session = Session(stream)
        session.send(1, NEW, destination=bytes([TCP]) + mux_address(LOOPBACK, first), payload=b"first child")
        session.echo(1, b"Afirst child")
        return session

    session = probe_routed_stream(stack, mixed, "v1.mux.cool", 666, start)
    session.send(2, NEW, destination=bytes([TCP]) + mux_address(LOOPBACK, second), payload=b"second child")
    session.echo(2, b"Bsecond child")
    destination = mux_address(LOOPBACK, udp)
    session.send(3, NEW, destination=bytes([UDP]) + destination, payload=b"first packet")
    source = session.udp(3, destination, b"U", b"first packet")
    expect_metadata(ctl, {("tcp", str(first)), ("tcp", str(second)), ("udp", str(udp))}, 0)
    session.send(1, END)
    session.send(2, KEEP, payload=b"still live")
    session.echo(2, b"Bstill live")
    session.send(3, KEEP, payload=b"second packet")
    assert session.udp(3, destination, b"U", b"second packet") == source


def expect_metadata(ctl, expected, inbound_port):
    deadline = time.monotonic() + 2
    while True:
        status, _, snapshot = request(ctl, "GET", "/connections")
        assert status == 200, snapshot
        flows = [row for row in snapshot["connections"] or []
                 if row["metadata"]["inboundName"] == NAME]
        observed = {(row["metadata"]["network"], row["metadata"]["destinationPort"]) for row in flows}
        if observed == expected and len(flows) == len(expected):
            break
        assert time.monotonic() < deadline, flows
        time.sleep(0.01)
    assert len({row["metadata"]["sourcePort"] for row in flows}) == 1, flows
    for row in flows:
        metadata = row["metadata"]
        assert (metadata["type"], metadata["inboundUser"], metadata["inboundPort"]) == (
            "ShadowSocks", "", str(inbound_port),
        ), row
        assert (row["chains"], row["rule"]) == (["DIRECT"], "Match"), row


def verify(binary, original, first, second, udp, kcp_flag):
    server_ctl, server_mixed, client_ctl, client_mixed, port = free_ports(5)
    server = {
        "mixed-port": server_mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "listeners": [{"name": NAME, "type": "shadowsocks", "listen": LOOPBACK, "port": port,
                       "cipher": CIPHER, "password": PASSWORD}],
        "rules": ["MATCH,DIRECT"],
    }
    if kcp_flag:
        server["listeners"][0]["kcp-tun"] = {"enable": True}
    client = {
        "mixed-port": client_mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "proxies": [{"name": "Relay", "type": "ss", "server": LOOPBACK, "port": port,
                     "cipher": CIPHER, "password": PASSWORD}],
        "rules": ["MATCH,Relay"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-embedded-ss-mux-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(server), server_ctl, server_mixed, env=env))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed, env=env))
        if kcp_flag:
            probe_routed_stream(stack, client_mixed, LOOPBACK, first, check_tcp)
            expect_metadata(server_ctl, {("tcp", str(first))}, port)
            result = "accepted ordinary TCP with the KCP flag enabled"
        else:
            verify_mux(stack, server_ctl, client_mixed, first, second, udp)
            result = "carried two VMess Mux TCP children and a UDP session"
        assert not fallback.exists() or not fallback.read_bytes(), "unexpected Front Door fallback"
    print(f"{binary}: embedded {CIPHER} {result}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--kcp-flag", action="store_true",
                        help="verify ordinary TCP with the embedded listener's KCP flag enabled")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        peers = [socketserver.ThreadingTCPServer((LOOPBACK, 0), mux["trojan"]["tunnel"]["TcpEcho"])
                 for _ in range(2)]
        peers.append(socketserver.UDPServer((LOOPBACK, 0), mux["trojan"]["tunnel"]["UdpEcho"]))
        for peer, tag in zip(peers, (b"A", b"B", b"U"), strict=True):
            peer.tag = tag
        ports = [stack.enter_context(serving(peer)) for peer in peers]
        for binary in (original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), original, *ports, args.kcp_flag)


if __name__ == "__main__":
    main()
