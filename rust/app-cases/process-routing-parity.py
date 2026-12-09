#!/usr/bin/env python3
"""Compare Linux process-based routing on live TCP and UDP sessions."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import socketserver
import time


CASES = Path(__file__).resolve().parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
grpc = runpy.run_path(str(CASES / "proxy-grpc-parity.py"))
outbound = runpy.run_path(str(CASES / "sing-mux-outbound-parity.py"))
config = outbound["config"]
LOOPBACK, daemon, free_ports, request, serving = (
    socks[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


def tcp_connection(ctl, client):
    source_port = str(client.getsockname()[1])
    for _ in range(100):
        status, _, body = request(ctl, "GET", "/connections")
        assert status == 200, body
        for entry in body["connections"] or []:
            meta = entry["metadata"]
            if meta["network"] == "tcp" and meta["sourcePort"] == source_port:
                return entry
        time.sleep(0.02)
    raise AssertionError(f"TCP tracker missing for port {source_port}")


def verify_metadata(entry, identity, rule):
    meta = entry["metadata"]
    assert (meta["process"], meta["processPath"], meta["uid"]) == identity, meta
    assert entry["rule"] == rule, entry
    assert entry["chains"] == ["DIRECT"], entry


def exchange(ctl, mixed, tcp, udp, identity, rule, *, listen=LOOPBACK):
    with grpc["tunnel"](mixed, tcp, b"process TCP", listen=listen) as client, ExitStack() as stack:
        verify_metadata(tcp_connection(ctl, client), identity, rule)
        client = socks["start_client"](stack, listen=listen)
        socks["exchange"](client, mixed, socks["target"](LOOPBACK, udp), b"process UDP", listen=listen)
        verify_metadata(socks["connection"](ctl, client), identity, rule)


def run(binary, tcp, udp):
    executable = os.readlink("/proc/self/exe")
    name = Path(executable).name
    uid = os.getuid()
    identity = (name, executable, uid)
    empty = ("", "", 0)
    ctl, mixed = free_ports(2)
    cases = [
        ("strict process name", "strict", [f"PROCESS-NAME,{name},DIRECT", "MATCH,REJECT"], identity, "ProcessName"),
        ("strict process path", "strict", [f"PROCESS-PATH,{executable},DIRECT", "MATCH,REJECT"], identity, "ProcessPath"),
        ("strict without process rules", "strict", ["MATCH,DIRECT"], empty, "Match"),
        ("strict skips an unreached process rule", "strict",
         [f"AND,((SRC-IP-CIDR,192.0.2.0/24),(PROCESS-NAME,{name})),REJECT", "MATCH,DIRECT"], empty, "Match"),
        ("strict process rule inside AND", "strict",
         [f"AND,((SRC-IP-CIDR,127.0.0.1/32),(PROCESS-NAME,{name})),DIRECT", "MATCH,REJECT"], identity, "AND"),
        ("off with process rule", "off", [f"PROCESS-NAME,{name},REJECT", "MATCH,DIRECT"], empty, "Match"),
        ("always without process rules", "always", ["MATCH,DIRECT"], identity, "Match"),
        ("UID zero never matches", "strict", ["UID,0,REJECT", "MATCH,DIRECT"], identity, "Match"),
    ]
    if uid:
        cases.append(("strict owning UID", "strict", [f"UID,{uid},DIRECT", "MATCH,REJECT"], identity, "Uid"))

    for label, mode, rules, expected, rule in cases:
        print(f"{binary}: {label}", flush=True)
        with daemon(binary, config(mixed, rules=rules, **{"find-process-mode": mode}), ctl, mixed):
            exchange(ctl, mixed, tcp, udp, expected, rule)

    with daemon(binary, config(mixed, rules=["MATCH,DIRECT"], **{"find-process-mode": "off"}), ctl, mixed):
        for mode, expected in (("always", identity), ("off", empty), ("strict", empty)):
            status, _, body = request(ctl, "PATCH", "/configs", {"find-process-mode": mode})
            assert status == 204, (status, body)
            status, _, body = request(ctl, "GET", "/configs")
            assert status == 200 and body["find-process-mode"] == mode, body
            exchange(ctl, mixed, tcp, udp, expected, "Match")
        status, _, body = request(ctl, "PATCH", "/configs", {"mode": "direct", "find-process-mode": "always"})
        assert status == 204, body
        status, _, body = request(ctl, "GET", "/configs")
        assert status == 200 and body["mode"] == "direct" and body["find-process-mode"] == "always", body
        exchange(ctl, mixed, tcp, udp, identity, "")

    with daemon(binary, config(mixed, rules=[f"PROCESS-NAME,{name},DIRECT", "MATCH,REJECT"],
                               **{"allow-lan": True, "bind-address": "[::1]", "ipv6": True,
                                  "find-process-mode": "strict"}), ctl, mixed):
        exchange(ctl, mixed, tcp, udp, identity, "ProcessName", listen="::1")
    print(f"{binary}: passed {2 * (len(cases) + 5)} TCP/UDP process routing cases", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        local = (LOOPBACK, 0)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(local, TcpEcho)))
        udp = stack.enter_context(serving(socketserver.UDPServer(local, socks["Echo"])))
        for path in (args.original, args.build, args.front_door):
            if path:
                run(str(Path(path).resolve()), tcp, udp)


if __name__ == "__main__":
    main()
