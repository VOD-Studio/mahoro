#!/usr/bin/env python3
"""Compare terminal TCP and UDP outbounds with mihomo through named listeners."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]
check_config, connection, daemon, free_ports, request, serving, tcp_echo = (
    tunnel[name] for name in (
        "check_config", "connection", "daemon", "free_ports", "request", "serving", "tcp_echo",
    )
)


def connections(ctl):
    status, _, snapshot = request(ctl, "GET", "/connections")
    assert status == 200, snapshot
    return snapshot


def wait_gone(ctl, *ids):
    for _ in range(100):
        active = connections(ctl)["connections"] or []
        if all(entry["id"] not in ids for entry in active):
            return
        time.sleep(0.01)
    raise AssertionError(active)


def exercise(binary, tcp, udp, expiry, env=None):
    ctl, mixed, *ports = free_ports(10)
    listeners = dict(zip(
        ("Immediate", "Drop", "Named", "Provider", "Pass", "PassRule", "NamedUdp", "DropUdp"),
        ports, strict=True,
    ))
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
proxies:
  - {{name: LocalReject, type: reject}}
proxy-providers:
  source:
    type: inline
    payload:
      - {{name: ProviderReject, type: reject}}
proxy-groups:
  - {{name: GroupDrop, type: select, proxies: [REJECT-DROP]}}
  - {{name: GroupProvider, type: select, use: [source]}}
rules:
  - IN-NAME,Immediate,REJECT
  - IN-NAME,Drop,GroupDrop
  - IN-NAME,Named/NamedUdp,LocalReject
  - IN-NAME,Provider,GroupProvider
  - IN-NAME,Pass,PASS
  - IN-NAME,PassRule,PASS-RULE
  - IN-NAME,DropUdp,REJECT-DROP
  - MATCH,DIRECT
listeners:
"""
    for name, port in listeners.items():
        network, target = ("udp", udp) if name.endswith("Udp") else ("tcp", tcp)
        config += f"""
  - {{name: {name}, type: tunnel, listen: {LOOPBACK}, port: {port},
      network: [{network}], target: "{LOOPBACK}:{target.server_address[1]}"}}
"""

    with daemon(binary, config, ctl, mixed, env=env) as home, ExitStack() as clients:
        def client(name):
            stream = socket.create_connection((LOOPBACK, listeners[name]), timeout=3)
            return clients.enter_context(stream)

        def tracked(stream, chain, providers=None):
            record = connection(ctl, stream, "tcp")
            assert record["chains"] == chain, record
            assert record["upload"] == record["download"] == 0, record
            if providers is not None:
                assert record["providerChains"] == providers, record
            return record["id"]

        start = time.monotonic()
        on_upload, on_close, on_delete = (client("Drop") for _ in range(3))
        chain = ["REJECT-DROP", "GroupDrop"]
        upload_id = tracked(on_upload, chain)
        close_id = tracked(on_close, chain)
        delete_id = tracked(on_delete, chain)
        on_upload.sendall(b"discard this")
        on_close.shutdown(socket.SHUT_WR)
        assert request(ctl, "DELETE", f"/connections/{delete_id}")[0] == 204
        wait_gone(ctl, upload_id, close_id, delete_id)
        for stream in (on_upload, on_close, on_delete):
            stream.settimeout(0.2)
            try:
                raise AssertionError(("REJECT-DROP ended early", stream.recv(16)))
            except TimeoutError:
                pass

        for name, chain, providers in (
            ("Immediate", ["REJECT"], [""]),
            ("Named", ["LocalReject"], [""]),
            ("Provider", ["ProviderReject", "GroupProvider"], ["", ""]),
            ("PassRule", ["PASS-RULE"], [""]),
        ):
            with client(name) as stream:
                assert stream.recv(16) == b"", name
                tracker_id = tracked(stream, chain, providers)
                stream.sendall(b"discard this")
                wait_gone(ctl, tracker_id)
        snapshot = connections(ctl)
        assert snapshot["uploadTotal"] == snapshot["downloadTotal"] == 0, snapshot

        with client("Pass") as stream:
            tcp_echo(stream, b"A", b"pass through to the next rule")
            state = connection(ctl, stream, "tcp")
            assert state["chains"] == ["DIRECT"] and state["rule"] == "Match", state

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
            datagram.settimeout(0.2)
            for name in ("NamedUdp", "DropUdp"):
                datagram.sendto(b"discard datagram", (LOOPBACK, listeners[name]))
                try:
                    raise AssertionError(("UDP rejection replied", datagram.recvfrom(512)))
                except TimeoutError:
                    pass

        for name, kind in (("LocalReject", "Reject"), ("REJECT-DROP", "RejectDrop"), ("PASS-RULE", "PassRule")):
            status, _, proxy = request(ctl, "GET", f"/proxies/{name}")
            assert (status, proxy["type"], proxy["udp"]) == (200, kind, True), proxy
        check_config(binary, home, config, env=env)
        if expiry:
            for stream in (on_upload, on_close, on_delete):
                stream.settimeout(max(0.1, start + 63 - time.monotonic()))
                assert stream.recv(16) == b""
                elapsed = time.monotonic() - start
                assert 59.5 <= elapsed <= 63, elapsed
    print(f"{binary}: named rejects, TCP EOF, REJECT-DROP tracking and UDP discard passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--wait-for-expiry", action="store_true")
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
        udp = socketserver.ThreadingUDPServer((LOOPBACK, 0), tunnel["UdpEcho"])
        tcp.tag = udp.tag = b"A"
        stack.enter_context(serving(tcp))
        stack.enter_context(serving(udp))
        binaries = [(args.original, None), (args.build, None)]
        if args.front_door:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-reject-"))
            fallback = Path(directory, "fallback.jsonl")
            binaries.append((args.front_door, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        with ThreadPoolExecutor(max_workers=len(binaries)) as pool:
            runs = [
                pool.submit(exercise, binary, tcp, udp, args.wait_for_expiry, env)
                for binary, env in binaries
            ]
            for run in runs:
                run.result()
        if args.front_door:
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
