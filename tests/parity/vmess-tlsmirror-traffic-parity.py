#!/usr/bin/env python3
"""Compare HTTP traffic on the TLS carrier of a VMess connection."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
fixture = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
LOOPBACK, UUID, daemon, serving, free_ports, config, inspect = (
    fixture[name] for name in ("LOOPBACK", "UUID", "daemon", "serving", "free_ports", "config", "inspect")
)
mux, udp, vmess = fixture["mux"], fixture["udp"], fixture["vmess"]


def cover(stack, peer, profile):
    process = subprocess.Popen([peer, "cover", profile], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    events = queue.Queue()
    address = process.stdout.readline().strip()
    cert = base64.b64decode(process.stdout.readline()).decode()
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()

    def collect():
        for line in process.stdout:
            events.put(json.loads(line))

    reader = threading.Thread(target=collect, daemon=True)
    reader.start()

    def stop():
        process.stdin.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        reader.join(timeout=5)
        process.stdout.close()

    stack.callback(stop)
    return address, fingerprint, events


def steps(background):
    headers = [{"name": "User-Agent", "value": "mahoro-fixture"},
               {"name": "X-TLSMirror-Probe", "value": "one", "values": ["two", "three"]}]
    if background:
        headers.append({"name": "X-Delay-Body", "value": "next-request"})
    return [
        {"name": "prime", "method": "POST", "host": "virtual.test:8443", "path": "/prime?value=%",
         "headers": headers, "connection-ready": True, "connection-recall-exit": True,
         "wait-time": {"base-nanoseconds": 90_000_000},
         "h2-do-not-wait-for-download-finish": background, "next-step": [{"weight": 1, "goto-location": 2}]},
        {"host": "virtual.test", "path": "/skipped", "method": "GET"},
        {"host": "virtual.test", "path": "/next", "connection-recall-exit": True,
         "wait-time": {"base-nanoseconds": 50_000_000, "uniform-random-multiplier-nanoseconds": 500_000},
         "next-step": [{"weight": 1, "goto-location": 2}]},
    ]


def check_events(events, h2, background, application_ready):
    prime = events.get(timeout=4)
    assert (prime["Kind"], prime["Path"], prime["Method"], prime["Protocol"]) == (
        "request", "/prime%3Fvalue=%25", "POST", "HTTP/2.0" if h2 else "HTTP/1.1",
    ), prime
    assert (prime["Host"], prime["Agent"], prime["Values"], prime["ConnectionHeader"]) == (
        "virtual.test", "mahoro-fixture", ["one", "two", "three"], "",
    ), prime
    body = ("body", prime["Path"])
    second = ("request", "/next")
    wanted = [second, body] if background else [body, second]
    seen = {}
    deadline = time.monotonic() + 4
    while len(seen) != len(wanted):
        event = events.get(timeout=max(0, deadline - time.monotonic()))
        assert event["Connection"] == prime["Connection"], (prime, event)
        assert event["Path"] != "/skipped", event
        key = (event["Kind"], event["Path"])
        if key in wanted:
            seen.setdefault(key, event)
    assert list(seen) == wanted, seen
    followup = seen[second]
    assert followup["Method"] == "GET", followup
    assert followup["Agent"] == ("Go-http-client/2.0" if h2 else "Go-http-client/1.1"), followup
    assert followup["Nanoseconds"] - prime["Nanoseconds"] >= 80_000_000, (prime, followup)
    assert application_ready - prime["Nanoseconds"] >= 80_000_000, (prime, application_ready)
    if not background:
        assert application_ready >= seen[body]["Nanoseconds"], seen[body]


def exercise(client, server, peer, tcp, datagram, *, h2=False, background=False, client_fingerprint=""):
    ctl, mixed, remote_ctl, remote_mixed, port = free_ports(5)
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-tlsmirror-traffic-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        profile = "traffic-h2" if h2 else "traffic-h1"
        if client_fingerprint == "android":
            profile = "traffic-h1-tls12"
        address, fingerprint, events = cover(stack, peer, profile)
        listener = {
            "name": "TLSMirror", "type": "vmess", "listen": LOOPBACK, "port": port,
            "users": [{"uuid": UUID, "username": "inside"}],
            "tlsmirror-config": {"primary-key": fixture["KEY"], "dest": address, "proxy": "DIRECT"},
        }
        node = fixture["node"]("Traffic", port) | {"fingerprint": fingerprint}
        if client_fingerprint:
            node["client-fingerprint"] = client_fingerprint
        if client_fingerprint == "android":
            for options in (listener["tlsmirror-config"], node["tlsmirror-opts"]):
                options["explicit-nonce-ciphersuites"] = [49195]
            node["alpn"] = ["h2"]
        if h2:
            node["alpn"] = ["h2"]
        node["tlsmirror-opts"]["embedded-traffic-generator"] = {"steps": steps(background)}
        nodes = [node]
        if not h2:
            for name, candidate in [("Exhausted", {"weight": 1, "goto-location": 9}),
                                    ("InvalidWeight", {"weight": 0, "goto-location": 1})]:
                invalid = node["tlsmirror-opts"] | {"embedded-traffic-generator": {"steps": [
                    {"host": "virtual.test", "path": "/before-ready", "next-step": [candidate]},
                    {"host": "virtual.test", "path": "/unreachable", "connection-ready": True},
                ]}}
                nodes.append(node | {"name": name, "tlsmirror-opts": invalid})
            stopped = node["tlsmirror-opts"] | {"embedded-traffic-generator": {"steps": [
                {"host": "virtual.test", "path": "/stop-after-ready", "connection-ready": True,
                 "next-step": [{"weight": 0, "goto-location": 0}]},
            ]}}
            nodes.append(node | {"name": "AfterReady", "tlsmirror-opts": stopped})
        relay = config(remote_mixed, listeners=[listener], rules=["IN-USER,inside,DIRECT", "MATCH,REJECT"])
        outgoing = config(mixed, proxies=nodes, rules=["MATCH,Route"], **{
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": [entry["name"] for entry in nodes]}],
        })
        stack.enter_context(daemon(server, relay, remote_ctl, remote_mixed, env=env))
        stack.enter_context(daemon(client, outgoing, ctl, mixed, env=env))
        fixture["select"](ctl, "Traffic")
        with mux["grpc"]["tunnel"](mixed, tcp, b"VMess after carrier traffic") as conn, ExitStack() as association:
            check_events(events, h2, background, time.time_ns())
            payload = bytes(range(256)) * 256
            conn.sendall(payload)
            assert mux["read"](conn, len(payload)) == payload
            inspect(remote_ctl, "tcp", "TLSMirror", "inside", tcp)
            sock = udp["start_client"](association, seconds=5)
            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, datagram), b"UDP after carrier traffic")
            inspect(remote_ctl, "udp", "TLSMirror", "inside", datagram)
        if not h2:
            for name in ("Exhausted", "InvalidWeight"):
                fixture["select"](ctl, name)
                vmess["brutal"]["failed_tunnel"](mixed, tcp)
            fixture["select"](ctl, "AfterReady")
            with mux["grpc"]["tunnel"](mixed, tcp, b"VMess after generator stopped"):
                inspect(remote_ctl, "tcp", "TLSMirror", "inside", tcp)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        mode = "HTTP/2 background body" if background else "HTTP/2" if h2 else "HTTP/1.1"
        print(f"{client} -> {server}: TLSMirror {mode} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--client-fingerprint", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-tlsmirror-traffic-peer-") as home, ExitStack() as stack:
        peer = str(Path(home, "peer"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                        str(CASES.parent / "fixtures/tlsmirror-stream-probe.go")],
                       cwd=fixture["ROOT"] / "reference/mihomo", check=True)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                client = str(Path(binary).resolve())
                modes = ((False, False),) if args.client_fingerprint == "android" else (
                    (False, False), (True, False), (True, True),
                )
                for h2, background in modes:
                    exercise(client, original, peer, tcp, datagram, h2=h2, background=background,
                             client_fingerprint=args.client_fingerprint)


if __name__ == "__main__":
    main()
