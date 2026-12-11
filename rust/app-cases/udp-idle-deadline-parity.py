#!/usr/bin/env python3
"""Check independent UDP idle deadline refresh for DIRECT and SOCKS5 outbound."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass
import json
from pathlib import Path
from queue import Queue
import runpy
import socket
import socketserver
import tempfile
import time


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, request, serving = (socks[key] for key in ("daemon", "free_ports", "request", "serving"))
exchange, start_client, target = (socks[key] for key in ("exchange", "start_client", "target"))
LOOPBACK = socks["LOOPBACK"]
IDLE = 60
REFRESH_AFTER = 8
EARLY_TOLERANCE, LATE_TOLERANCE = 2, 4
UPLOAD, DOWNLOAD = b"upload only", b"download only"
SOCKS_PEER = "socks-peer"


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        self.server.received.put((payload, self.client_address, time.monotonic()))
        if payload != UPLOAD:
            sock.sendto(self.client_address[1].to_bytes(2, "big") + payload, self.client_address)


@dataclass
class Association:
    client: socket.socket
    identifier: str
    remote: tuple[str, int]
    activity: float
    upload: int
    download: int


def wait_until(when):
    time.sleep(max(0, when - time.monotonic()))


def snapshots(ctl):
    status, _, body = request(ctl, "GET", "/connections")
    assert status == 200, body
    return {row["id"]: row for row in body["connections"] or []}


def wait_for_totals(ctl, session):
    deadline = time.monotonic() + 3
    expected = session.upload, session.download
    while True:
        entry = snapshots(ctl).get(session.identifier)
        assert entry is not None, session.identifier
        if (entry["upload"], entry["download"]) == expected:
            return
        assert time.monotonic() < deadline, (session.identifier, expected, entry)
        time.sleep(0.025)


def associate(ctl, mixed, peer, client, address, marker, route):
    upstream = exchange(client, mixed, address, marker)
    observed, remote, _ = peer.received.get(timeout=3)
    assert observed == marker and remote == (LOOPBACK, upstream), (observed, remote)
    then = time.monotonic()
    entry = socks["connection"](ctl, client)
    assert entry["chains"] == [route] and entry["rule"] == "Match", entry
    assert int(entry["metadata"]["destinationPort"]) == peer.server_address[1], entry
    result = Association(client, entry["id"], remote, then, len(marker), len(marker) + 2)
    wait_for_totals(ctl, result)
    return result


def refresh_upload(ctl, mixed, peer, address, session):
    header = b"\0\0\0" + address
    session.client.sendto(header + UPLOAD, (LOOPBACK, mixed))
    observed, remote, when = peer.received.get(timeout=3)
    assert (observed, remote) == (UPLOAD, session.remote), (observed, remote)
    session.activity = when
    session.upload += len(UPLOAD)
    wait_for_totals(ctl, session)


def refresh_download(ctl, mixed, peer, address, session):
    assert peer.received.empty()
    peer.socket.sendto(DOWNLOAD, session.remote)
    wire, sender = session.client.recvfrom(512)
    assert (wire, sender) == (b"\0\0\0" + address + DOWNLOAD, (LOOPBACK, mixed)), (wire, sender)
    session.activity = time.monotonic()
    session.download += len(DOWNLOAD)
    assert peer.received.empty()
    wait_for_totals(ctl, session)


def expiries(ctl, sessions):
    pending = dict(sessions)
    expired = {}
    latest = max(flow.activity for flow in sessions.values()) + IDLE + LATE_TOLERANCE
    while pending:
        active = snapshots(ctl)
        now = time.monotonic()
        for label, flow in list(pending.items()):
            if flow.identifier not in active:
                age = now - flow.activity
                assert IDLE - EARLY_TOLERANCE <= age <= IDLE + LATE_TOLERANCE, (label, age)
                expired[label] = age
                del pending[label]
        assert not pending or now < latest, (pending.keys(), "UDP tracker still active after deadline")
        if pending:
            time.sleep(0.20)
    return expired


def start_loaded(stack, binary, config, ctl, mixed, env=None):
    body = json.dumps(config)
    stack.enter_context(daemon(binary, body, ctl, mixed, env=env))
    # The pinned controller can respond before its tunnel enables forwarding on startup.
    status, _, reply = request(ctl, "PUT", "/configs", {"payload": body})
    assert status == 204, (binary, status, reply)


def exercise(binary, ctl, mixed, relay=None):
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
              "find-process-mode": "off", "rules": ["MATCH,DIRECT"]}
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-udp-idle-")))
        fallback = folder / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        peer = socketserver.UDPServer((LOOPBACK, 0), Peer)
        peer.received = Queue()
        port = stack.enter_context(serving(peer))
        address = target(LOOPBACK, port)
        route = "DIRECT"
        if relay is not None:
            # The pinned listener provides real SOCKS5 UDP forwarding to the terminal peer.
            relay_binary, relay_ctl, relay_mixed = relay
            relay_config = {**config, "mixed-port": relay_mixed}
            start_loaded(stack, relay_binary, relay_config, relay_ctl, relay_mixed)
            route = SOCKS_PEER
            config["proxies"] = [
                {"name": route, "type": "socks5", "server": LOOPBACK, "port": relay_mixed, "udp": True},
            ]
            config["rules"] = [f"MATCH,{route}"]
        start_loaded(stack, binary, config, ctl, mixed, env)
        # Keep every client socket open so an earlier source port cannot be reused by another flow.
        flows = {}
        for label in ("idle", "upload", "download"):
            client = start_client(stack, seconds=3)
            flows[label] = associate(ctl, mixed, peer, client, address, f"{label} initial".encode(), route)
        born = max(flow.activity for flow in flows.values())
        wait_until(born + REFRESH_AFTER)
        refresh_upload(ctl, mixed, peer, address, flows["upload"])
        refresh_download(ctl, mixed, peer, address, flows["download"])

        # Begin sampling before the accepted interval, so an early expiry cannot appear on time.
        wait_until(flows["idle"].activity + IDLE - EARLY_TOLERANCE - 1)
        expired = expiries(ctl, {"idle": flows["idle"]})
        wait_until(born + IDLE + 2)
        for label in ("upload", "download"):
            wait_for_totals(ctl, flows[label])
        assert peer.received.empty()
        reopened = associate(ctl, mixed, peer, flows["idle"].client, address, b"after expiration", route)
        assert reopened.identifier != flows["idle"].identifier
        assert flows["idle"].identifier not in snapshots(ctl)

        expired.update(expiries(ctl, {key: flows[key] for key in ("upload", "download")}))
        assert reopened.identifier in snapshots(ctl)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return expired


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    binaries = [args.original]
    if not args.reference_only:
        binaries.extend(binary for binary in (args.build, args.front_door) if binary)
    original = str(Path(args.original).resolve())
    ports = iter(free_ports(len(binaries) * 6))
    with ThreadPoolExecutor(max_workers=len(binaries) * 2) as workers:
        results = []
        for binary in binaries:
            executable = str(Path(binary).resolve())
            results.append((binary, "DIRECT", workers.submit(exercise, executable, next(ports), next(ports))))
            relay = (original, next(ports), next(ports))
            results.append((binary, "SOCKS5", workers.submit(exercise, executable, next(ports), next(ports), relay)))
        for binary, route, result in results:
            idle = result.result()
            ages = ", ".join(f"{label} {seconds:.2f}s" for label, seconds in idle.items())
            print(f"{binary} {route} expired at {ages}. The same socket opened a new association.", flush=True)


if __name__ == "__main__":
    main()
