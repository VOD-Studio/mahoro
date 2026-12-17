#!/usr/bin/env python3
"""Compare pinned SSH outbound host verification, authentication and TCP channels on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

CASES = Path(__file__).resolve().parent
REPO = CASES.parent.parent
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
wire = shared["wire"]
LOOPBACK, daemon, free_ports, proxy_client, request, serving = (
    shared[name] for name in ("LOOPBACK", "daemon", "free_ports", "proxy_client", "request", "serving")
)
read = shared["vless"]["read"]


class Peer:
    def __init__(self, process):
        self.process = process
        self.events = queue.Queue()

    def collect(self):
        for line in self.process.stdout:
            self.events.put(json.loads(line))

    def event(self, event):
        result = self.events.get(timeout=5)
        assert result["event"] == event, (event, result)
        return result

    def close_transport(self, active):
        self.process.stdin.write("close\n")
        self.process.stdin.flush()
        assert self.event("closed")["id"] == active


def check_echo(stream, data):
    stream.sendall(data)
    assert read(stream, len(data)) == data


def verify_forwarding(binary, server, host, identity, echo, relay_control, relay_port):
    with subprocess.Popen(
        [server, "-host", host, "-user-key", identity.with_suffix(".pub"), "-target", f"{LOOPBACK}:{echo}"],
        text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as process:
        try:
            peer = Peer(process)
            thread = threading.Thread(target=peer.collect, daemon=True)
            thread.start()
            port = int(peer.event("ready")["address"].rsplit(":", 1)[-1])
            control, mixed = free_ports(2)
            key = host.with_suffix(".pub").read_text().strip()
            user_key = identity.with_suffix(".pub").read_text().strip()
            base = {"type": "ssh", "server": LOOPBACK, "port": port, "username": "fixture",
                    "host-key": [key], "host-key-algorithms": ["ssh-ed25519"]}
            nodes = [
                base | {"name": "Password", "password": "fixture-password"},
                base | {"name": "Identity", "private-key": "fixture-identity"},
                base | {"name": "Routed", "password": "fixture-password", "dialer-proxy": "Relay"},
                base | {"name": "WrongHost", "host-key": [user_key], "password": "fixture-password"},
                base | {"name": "WrongPassword", "password": "incorrect"},
            ]
            config = {"mixed-port": mixed, "log-level": "debug", "proxies": [*nodes, {"name": "Relay", "type": "socks5",
                                           "server": LOOPBACK, "port": relay_port}],
                      "proxy-groups": [{"name": "SSH", "type": "select", "proxies": [node["name"] for node in nodes]}],
                      "rules": ["MATCH,SSH"]}
            config["proxy-providers"] = {"LocalSSH": {
                "type": "inline", "filter": "^Selected$",
                "override": {"additional-prefix": "Provider-", "override-expr": ['.type = "ssh"']},
                "payload": [base | {"name": "Selected", "type": "direct",
                                    "private-key": "fixture-identity"},
                            base | {"name": "Filtered", "host-key": ["malformed"]}],
            }}
            config["proxy-groups"][0]["use"] = ["LocalSSH"]
            files = {"fixture-identity": identity.read_bytes()}
            with tempfile.TemporaryDirectory(prefix="mahoro-ssh-") as directory:
                fallback = Path(directory, "fallback.log")
                with daemon(binary, json.dumps(config), control, mixed, files,
                            env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
                    assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                    def select(name):
                        assert request(control, "PUT", "/proxies/SSH", {"name": name})[0] == 204

                    def connected(method):
                        active = peer.event("transport")["id"]
                        peer.event(method)
                        assert peer.event("authenticated") == {"event": "authenticated", "id": active, "method": method}
                        return active

                    def channel(active):
                        assert peer.event("channel") == {"event": "channel", "id": active, "target": LOOPBACK,
                                                        "port": echo, "origin": "0.0.0.0", "origin_port": 0}

                    select("Password")
                    with ExitStack() as flows:
                        a, b = [flows.enter_context(proxy_client(mixed, echo, "socks5")) for _ in range(2)]
                        with ThreadPoolExecutor(2) as senders:
                            replies = [senders.submit(check_echo, stream, payload * 4096)
                                       for stream, payload in ((a, b"first password channel"), (b, b"second password channel"))]
                            for reply in replies:
                                reply.result()
                        transport = connected("password")
                        channel(transport)
                        channel(transport)
                        check_echo(a, b"first still active")
                        peer.close_transport(transport)
                        assert not a.recv(1)
                    time.sleep(0.15)
                    with proxy_client(mixed, echo, "socks5") as renewed:
                        check_echo(renewed, b"new carrier after ordinary close")
                        reopened = connected("password")
                        assert reopened != transport
                        channel(reopened)

                    select("Identity")
                    with proxy_client(mixed, echo, "socks5") as authenticated:
                        check_echo(authenticated, b"Ed25519 private key channel")
                        channel(connected("public-key"))

                    select("Provider-Selected")
                    with proxy_client(mixed, echo, "socks5") as provided:
                        check_echo(provided, b"authenticated effective provider SSH node")
                        channel(connected("public-key"))

                    select("Routed")
                    with proxy_client(mixed, echo, "socks5") as routed:
                        check_echo(routed, b"SSH over the named SOCKS5 upstream")
                        channel(connected("password"))
                        status, _, active = request(relay_control, "GET", "/connections")
                        assert status == 200
                        assert any(row["metadata"]["destinationPort"] == str(port)
                                   for row in active["connections"]), active

                    def expect_denied():
                        try:
                            with proxy_client(mixed, echo, "socks5") as client:
                                client.sendall(b"not authenticated")
                                assert not client.recv(1)
                        except OSError:
                            pass

                    def rejected_transports(expected):
                        actual = []
                        while True:
                            try:
                                actual.append(peer.events.get(timeout=0.3)["event"])
                            except queue.Empty:
                                break
                        assert actual and len(actual) % len(expected) == 0, actual
                        assert actual == expected * (len(actual) // len(expected)), actual

                    select("WrongHost")
                    expect_denied()
                    rejected_transports(["transport", "handshake-ended"])
                    select("WrongPassword")
                    expect_denied()
                    rejected_transports(["transport", "password", "handshake-ended"])
                assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            print(f"{binary}: password/key auth, two shared channels, reconnect, provider override, SOCKS5 upstream and pre-auth key rejection", flush=True)
        finally:
            process.terminate()
            process.wait(timeout=5)


def configure(binary, home, config, fallback, *, run=False):
    path = home / "config.json"
    path.write_text(json.dumps(config))
    args = [binary, "-d", home, "-f", path]
    if not run:
        args.append("-t")
    return subprocess.run(args, timeout=7, capture_output=True, text=True,
                          env=os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})


def verify_diagnostics(binary, host_key, negative):
    with socket.socket() as listener, tempfile.TemporaryDirectory() as directory:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        base = {"name": "Secure", "type": "ssh", "server": "127.0.0.1",
                "port": listener.getsockname()[1], "username": "fixture",
                "password": "test", "host-key": [host_key]}
        home = Path(directory)
        fallback = home / "fallback.log"
        count = 0
        for field, value, message in negative:
            config = {"proxies": [base | {field: value}], "rules": ["MATCH,Secure"]}
            for run in (False, True):
                result = configure(binary, home, config, fallback, run=run)
                output = result.stdout + result.stderr
                assert result.returncode and message in output, (field, run, output)
                assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
                count += 1
        config = {"proxies": [base | {"ip-version": "dual", "routing-mark": 0}], "rules": ["MATCH,Secure"]}
        valid = configure(binary, home, config, fallback)
        assert valid.returncode == 0, valid.stdout + valid.stderr
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        assert not select.select([listener], [], [], 0.1)[0], "SSH carrier unexpectedly dialed"
        print(f"{binary}: {count} terminal diagnostics, explicit default options accepted, no fallback or SSH dial")


def verify_mixed_front(binary, host_key):
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        fallback = home / "fallback.log"
        unrelated = {"name": "Unrecognized", "type": "unrecognized"}
        node = {"name": "Secure", "type": "ssh", "server": "127.0.0.1",
                "port": 1, "username": "fixture", "password": "test"}
        for run in (False, True):
            invalid = configure(binary, home, {"proxies": [unrelated, node]}, fallback, run=run)
            output = invalid.stdout + invalid.stderr
            assert invalid.returncode and "requires at least one pinned host key" in output, output
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        valid = node | {"host-key": [host_key]}
        unrelated_failure = configure(binary, home, {"proxies": [unrelated, valid]}, fallback)
        assert unrelated_failure.returncode
        assert len(fallback.read_text().splitlines()) == 1
        print(f"{binary}: invalid SSH takes precedence over fallback, unrelated fallback retained")


def verify_disabled(binary, host_key):
    with tempfile.TemporaryDirectory() as directory:
        home = Path(directory)
        fallback = home / "fallback.log"
        config = {"proxies": [{"name": "Secure", "type": "ssh", "server": "127.0.0.1",
                               "port": 1, "username": "fixture", "password": "test",
                               "host-key": [host_key]}], "rules": ["MATCH,Secure"]}
        checked = configure(binary, home, config, fallback)
        assert checked.returncode == 0, checked.stdout + checked.stderr
        assert len(fallback.read_text().splitlines()) == 1
        print(f"{binary}: opt-out preserves the stock Front Door fallback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--disabled-front", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(path).resolve()) for path in (args.build, args.front_door) if path]
    negative = (
        ("host-key", [], "requires at least one pinned host key"),
        ("host-key", ["malformed"], "SSH host key"),
        ("interface-name", "lo", "interface-name is unsupported"),
        ("routing-mark", -1, "nonzero routing-mark is unsupported"),
        ("ip-version", "ipv4", "ip-version must be dual"),
        ("private-key", "-----BEGIN OPENSSH PRIVATE KEY-----\ninvalid", "SSH private key"),
        ("host-key-algorithms", ["ssh-rsa"], "ecdsa-sha2-nistp256 host-key algorithms"),
        ("password", "", "requires a password or private key"),
    )
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ssh-fixture-")))
        server, host, identity = (directory / name for name in ("server", "host", "client"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", server,
                        CASES.parent / "fixtures/ssh-proxy-peer.go"],
                       cwd=REPO / "reference/mihomo",
                       env=os.environ | {"GOTMPDIR": str(directory)}, check=True, timeout=60)
        for key in (host, identity):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                           check=True, timeout=10)
        target = wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), target)))
        relay_control, relay_port = free_ports(2)
        config = json.dumps({"mixed-port": relay_port, "mode": "rule", "rules": ["MATCH,DIRECT"]})
        stack.enter_context(daemon(original, config, relay_control, relay_port))
        assert request(relay_control, "PUT", "/configs", {"payload": config})[0] == 204
        for binary in (original, *candidates):
            verify_forwarding(binary, server, host, identity, echo, relay_control, relay_port)
        host_key = host.with_suffix(".pub").read_text().strip()
        for binary in candidates:
            verify_diagnostics(binary, host_key, negative)
        if args.front_door:
            verify_mixed_front(str(Path(args.front_door).resolve()), host_key)
        if args.disabled_front:
            verify_disabled(str(Path(args.disabled_front).resolve()), host_key)


if __name__ == "__main__":
    main()
