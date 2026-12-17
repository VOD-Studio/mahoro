#!/usr/bin/env python3
"""Compare encrypted SSH identities against a private, authenticated pinned peer."""

import argparse
from contextlib import ExitStack
import http.server
import json
import os
import queue
import secrets
import shutil
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile
import threading

CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference/mihomo"
previous = runpy.run_path(str(CASES / "ssh-outbound-parity.py"))
Peer, LOOPBACK, daemon, free_ports, proxy_client, request, serving, check_echo = (
    previous[name] for name in ("Peer", "LOOPBACK", "daemon", "free_ports", "proxy_client", "request",
                                "serving", "check_echo")
)


def check_http_provider(binary, peer, echo, base, encrypt, files, env):
    provider = runpy.run_path(str(CASES / "proxy-provider-parity.py"))
    feed = http.server.ThreadingHTTPServer((LOOPBACK, 0), provider["SubscriptionFeed"])
    feed.requests = []
    plain = base | {"name": "Plain", "private-key": "plain"}
    feed.responses = {"/nodes": (200, None, json.dumps({"proxies": [plain]}).encode(), None)}
    control, mixed = free_ports(2)
    endpoint = "/providers/proxies/local"
    with serving(feed) as port:
        config = {"mixed-port": mixed, "log-level": "warning",
                  "proxy-providers": {"local": {"type": "http", "path": "provider.json", "proxy": "DIRECT",
                                                "url": f"http://{LOOPBACK}:{port}/nodes"}},
                  "proxy-groups": [{"name": "SSH", "type": "select", "use": ["local"]}],
                  "rules": ["MATCH,SSH"]}
        with daemon(binary, json.dumps(config), control, mixed, files, env=env):
            def names():
                status, _, current = request(control, "GET", endpoint)
                assert status == 200
                return [node["name"] for node in current["proxies"]]

            provider["wait_until"](names, lambda available: available == ["Plain"],
                                   "plain provider identity did not load")
            encrypted = base | encrypt | {"name": "Encrypted"}
            feed.responses["/nodes"] = (200, None, json.dumps({"proxies": [encrypted]}).encode(), None)
            status, _, error = request(control, "PUT", endpoint)
            assert status == 503 and "requires a top-level named proxy" in error["message"], error
            assert encrypt["private-key-passphrase"] not in error["message"]
            assert names() == ["Plain"]
            assert request(control, "PUT", "/proxies/SSH", {"name": "Plain"})[0] == 204
            with proxy_client(mixed, echo, "socks5") as stream:
                check_echo(stream, b"plain provider SSH after rejected refresh")
            physical = peer.event("transport")["id"]
            peer.event("public-key")
            assert peer.event("authenticated")["id"] == physical
            assert peer.event("channel")["id"] == physical
            peer.close_transport(physical)


def check(binary, credentials, echo, *, native, stock=False):
    passphrase = (credentials / "passphrase").read_text()
    assert passphrase and "\n" not in passphrase
    plain = credentials / "client"
    host = credentials / "host"
    with subprocess.Popen(
        [credentials / "server", "-host", host, "-user-key", plain.with_suffix(".pub"),
         "-target", f"{LOOPBACK}:{echo}"],
        text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as process:
        try:
            peer = Peer(process)
            threading.Thread(target=peer.collect, daemon=True).start()
            port = int(peer.event("ready")["address"].rsplit(":", 1)[-1])
            control, mixed = free_ports(2)
            host_pin = host.with_suffix(".pub").read_text().strip()
            base = {"type": "ssh", "server": LOOPBACK, "port": port, "username": "fixture",
                    "host-key": [host_pin], "host-key-algorithms": ["ssh-ed25519"]}
            encrypt = {"private-key": "encrypted", "private-key-passphrase": passphrase}
            nodes = [
                base | {"name": "Password", "password": "fixture-password"},
                base | {"name": "PlainFile", "private-key": "plain"},
                base | {"name": "PlainInline", "private-key": plain.read_text()},
                base | {"name": "EncryptedFile", **encrypt},
                base | {"name": "EncryptedInline", **encrypt,
                        "private-key": (credentials / "identity").read_text()},
                base | {"name": "UnusedPassphrase", "password": "fixture-password",
                        "private-key-passphrase": passphrase},
            ]
            files = {"plain": plain.read_bytes(), "encrypted": (credentials / "identity").read_bytes()}
            nodes.append(base | {"name": "EncryptedCBC", **encrypt, "private-key": "encrypted-cbc"})
            files["encrypted-cbc"] = (credentials / "identity-cbc").read_bytes()
            provided = base | {"name": "Provider", "private-key": "plain"}
            if not native:
                provided.update(encrypt)
            config = {"mixed-port": mixed, "log-level": "warning", "proxies": nodes,
                      "proxy-providers": {"local": {"type": "inline", "payload": [provided]}},
                      "proxy-groups": [{"name": "SSH", "type": "select",
                                        "proxies": [node["name"] for node in nodes], "use": ["local"]}],
                      "rules": ["MATCH,SSH"]}
            with tempfile.TemporaryDirectory(prefix="mahoro-ssh-encrypted-") as directory:
                home = Path(directory)
                fallback = home / "fallback.log"
                env = os.environ | {"RUST_ANYTHING_MODE": "native",
                                    "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
                with daemon(binary, json.dumps(config), control, mixed, files, env=env):
                    assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                    for node in [*nodes, provided]:
                        name = node["name"]
                        assert request(control, "PUT", "/proxies/SSH", {"name": name})[0] == 204
                        with proxy_client(mixed, echo, "socks5") as stream:
                            check_echo(stream, name.encode())
                        physical = peer.event("transport")["id"]
                        method = "password" if "password" in node else "public-key"
                        peer.event(method)
                        assert peer.event("authenticated") == {"event": "authenticated", "id": physical,
                                                               "method": method}
                        assert peer.event("channel")["id"] == physical
                serialized = {
                    "missing-passphrase": base | {"private-key": "encrypted", "password": "fixture-password"},
                    "wrong-passphrase": base | encrypt | {"private-key-passphrase": passphrase + "x",
                                                         "password": "fixture-password"},
                    "plain-with-passphrase": base | encrypt | {"private-key": "plain"},
                }
                serialized["cbc-wrong-passphrase"] = serialized["wrong-passphrase"] | {
                    "private-key": "encrypted-cbc",
                }
                for name, contents in files.items():
                    (home / name).write_bytes(contents)
                boundary = home / "boundary"
                boundary.write_bytes((credentials / "identity-cbc-boundary").read_bytes())
                boundary_config = home / "boundary.json"
                boundary_node = base | encrypt | {"name": "Boundary", "private-key": boundary.name}
                boundary_config.write_text(json.dumps({"proxies": [boundary_node]}))
                result = subprocess.run(
                    [binary, "-d", home, "-f", boundary_config, "-t"],
                    timeout=20, capture_output=True, env=env, text=True,
                )
                assert result.returncode == 0, result.stdout + result.stderr
                needles = {
                    "missing-passphrase": ("passphrase protected", "is encrypted"),
                    "wrong-passphrase": ("password incorrect", "decryption failed"),
                    "plain-with-passphrase": ("not password protected",),
                    "cbc-wrong-passphrase": ("password incorrect", "decryption failed"),
                }
                cases = [
                    (label, {"proxies": [node | {"name": "Secure"}], "rules": ["MATCH,Secure"]},
                     needles[label])
                    for label, node in serialized.items()
                ]
                if native:
                    policy = ("SSH private-key-passphrase requires a top-level named proxy",)
                    node = base | encrypt | {"name": "Provider"}
                    cases.extend((
                        ("encrypted-provider",
                         {"proxy-providers": {"local": {"type": "inline", "payload": [node]}}},
                         policy),
                        ("encrypted-empty-name-provider",
                         {"proxy-providers": {"": {"type": "inline", "payload": [node]}}},
                         policy),
                        ("effective-provider-check-before-key-read",
                         {"proxy-providers": {"local": {
                             "type": "inline", "override": {"override-expr": ['.type = "sSh"']},
                             "payload": [node | {"type": "direct", "private-key": "unavailable-key"}],
                         }}},
                         policy),
                    ))
                for label, document, expected in cases:
                    path = home / "config.json"
                    path.write_text(json.dumps(document))
                    for start in (False, True):
                        arguments = [binary, "-d", home, "-f", path]
                        if not start:
                            arguments.append("-t")
                        result = subprocess.run(arguments, timeout=10, capture_output=True, env=env, text=True)
                        output = result.stdout + result.stderr
                        assert result.returncode == 1, (label, start, result.returncode)
                        assert passphrase not in output, (label, start, "passphrase leaked")
                        assert any(needle in output for needle in expected), (label, start, output)
                while True:
                    try:
                        event = peer.events.get(timeout=0.2)
                    except queue.Empty:
                        break
                    assert event["event"] == "closed" and event["id"] > 0, event
                if native:
                    check_http_provider(binary, peer, echo, base, encrypt, files, env)
                fallback_seen = fallback.exists() and fallback.stat().st_size > 0
                assert fallback_seen == stock, (binary, fallback_seen)
            provider_kind = "plain" if native else "encrypted"
            print(f"{binary}: {len(nodes) + 1} authenticated controls ({provider_kind} provider), "
                  f"64-round boundary accepted, {2 * len(cases)} terminal diagnostics, no refused carrier, "
                  f"fallback {'expected' if stock else 'zero'}", flush=True)
            if native:
                print("HTTP Provider refusal retained its prior authenticated SSH route", flush=True)
        finally:
            process.terminate()
            process.wait(timeout=5)


def fixture(directory):
    server = directory / "server"
    subprocess.run(["go", "build", "-mod=readonly", "-o", server,
                    CASES.parent / "fixtures/ssh-proxy-peer.go"], cwd=REFERENCE,
                   env=os.environ | {"GOTMPDIR": str(directory)}, check=True, timeout=60)
    for name in ("host", "client"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", directory / name],
                       check=True, timeout=10)

    passphrase = directory / "passphrase"
    passphrase.write_text(secrets.token_urlsafe(24))
    askpass = directory / "askpass"
    askpass.write_text('#!/bin/sh\nexec cat "$MAHORO_SSH_PASSPHRASE_FILE"\n')
    askpass.chmod(0o700)
    env = os.environ | {"SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force",
                        "MAHORO_SSH_PASSPHRASE_FILE": str(passphrase)}
    for name, cipher, rounds in (
        ("identity", "aes256-ctr", "4"),
        ("identity-cbc", "aes256-cbc", "4"),
        ("identity-cbc-boundary", "aes256-cbc", "64"),
    ):
        encrypted = directory / name
        shutil.copyfile(directory / "client", encrypted)
        result = subprocess.run(["ssh-keygen", "-q", "-p", "-a", rounds, "-Z", cipher, "-f", encrypted],
                                stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=10)
        assert result.returncode == 0, f"could not encrypt the local fixture key with {cipher}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--stock-front", default="", help="optional Front Door without proto-ssh")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ssh-key-")))
        fixture(directory)
        wire = previous["wire"]
        target = wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), target)))
        for executable, native, stock in (
            (args.original, False, False),
            (args.build, True, False),
            (args.front_door, True, False),
            (args.stock_front, False, True),
        ):
            if executable:
                check(str(Path(executable).resolve()), directory, echo, native=native, stock=stock)


if __name__ == "__main__":
    os.umask(0o077)
    main()
