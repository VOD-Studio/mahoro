#!/usr/bin/env python3
"""Replay explicit pinned SSH P-256 authentication and forwarding on loopback."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import secrets
import runpy
import shutil
import socketserver
import subprocess
import tempfile
import threading

CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference/mihomo"
previous = runpy.run_path(str(CASES / "ssh-outbound-parity.py"))
Peer, LOOPBACK, daemon, free_ports, proxy_client, request, serving, check_echo, configure = (
    previous[name] for name in ("Peer", "LOOPBACK", "daemon", "free_ports", "proxy_client",
                                "request", "serving", "check_echo", "configure")
)
P256 = "ecdsa-sha2-nistp256"
ED = "ssh-ed25519"


def generate_peer(home):
    server = home / "server"
    subprocess.run(["go", "build", "-mod=readonly", "-o", server, CASES.parent / "fixtures/ssh-proxy-peer.go"],
                   cwd=REFERENCE, env=os.environ | {"GOTMPDIR": str(home)}, check=True, timeout=60)
    for name, kind, size in (("host", "ecdsa", 256), ("client", "ecdsa", 256),
                             ("other", "ed25519", None), ("wrong-ed", "ed25519", None),
                             ("p384", "ecdsa", 384)):
        scale = ["-b", str(size)] if size else []
        subprocess.run(["ssh-keygen", "-q", "-t", kind, *scale, "-N", "", "-f", home / name],
                       check=True, timeout=10)
    legacy_pem = home / "client-sec1"
    shutil.copyfile(home / "client", legacy_pem)
    subprocess.run(["ssh-keygen", "-q", "-p", "-m", "PEM", "-P", "", "-N", "", "-f", legacy_pem],
                   check=True, capture_output=True, timeout=10)
    assert legacy_pem.read_text().startswith("-----BEGIN EC PRIVATE KEY-----")

    protected = home / "client-encrypted"
    shutil.copyfile(home / "client", protected)
    passphrase = home / "passphrase"
    passphrase.write_text(secrets.token_urlsafe(24))
    askpass = home / "askpass"
    askpass.write_text('#!/bin/sh\nexec cat "$MAHORO_SSH_PASSPHRASE_FILE"\n')
    askpass.chmod(0o700)
    env = os.environ | {"SSH_ASKPASS": str(askpass), "SSH_ASKPASS_REQUIRE": "force",
                        "MAHORO_SSH_PASSPHRASE_FILE": str(passphrase)}
    subprocess.run(["ssh-keygen", "-q", "-p", "-a", "4", "-Z", "aes256-ctr", "-f", protected],
                   stdin=subprocess.DEVNULL, env=env, check=True, capture_output=True, timeout=10)


def exercise(binary, keys, echo, *, native):
    def public(name):
        return (keys / name).with_suffix(".pub").read_text().strip()

    with subprocess.Popen(
        [keys / "server", "-host", keys / "host", "-other-host", keys / "other",
         "-user-key", (keys / "client").with_suffix(".pub"), "-target", f"{LOOPBACK}:{echo}"],
        text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    ) as process:
        try:
            peer = Peer(process)
            threading.Thread(target=peer.collect, daemon=True).start()
            port = int(peer.event("ready")["address"].rsplit(":", 1)[-1])
            control, mixed = free_ports(2)
            base = {"type": "ssh", "server": LOOPBACK, "port": port, "username": "fixture",
                    "host-key": [public("host")], "host-key-algorithms": [P256]}
            password = {"password": "fixture-password"}
            shared = base | {"private-key": "client"}
            nodes = [
                base | {"name": "Password"} | password,
                shared | {"name": "File"},
                shared | {"name": "Inline", "private-key": (keys / "client").read_text()},
                shared | {"name": "SEC1", "private-key": "client-sec1"},
                shared | {"name": "P256First", "host-key-algorithms": [P256, ED]},
                shared | {"name": "EdFirst", "host-key": [public("other")],
                          "host-key-algorithms": [ED, P256]},
            ]
            default = shared | {"name": "Default", "host-key": [public("wrong-ed"), public("host")]}
            del default["host-key-algorithms"]
            nodes.append(default)
            if native:
                # Preserve the prior Ed25519-only offer for an Ed-only pin on a mixed peer.
                nodes.append(default | {"name": "EdOnlyPin", "host-key": [public("other")]})
            denied = [
                base | {"name": "WrongPin", "host-key": [public("client")]} | password,
                base | {"name": "WrongPreference", "host-key-algorithms": [ED, P256]} | password,
            ]
            provided = shared | {"name": "Provided", "type": "direct"}
            options = {"type": "inline", "payload": [provided],
                       "override": {"override-expr": ['.type = "ssh"']}}
            config = {"mixed-port": mixed, "log-level": "warning", "proxies": [*nodes, *denied],
                      "proxy-providers": {"local": options},
                      "proxy-groups": [{"name": "SSH", "type": "select",
                                        "proxies": [node["name"] for node in [*nodes, *denied]],
                                        "use": ["local"]}],
                      "rules": ["MATCH,SSH"]}
            files = {name: (keys / name).read_bytes()
                     for name in ("client", "client-sec1", "p384", "client-encrypted")}
            with tempfile.TemporaryDirectory(prefix="mahoro-ssh-p256-") as directory:
                home = Path(directory)
                fallback = home / "fallback"
                with daemon(binary, json.dumps(config), control, mixed, files,
                            env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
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
                        peer.close_transport(physical)
                    for node in denied:
                        name = node["name"]
                        assert request(control, "PUT", "/proxies/SSH", {"name": name})[0] == 204
                        try:
                            with proxy_client(mixed, echo, "socks5") as stream:
                                stream.sendall(b"refused before authentication")
                                assert not stream.recv(1), name
                        except OSError:
                            pass
                        events = [peer.events.get(timeout=5)["event"]]
                        while True:
                            try:
                                events.append(peer.events.get(timeout=0.3)["event"])
                            except queue.Empty:
                                break
                        assert len(events) % 2 == 0
                        assert events == ["transport", "handshake-ended"] * (len(events) // 2), (name, events)

                if native:
                    for name, material in files.items():
                        (home / name).write_bytes(material)
                    named = shared | {"name": "Named"}
                    passphrase = (keys / "passphrase").read_text()
                    cases = [
                        ({"proxies": [named | {"host-key-algorithms": [P256, "ecdsa-sha2-nistp384"]}]},
                         "host-key algorithms"),
                        ({"proxies": [named | {"host-key-algorithms": ["ecdsa-sha2-nistp521"]}]},
                         "host-key algorithms"),
                        ({"proxies": [named | {"host-key": [public("p384")]}]},
                         "host keys"),
                        ({"proxies": [named | {"private-key": "p384"}]},
                         "private keys"),
                        ({"proxies": [named | {"private-key": "client-encrypted",
                                              "private-key-passphrase": passphrase}]},
                         "supports only ssh-ed25519 encrypted private keys"),
                        ({"proxy-providers": {"local": options | {
                            "payload": [provided | {"host-key": []}],
                        }}}, "requires at least one pinned host key"),
                        ({"proxy-providers": {"local": options | {
                            "payload": [provided | {"host-key": [public("p384")]}],
                        }}}, "host keys"),
                    ]
                    for document, diagnostic in cases:
                        for run in (False, True):
                            result = configure(binary, home, document, fallback, run=run)
                            output = result.stdout + result.stderr
                            assert passphrase not in output
                            assert result.returncode == 1 and diagnostic in output, (run, output)
                    assert peer.events.empty(), "unsupported profile produced an SSH transport"
                assert not fallback.exists() or not fallback.read_bytes(), "unexpected Front Door fallback"
            diagnostics = f", {2 * len(cases)} terminal profile diagnostics" if native else ""
            print(f"{binary}: {len(nodes) + 1} authenticated P-256 or Ed25519 controls, "
                  f"two pre-auth refusals{diagnostics}, zero fallback", flush=True)
        finally:
            process.terminate()
            process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    os.umask(0o077)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ssh-p256-fixture-")))
        generate_peer(home)
        target = previous["wire"]["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), target)))
        for executable, native in ((args.original, False), (args.build, True), (args.front_door, True)):
            if executable:
                exercise(str(Path(executable).resolve(strict=True)), home, echo, native=native)


if __name__ == "__main__":
    main()
