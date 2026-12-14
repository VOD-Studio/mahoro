#!/usr/bin/env python3
"""Compare ZeroTier with a generated planet, disposable identities and local echo stacks.

Linux only. The parent builds the pinned Go test peer, then starts an unprivileged
network namespace with no external links. No account or live ZeroTier network is used.
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
CONTROLLER = runpy.run_path(str(CASES / "controller-parity.py"))
SOCKS = runpy.run_path(str(CASES / "socks-udp-parity.py"))
TCP = runpy.run_path(str(CASES / "vless-vision-parity.py"))["socks_tcp"]
PORT = 51234


def environment(work):
    env = dict(os.environ)
    for key in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK", "RUST_ANYTHING_UNIT_CONFIG", "RUST_ANYTHING_UNIT_DAEMON"):
        env.pop(key, None)
    env.update(RUST_ANYTHING_MODE="native", RUST_ANYTHING_FALLBACK_LOG=str(work / "fallback.log"))
    return env


@contextlib.contextmanager
def peer(binary, work, dual=True):
    with (work / "peer.log").open("w+") as log:
        child = subprocess.Popen([binary, "-directory", work, f"-dual={str(dual).lower()}"],
                                 stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            assert select.select([child.stdout], [], [], 20)[0], "peer timed out"
            result = json.loads(child.stdout.readline())
            yield result
            assert child.poll() is None, "peer stopped"
        except Exception:
            log.seek(0)
            print("Private peer log", log.read(), flush=True)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
            child.stdout.close()


def udp_echo(mixed, host, origin=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(4)
        for length in (1, 508, 1023, 1216):
            data = os.urandom(length)
            client.sendto(b"\0\0\0" + SOCKS["target"](host, PORT) + data, ("127.0.0.1", mixed))
            wire, sender = client.recvfrom(65535)
            assert sender == ("127.0.0.1", mixed), sender
            assert wire == b"\0\0\0" + SOCKS["target"](origin or host, PORT) + data, (host, length, len(wire))


def tcp_echo(mixed, host):
    with TCP(mixed, host, PORT) as stream:
        for length in (1, 1231, 65535):
            data = os.urandom(length)
            stream.sendall(data)
            assert CONTROLLER["read_exact"](stream, length) == data, (host, length)


def run(label, binary, executable, profile):
    dual = profile != "encrypted"
    encrypted = profile == "encrypted"
    with tempfile.TemporaryDirectory(prefix="mahoro-zerotier-") as folder:
        work = Path(folder)
        env = environment(work)
        with peer(executable, work, dual) as remote:
            mixed, ctl = CONTROLLER["free_ports"](2)
            network = remote["network"]
            name = "Overlay"
            state = work / "zerotier" / (network + "-" + hashlib.sha256(name.encode()).hexdigest()[:12])
            node = {
                "name": name, "type": "zerotier", "network": network,
                "planet": "planet", "identity-secret": (work / "client").read_text(),
                "udp": True, "physical-mtu": 510, "mtu": 1280,
                "remote-dns-resolve": True, "dns": [remote["ipv4" if dual else "ipv6"]],
                "tcp-fallback-mode": "disable", "secondary-port": -1,
                "ip-version": "ipv4-prefer" if dual else "ipv6-prefer",
                "encrypted-hello": encrypted, "low-bandwidth": encrypted,
                "ip-stack": {"mode": "gvisor" if encrypted else "mips"},
            }
            if profile == "underlay":
                node.update({"dialer-proxy": "DIRECT", "physical-mtu": 1432, "mtu": 2800})
            settings = {"mixed-port": mixed, "log-level": "debug", "ipv6": True, "proxies": [node],
                        "rules": ["MATCH,Overlay"]}
            with CONTROLLER["daemon"](str(binary), json.dumps(settings), ctl, mixed, home=work, env=env):
                status, _, proxy = CONTROLLER["request"](ctl, "GET", "/proxies/Overlay")
                assert status == 200 and proxy["type"] == "ZeroTier" and proxy["udp"] is True
                assert not state.exists(), "node started before first dial"
                hosts = ([remote["ipv4"]] if dual else []) + [remote["ipv6"], "peer.test"]
                for host in hosts:
                    tcp_echo(mixed, host)
                    udp_echo(mixed, host, remote["ipv4" if dual else "ipv6"] if host == "peer.test" else None)
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    tasks = [pool.submit(f, mixed, host) for host in hosts[:2] for f in (tcp_echo, udp_echo)
                             if host != "peer.test"]
                    for task in tasks:
                        task.result()
                assert state.is_dir(), "missing private state"
                assert not (state / "identity.secret").exists(), "configured identity copied into state"
            fallback = work / "fallback.log"
            if label == "front-door":
                assert fallback.exists() and fallback.stat().st_size == 0, (
                    "unexpected Front Door fallback", fallback.read_text() if fallback.exists() else None
                )
            else:
                assert not fallback.exists(), "unexpected fallback log"
            print(label, profile, "TCP, UDP, DNS, concurrent streams and packet sockets passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("original", "build", "front-door"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument("--profile", choices=("dual", "encrypted", "underlay"), action="append")
    parser.add_argument("--peer", type=Path, help="use a prebuilt test peer")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        with tempfile.TemporaryDirectory(prefix="mahoro-zerotier-build-") as folder:
            executable = args.peer or runpy.run_path(str(CASES / "zerotier-protocol-parity.py"))["build"](
                Path(folder), "zerotier-peer.go", "zerotier-stack.go")
            subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                            "-B", *sys.argv, "--peer", executable, "--isolated"], check=True)
        return
    os.umask(0o077)
    assert socket.if_nameindex() == [(1, "lo")], "requires a new network namespace"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "192.0.2.1/24", "dev", "lo"], check=True)
    assert not subprocess.check_output(["ip", "route", "show", "default"])
    binaries = [(name, path.resolve(strict=True)) for name, path in [
        ("original", args.original), ("standalone", args.build), ("front-door", args.front_door)] if path]
    assert binaries, "supply at least one executable"
    for label, binary in binaries:
        for profile in args.profile or ("dual", "encrypted", "underlay"):
            run(label, binary, args.peer, profile)


if __name__ == "__main__":
    main()
