#!/usr/bin/env python3
"""Check DISABLE_SYSTEM_HOSTS on real DNS and SOCKS traffic in private Linux namespaces."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
direct = runpy.run_path(str(CASES / "direct-dns-parity.py"))
dns = direct["dns"]
daemon, expect_tcp, free_ports, request, serving = (
    direct[key] for key in ("daemon", "expect_tcp", "free_ports", "request", "serving")
)
LOOPBACK = "127.0.0.1"
SYSTEM, UPSTREAM, CUSTOM = "127.0.0.2", "127.0.0.3", "127.0.0.4"
SYSTEM_HOST, CUSTOM_HOST = "system-host.fixture.test", "custom-host.fixture.test"
VAR = "DISABLE_SYSTEM_HOSTS"


def ns(name):
    return str(Path("/proc/self/ns", name).readlink())


def verify_answers(listen, mixed, target, system_address):
    for name, expected in ((SYSTEM_HOST, system_address), (CUSTOM_HOST, CUSTOM)):
        wire = dns["question"](name)
        flags, records, _ = dns["decode"](dns["wait_for_dns"](listen, wire), wire)
        ips = [socket.inet_ntoa(entry[3]) for entry in records if entry[0] == 1]
        assert flags & 15 == 0 and ips == [expected], (name, expected, ips)
        expect_tcp(mixed, name, target, expected)


def wait_for_tcp(mixed, target):
    deadline = time.monotonic() + 5
    while True:
        try:
            expect_tcp(mixed, SYSTEM, target, SYSTEM)
            return
        except (AssertionError, OSError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def exercise(binary, mount_parent, network_parent):
    assert ns("mnt") != mount_parent and ns("net") != network_parent
    os.environ.pop(VAR, None)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory(prefix="mahoro-system-hosts-") as directory, ExitStack() as stack:
        hosts = Path(directory, "hosts")
        hosts.write_text(f"{LOOPBACK} localhost\n{SYSTEM} {SYSTEM_HOST} {CUSTOM_HOST}\n")
        subprocess.run(["mount", "--bind", hosts, "/etc/hosts"], check=True)
        upstream_server = socketserver.UDPServer((LOOPBACK, 0), direct["Upstream"])
        upstream_server.answer = UPSTREAM
        upstream_port = stack.enter_context(serving(upstream_server))
        tcp = socketserver.ThreadingTCPServer((SYSTEM, 0), direct["TcpPeer"])
        target_port = stack.enter_context(serving(tcp))
        for address in (UPSTREAM, CUSTOM):
            stack.enter_context(serving(socketserver.ThreadingTCPServer((address, target_port),
                                                                       direct["TcpPeer"])))
        fallback = Path(directory, "fallback.log")
        for override, use_hosts, expected in (
            (None, None, SYSTEM), (None, False, UPSTREAM),
            ("1", None, UPSTREAM), ("t", True, UPSTREAM), ("T", True, UPSTREAM),
            ("true", True, UPSTREAM), ("TRUE", True, UPSTREAM), ("True", True, UPSTREAM),
            ("True", False, UPSTREAM),
            ("0", True, SYSTEM), ("False", True, SYSTEM), ("tRuE", True, SYSTEM),
            (" true ", True, SYSTEM),
        ):
            ctl, mixed, listen = free_ports(3)
            settings = {
                "mixed-port": mixed, "log-level": "warning", "mode": "direct", "ipv6": False,
                "hosts": {CUSTOM_HOST: CUSTOM},
                "dns": {
                    "enable": True, "use-hosts": True, "enhanced-mode": "redir-host",
                    "listen": f"{LOOPBACK}:{listen}", "nameserver": [f"{LOOPBACK}:{upstream_port}"],
                },
            }
            if use_hosts is not None:
                settings["dns"]["use-system-hosts"] = use_hosts
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            if override is not None:
                env[VAR] = override
            with daemon(binary, json.dumps(settings), ctl, mixed, env=env):
                wait_for_tcp(mixed, target_port)
                verify_answers(listen, mixed, target_port, expected)
                if override in (None, "true") and use_hosts is not False:
                    for toggled in (False, True):
                        settings["dns"]["use-system-hosts"] = toggled
                        status = request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})
                        assert status[0] == 204, status
                        address = SYSTEM if toggled and override is None else UPSTREAM
                        verify_answers(listen, mixed, target_port, address)
                print(json.dumps({"env": override, "config": use_hosts, "address": expected}),
                      flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    reference = None
    mount_parent, network_parent = ns("mnt"), ns("net")
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        binary = str(Path(binary).resolve())
        run = subprocess.run(["unshare", "--user", "--map-root-user", "--mount",
                              "--propagation", "private", "--net", sys.executable, __file__,
                              "--isolated", binary, mount_parent, network_parent], text=True, capture_output=True)
        if run.returncode:
            print(run.stdout)
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if reference is None:
            reference = actual
        else:
            assert actual == reference, (binary, actual)
        print(f"{binary}: {len(actual)} system hosts cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, mount_parent, network_parent]:
            exercise(binary, mount_parent, network_parent)
        case _:
            main()
