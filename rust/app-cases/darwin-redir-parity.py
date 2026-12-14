#!/usr/bin/env python3
"""Exercise Darwin PF redirects on an ephemeral runner with IPv4 loopback only.

Requires /dev/pf access and the standard com.apple/* rdr anchor. This test
loads one rule into a unique child anchor and releases its own enable token.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile
import uuid


redir = runpy.run_path(str(Path(__file__).with_name("named-redir-parity.py")))
LOOPBACK, daemon, free_ports, request, serving = (
    redir[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)


def pfctl(*args, rules=None):
    return subprocess.run(
        ["/sbin/pfctl", *args], input=rules, capture_output=True, text=True, check=True,
    )


@contextlib.contextmanager
def pf_enabled():
    if 'rdr-anchor "com.apple/*"' not in pfctl("-s", "nat").stdout:
        raise RuntimeError("requires the existing com.apple/* rdr anchor")
    result = pfctl("-E")
    token = re.search(r"Token\s*:\s*(\d+)", result.stderr + result.stdout)
    assert token, (result.stderr, result.stdout)
    try:
        yield
    finally:
        pfctl("-X", token[1])


def probe(ctl, target_port, listener, name):
    anchor = f"com.apple/mahoro-{uuid.uuid4().hex}"
    with socket.socket() as stream:
        stream.settimeout(4)
        stream.bind((LOOPBACK, 0))
        source = stream.getsockname()[1]
        # Only the test client matches. The daemon dials the echo server
        # through a different ephemeral port, without being captured again.
        rule = (f"rdr pass on lo0 inet proto tcp from {LOOPBACK} port {source} "
                f"to {LOOPBACK} port {target_port} -> {LOOPBACK} port {listener}\n")
        try:
            pfctl("-a", anchor, "-f", "-", rules=rule)
            stream.connect((LOOPBACK, target_port))
            redir["tcp_echo"](stream, b"darwin", b"first")
            redir["active"](ctl, stream, (LOOPBACK, target_port), listener, name, "DIRECT", "InType")
            redir["tcp_echo"](stream, b"darwin", b"again")
            stream.shutdown(socket.SHUT_WR)
            assert stream.recv(1) == b""
        except BaseException:
            print(pfctl("-a", anchor, "-v", "-s", "nat").stdout)
            raise
        finally:
            pfctl("-a", anchor, "-f", "-", rules="")
    print(f"PF lookup and forwarding through {name} passed", flush=True)


def verify(binary, target_port):
    ctl, mixed, default, named, replacement = free_ports(5)
    config = {
        "allow-lan": False, "ipv6": False, "find-process-mode": "off",
        "mode": "rule", "mixed-port": mixed, "redir-port": default,
        "listeners": [{"type": "redir", "name": "Redir4", "listen": LOOPBACK, "port": named}],
        "rules": ["IN-TYPE,REDIR,DIRECT", "MATCH,REJECT"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-pf-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(str(binary.resolve()), json.dumps(config), ctl, mixed, env=env):
            def reload():
                result = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
                assert result[0] == 204, result

            reload()
            probe(ctl, target_port, default, "DEFAULT-REDIR")
            probe(ctl, target_port, named, "Redir4")
            config["listeners"][0]["port"] = replacement
            reload()
            probe(ctl, target_port, replacement, "Redir4")
            with socket.socket() as retired:
                retired.settimeout(2)
                assert retired.connect_ex((LOOPBACK, named)) != 0
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: 3 Darwin REDIR routes and retirement passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--front-door", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid():
        parser.error("run as root on a disposable Darwin host")
    echo = socketserver.ThreadingTCPServer((LOOPBACK, 0), redir["tunnel"]["TcpEcho"])
    echo.tag = b"darwin"
    with serving(echo) as target_port, pf_enabled():
        for binary in (args.original, args.build, args.front_door):
            verify(binary, target_port)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as failure:
        print(failure.stderr, file=sys.stderr)
        raise
