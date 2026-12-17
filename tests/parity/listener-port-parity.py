#!/usr/bin/env python3
"""Check Go int decoding and listener isolation for invalid top-level ports."""

import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request = (controller[key] for key in ("daemon", "free_ports", "request"))
PORTS = ("port", "socks-port", "mixed-port", "redir-port", "tproxy-port")
INVALID = dict(zip(PORTS, (-1, 65536, -65535, 65537, 70000), strict=True))
OFF = dict.fromkeys(PORTS, 0)


def verify(binary, home, front):
    fallback = home / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    for source in (json.dumps(INVALID), "mixed-port: 0.9\nport: null\nsocks-port: -128.9\n",
                   "port: 0x10000\nsocks-port: 0b101\ntproxy-port: 0o10\n"):
        result = subprocess.run(
            [binary, "-d", home, "-t", "-f", "-"], input=source, capture_output=True, text=True,
            timeout=10, env={**os.environ, **env},
        )
        assert result.returncode == 0 and "test is successful" in result.stdout, result

    ctl, mixed, http = free_ports(3)

    def ports(expected):
        status, _, body = request(ctl, "GET", "/configs")
        assert status == 200 and {key: body[key] for key in PORTS} == expected, (expected, body)
        for key in ("port", "mixed-port"):
            if expected[key]:
                with socket.create_connection(("127.0.0.1", expected[key]), timeout=2):
                    pass

    def patch(delta, code=204):
        status, _, result = request(ctl, "PATCH", "/configs", delta)
        assert status == code, (delta, status, result)

    def reload(delta, force):
        suffix = "?force=true" if force else ""
        status, _, result = request(ctl, "PUT", "/configs" + suffix, {"payload": json.dumps(delta)})
        assert status == 204, (delta, status, result)

    live = OFF | {"mixed-port": mixed}
    with daemon(binary, json.dumps(INVALID | {"mixed-port": mixed}), ctl, mixed, env=env):
        ports(live)
        patch({"port": http})
        ports(live | {"port": http})
        for invalid in ("80", 0.5, True, 2**64):
            patch({"port": invalid}, 400)
            ports(live | {"port": http})
        patch({"port": -1})
        ports(live)
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", http)) != 0, "invalid replacement left HTTP listening"
        patch({"port": http})
        patch({"port": 65536})
        ports(live)
        reload(INVALID, False)
        ports(live)
        reload(INVALID, True)
        ports(OFF)
        reload({"mixed-port": mixed + 0.75}, True)
        ports(live)
        patch(INVALID)
        ports(OFF)
        patch({"mixed-port": mixed})
        ports(live)
    if front:
        assert not fallback.read_bytes()
    print(f"{binary}: signed ports, invalid PATCH types, live isolation, forced reload and recovery passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    for binary in (args.original, args.build, args.front_door):
        if binary:
            with tempfile.TemporaryDirectory(prefix="mahoro-listener-ports-") as directory:
                verify(binary.resolve(), Path(directory), binary == args.front_door)


if __name__ == "__main__":
    main()
