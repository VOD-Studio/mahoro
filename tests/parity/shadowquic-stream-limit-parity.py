#!/usr/bin/env python3
"""Check the bidirectional and unidirectional stream limits advertised by ShadowQUIC."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import select
import subprocess
import tempfile

wire = runpy.run_path(str(Path(__file__).with_name("shadowquic-outbound-parity.py")))
daemon, free_ports, request, exchange_tcp, socks, tunnel = (
    wire[name] for name in ("daemon", "free_ports", "request", "exchange_tcp", "socks", "tunnel")
)
LOOPBACK, USER, PASSWORD = (wire[name] for name in ("LOOPBACK", "USER", "PASSWORD"))


@contextmanager
def listener(probe, version, limit):
    command = [probe, "stream-limit-listener", version, str(limit)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as peer:
        try:
            assert select.select([peer.stdout], [], [], 5)[0], command
            yield int(peer.stdout.readline()), peer
        finally:
            if peer.poll() is None:
                peer.terminate()
                peer.wait(timeout=5)


def verify(binary, probe, version, value, limit):
    ctl, mixed = free_ports(2)
    with listener(probe, version, limit) as (port, peer), tempfile.TemporaryDirectory() as directory:
        node = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": port,
                "quic-versions": [version], "sni": "localhost", "username": USER, "password": PASSWORD}
        if value is not None:
            node["max-open-streams"] = value
        config = json.dumps({"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                             "rules": ["MATCH,Peer"], "proxies": [node]})
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            with tunnel(mixed, socks["target"](LOOPBACK, 8080)) as stream:
                exchange_tcp(stream, wire["carrier"]["MESSAGE"])
                assert peer.wait(timeout=5) == 0
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: {version} max-open-streams={value!r}, both peer stream limits {limit}, TCP echo passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--probe", default="target/quinn-proto-jls/debug/mahoro-shadowquic-carrier-probe")
    args = parser.parse_args()
    probe = str(Path(args.probe).resolve(strict=True))
    binaries = [str(Path(path).resolve(strict=True)) for path in (args.original, args.build, args.front_door) if path]
    for binary in binaries:
        for version in ("v1", "v2"):
            for value, limit in ((None, 1024), (0, 1024), (2, 2), (-1, 0), ("-2", 0)):
                verify(binary, probe, version, value, limit)


if __name__ == "__main__":
    main()
