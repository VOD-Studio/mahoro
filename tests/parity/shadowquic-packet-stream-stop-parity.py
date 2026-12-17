#!/usr/bin/env python3
"""Verify that stopping one reliable ShadowQUIC packet stream preserves its association."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import select
import subprocess
import tempfile

wire = runpy.run_path(str(Path(__file__).with_name("shadowquic-outbound-parity.py")))
daemon, free_ports, request, socks = (wire[name] for name in ("daemon", "free_ports", "request", "socks"))
LOOPBACK, USER, PASSWORD = (wire[name] for name in ("LOOPBACK", "USER", "PASSWORD"))
PAYLOAD = wire["carrier"]["MESSAGE"]


@contextmanager
def listener(probe, version):
    command = [probe, "packet-stream-stop-listener", version]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as peer:
        try:
            assert select.select([peer.stdout], [], [], 5)[0], command
            yield int(peer.stdout.readline()), peer
        finally:
            if peer.poll() is None:
                peer.terminate()
                peer.wait(timeout=5)


def verify(binary, probe, version):
    ctl, mixed = free_ports(2)
    with listener(probe, version) as (port, peer), tempfile.TemporaryDirectory() as directory, ExitStack() as flows:
        node = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": port,
                "quic-versions": [version], "sni": "localhost", "username": USER,
                "password": PASSWORD, "udp-over-stream": True}
        config = json.dumps({"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                             "rules": ["MATCH,Peer"], "proxies": [node]})
        fallback = Path(directory, "fallback.log")
        flows.enter_context(daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        client = socks["start_client"](flows, seconds=2)
        first = socks["target"](LOOPBACK, 8080)
        second = socks["target"](LOOPBACK, 8081)
        assert socks["exchange"](client, mixed, first, PAYLOAD) == 8080
        session = socks["connection"](ctl, client)["id"]
        assert select.select([peer.stdout], [], [], 2)[0], "peer did not stop the first packet stream"
        assert peer.stdout.readline().strip() == "first packet stream stopped"

        # Both packets use the same ingress socket. The first hits the stopped stream.
        client.sendto(b"\0\0\0" + first + PAYLOAD, (LOOPBACK, mixed))
        assert socks["exchange"](client, mixed, second, PAYLOAD) == 8081
        assert socks["connection"](ctl, client)["id"] == session
        assert peer.wait(timeout=5) == 0
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: {version} held UDP association survived one stopped packet stream", flush=True)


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
            verify(binary, probe, version)


if __name__ == "__main__":
    main()
