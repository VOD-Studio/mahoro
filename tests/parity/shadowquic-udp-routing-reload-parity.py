#!/usr/bin/env python3
"""Check route reload before the first packet on an authenticated ShadowQUIC UDP association."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socketserver
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
mux = runpy.run_path(str(CASES / "shadowquic-mux-routing-reload-parity.py"))
LOOPBACK, USER, PASSWORD, daemon, free_ports, request, serving, trojan, reload = (
    mux[key] for key in ("LOOPBACK", "USER", "PASSWORD", "daemon", "free_ports", "request", "serving", "trojan", "reload")
)


def line(proc):
    assert select.select([proc.stdout], [], [], 8)[0], "peer did not send a readiness line"
    return proc.stdout.readline().strip()


def verify(binary, peer, tcp, udp, delayed, version, mode):
    control, mixed, inbound = free_ports(3)
    listener = {"name": "Jls", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                "quic-versions": [version], "alpn": ["h3"], "max-datagram-frame-size": 1350,
                "users": [{"username": USER, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}

    def config(chain):
        return {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                "proxies": [{"name": chain, "type": "direct"}],
                "rules": [f"IN-USER,{USER},{chain}", "MATCH,REJECT"]}

    def apply(chain):
        assert request(control, "PUT", "/configs", {"payload": json.dumps(config(chain))})[0] == 204

    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-udp-reload-") as work:
        fallback = Path(work, "fallback.log")
        with daemon(binary, json.dumps(config("Before")), control, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            apply("Before")
            command = [peer, version, mode, str(inbound), str(tcp), str(udp), str(delayed)]
            with subprocess.Popen(command, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    assert line(proc) == "ready"
                    entries = mux["shadow"]["snapshot"](control)["connections"]
                    matches = [row["metadata"]["sourcePort"] for row in entries
                               if row["metadata"]["destinationPort"] == str(tcp)
                               and row["metadata"]["inboundName"] == "Jls"]
                    assert len(matches) == 1, matches
                    source = int(matches[0])
                    assert matches == [str(source)], matches
                    reload["expect_chain"](control, source, udp, "Before", USER)
                    apply("After")
                    proc.stdin.write("reload\n")
                    proc.stdin.flush()
                    assert line(proc) == "echoed"
                    reload["expect_chain"](control, source, udp, "Before", USER)
                    reload["expect_chain"](control, source, delayed, "After", USER)
                    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
                    proc.stdin.close()
                    assert proc.wait(timeout=4) == 0
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait()
    print(f"{binary}: {version} {mode} kept held UDP and routed the previously idle association", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--peer", required=True)
    args = parser.parse_args()
    peer = str(Path(args.peer).resolve())
    with ExitStack() as stack:
        servers = (
            socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"]),
            *[socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"]) for _ in range(2)],
        )
        for server, tag in zip(servers, (b"T", b"U", b"U"), strict=True):
            server.tag = tag
        ports = [stack.enter_context(serving(server)) for server in servers]
        for candidate in filter(None, (args.original, args.build, args.front_door)):
            binary = str(Path(candidate).resolve())
            for version in ("v1", "v2"):
                for mode in ("datagram", "stream"):
                    verify(binary, peer, *ports, version, mode)


if __name__ == "__main__":
    main()
