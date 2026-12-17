#!/usr/bin/env python3
"""Verify routed VMess and Trojan gRPC streams after a controller reload."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parents[1] / "reference" / "mihomo"
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
grpc = runpy.run_path(str(CASES / "trojan-grpc-inbound-parity.py"))
proxy_client = runpy.run_path(str(CASES / "controller-parity.py"))["proxy_client"]
LOOPBACK, daemon, free_ports, request, serving = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
UUID = "c124336b-5f42-42ec-a332-625101af0421"
SERVICE = "ReloadService"
PROFILES = (("vmess", False), ("vmess", True), ("trojan", False), ("trojan", True))


def routed_connection(control, destination):
    status, _, details = request(control, "GET", "/connections")
    assert status == 200, details
    rows = [
        row for row in details["connections"] or []
        if row["metadata"]["destinationPort"] == str(destination)
    ]
    assert len(rows) == 1, rows
    row = rows[0]
    assert row["metadata"]["inboundUser"] == "audit", row
    return row["metadata"]["sourcePort"], row["chains"]


def exercise(server, client, probe, protocol, secure, ports, files):
    ctl, mixed, service, client_ctl, client_mixed = free_ports(5)
    listener = {
        "name": "Gun", "type": protocol, "listen": LOOPBACK, "port": service,
        "grpc-service-name": SERVICE,
    }
    outbound = {
        "name": "Test", "type": protocol, "server": LOOPBACK, "port": service,
        "network": "grpc", "grpc-opts": {"grpc-service-name": SERVICE, "max-connections": 1},
    }
    if protocol == "vmess":
        listener["users"] = [{"username": "audit", "uuid": UUID, "alterId": 0}]
        outbound |= {"uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", "tls": secure}
    else:
        listener["users"] = [{"username": "audit", "password": "local"}]
        outbound["password"] = "local"
    if secure:
        listener |= {"certificate": "server.pem", "private-key": "server.key"}
        outbound["skip-cert-verify"] = True
    else:
        listener["allow-insecure"] = True

    def config(label):
        return {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "listeners": [listener], "proxies": [{"name": label, "type": "direct"}],
            "rules": [f"MATCH,{label}"],
        }

    def reload(control, settings):
        status, _, body = request(control, "PUT", "/configs", {"payload": json.dumps(settings)})
        assert status == 204, body

    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-grpc-reload-")))
        fallback = home / "fallback.log"
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, json.dumps(config("Before")), ctl, mixed, files, env=env))
        reload(ctl, config("Before"))
        if protocol == "trojan" and not secure:
            _, entry = stack.enter_context(grpc["probe"](probe, service, SERVICE, False, ""))

            def open_stream(destination):
                wire = stack.enter_context(trojan["connect"](entry))
                trojan["handshake"](wire, "local", trojan["target"](LOOPBACK, destination))
                return wire
        else:
            client_config = {
                "mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
                "proxies": [outbound], "rules": ["MATCH,Test"],
            }
            stack.enter_context(daemon(client, json.dumps(client_config), client_ctl, client_mixed))
            reload(client_ctl, client_config)

            def open_stream(destination):
                return stack.enter_context(proxy_client(client_mixed, destination, "socks5"))

        first, second = ports
        held = open_stream(first)
        trojan["tcp_echo"](held, b"T", b"existing authenticated Gun stream")
        source, chains = routed_connection(ctl, first)
        assert chains == ["Before"], chains
        reload(ctl, config("After"))
        trojan["tcp_echo"](held, b"T", b"held Gun stream still active")
        fresh = open_stream(second)
        trojan["tcp_echo"](fresh, b"T", b"new logical stream on reused connection")
        reused, chains = routed_connection(ctl, second)
        assert reused == source, (source, reused)
        assert chains == ["After"], chains
        assert not fallback.exists() or not fallback.read_bytes(), server
    print(f"{server}: {protocol} {'TLS' if secure else 'clear'} reused gRPC selects the current route",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=REFERENCE / "bin" / "mihomo")
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--protocol", choices=("vmess", "trojan"))
    args = parser.parse_args()
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-grpc-reload-probe-")))
        probe = temp / "probe"
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", probe, CASES.parent / "fixtures/trojan-grpc-probe.go"],
            cwd=REFERENCE, check=True, timeout=60,
        )
        cert, key = stack.enter_context(trojan["mtls"]["provider"]["loopback_certificate"]("localhost"))
        files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
        ports = []
        for _ in range(2):
            endpoint = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
            endpoint.tag = b"T"
            ports.append(stack.enter_context(serving(endpoint)))
        client = str(args.original.resolve())
        for binary in (args.original, args.build, args.front_door):
            if binary:
                for protocol, secure in PROFILES:
                    if args.protocol is None or args.protocol == protocol:
                        exercise(str(binary.resolve()), client, str(probe), protocol, secure, ports, files)


if __name__ == "__main__":
    main()
