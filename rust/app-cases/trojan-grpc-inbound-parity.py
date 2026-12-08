#!/usr/bin/env python3
"""Verify named Trojan over cleartext and TLS gRPC with reference Gun clients."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
h2 = runpy.run_path(str(CASES / "proxy-http2-parity.py"))
ech = runpy.run_path(str(CASES / "controller-ech-parity.py"))
LOOPBACK, daemon, free_ports, serving = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "serving")
)


def arguments(executable, port, service, secure, ech_config):
    args = [executable, "-target", f"{LOOPBACK}:{port}", "-service", service]
    if secure:
        args.append("-tls")
    if ech_config:
        args.extend(("-ech-config", ech_config))
    return args


@contextmanager
def probe(executable, port, service, secure, ech_config):
    args = arguments(executable, port, service, secure, ech_config)
    with subprocess.Popen(args, stdout=subprocess.PIPE, bufsize=0) as process:
        try:
            event = h2["read_event"](process)
            assert event["event"] == "ready", event
            yield process, event["port"]
        finally:
            process.terminate()
            process.wait(timeout=5)


def verify(binary, executable, tcp, udp, cert, key, ech_keys):
    ctl, mixed, clear, tls = free_ports(4)
    base = {"type": "trojan", "listen": LOOPBACK, "users": [{"username": "grpc", "password": "local"}]}
    listeners = [
        base | {"name": "Clear", "port": clear, "allow-insecure": True, "grpc-service-name": "Service"},
        base | {"name": "Secure", "port": tls, "certificate": "server.pem", "private-key": "server.key",
                "grpc-service-name": "/custom/route"},
    ]
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
rules: ["IN-USER,grpc,DIRECT", "MATCH,REJECT"]
"""
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    ech_config = ""
    if ech_keys is not None:
        ech_config, ech_key = ech_keys
        listeners[1]["ech-key"] = "server.ech"
        fixtures["server.ech"] = ech_key.encode()
    config += "listeners: " + json.dumps(listeners) + "\n"
    target = trojan["target"]
    address = target(LOOPBACK, tcp)
    datagram = target(LOOPBACK, udp)
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-grpc-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, fixtures, env=env):
            for name, port, service, secure in (
                ("Clear", clear, "Service", False),
                ("Secure", tls, "/custom/route?source=probe", True),
            ):
                encrypted = ech_config if secure else ""
                with probe(executable, port, service, secure, encrypted) as (process, entry), ExitStack() as clients:
                    first = clients.enter_context(trojan["connect"](entry))
                    trojan["handshake"](first, "local", address)
                    trojan["tcp_echo"](first, b"T", b"first stream")
                    physical = h2["read_event"](process)
                    assert physical["event"] == "transport", physical
                    second = clients.enter_context(trojan["connect"](entry))
                    trojan["handshake"](second, "local", datagram, command=3)
                    udp_source = trojan["udp"](second, datagram, b"second stream", b"U")
                    third = clients.enter_context(trojan["connect"](entry))
                    trojan["handshake"](third, "local", datagram, command=3)
                    assert trojan["udp"](third, datagram, b"third stream", b"U") != udp_source
                    assert trojan["udp"](second, datagram, b"", b"U") == udp_source
                    trojan["tcp_echo"](first, b"T", b"interleaved")
                    assert not select.select([process.stdout], [], [], 0)[0], "the probe opened another connection"
                    status, _, info = trojan["request"](ctl, "GET", "/connections")
                    assert status == 200, info
                    entries = [row for row in info["connections"] if row["metadata"]["inboundName"] == name]
                    assert sorted(row["metadata"]["network"] for row in entries) == ["tcp", "udp", "udp"], entries
                    for row in entries:
                        meta = row["metadata"]
                        assert (meta["type"], meta["inboundUser"], meta["inboundPort"], meta["sourcePort"]) == (
                            "Trojan", "grpc", str(port), str(physical["port"]),
                        ), row
                        assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row

                    with trojan["connect"](entry) as denied:
                        trojan["handshake"](denied, "wrong", address)
                        trojan["expect_closed"](denied)
                    trojan["tcp_echo"](first, b"T", b"still multiplexed")

                for path, method, content in (
                    ("/wrong", "POST", "application/grpc"),
                    (service, "GET", "application/grpc"),
                    (service, "POST", "text/plain"),
                ):
                    args = arguments(executable, port, path, secure, encrypted)
                    result = json.loads(subprocess.check_output(
                        args + ["-method", method, "-content", content], timeout=5,
                    ))
                    assert result == {"status": 404, "http": "HTTP/2.0", "content": "text/plain; charset=utf-8",
                                      "body": "404 page not found\n"}, result

            with socket.create_connection((LOOPBACK, clear), timeout=4) as raw:
                raw.sendall(b"GET /Service/Tun HTTP/1.1\r\nHost: localhost\r\n\r\n")
                trojan["expect_closed"](raw)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    tls_mode = "TLS with ECH" if ech_keys is not None else "TLS"
    print(f"{binary}: Trojan gRPC cleartext, {tls_mode}, stream isolation, rejection and metadata passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--ech", action="store_true", help="exercise ECH with feature-enabled binaries")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trojan-grpc-")))
        executable = directory / "probe"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES / "fixtures/trojan-grpc-probe.go"],
                       cwd=h2["REFERENCE"], check=True, timeout=60)
        fixture = trojan["mtls"]["provider"]["loopback_certificate"]
        cert, key = stack.enter_context(fixture("localhost"))
        tcp_server = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        tcp_server.tag = b"T"
        udp_server = socketserver.UDPServer((LOOPBACK, 0), trojan["tunnel"]["UdpEcho"])
        udp_server.tag = b"U"
        tcp = stack.enter_context(serving(tcp_server))
        udp = stack.enter_context(serving(udp_server))
        ech_keys = ech["ech_key"](args.original) if args.ech else None
        for binary in (args.original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), executable, tcp, udp, cert, key, ech_keys)


if __name__ == "__main__":
    main()
