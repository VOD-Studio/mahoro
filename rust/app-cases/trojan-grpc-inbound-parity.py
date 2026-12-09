#!/usr/bin/env python3
"""Verify named proxy listeners over cleartext and TLS gRPC with reference Gun clients."""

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
def probe(executable, port, service, secure, ech_config, *, tls_bridge=False):
    args = arguments(executable, port, service, secure, ech_config)
    if tls_bridge:
        args.append("-tls-bridge")
    with subprocess.Popen(args, stdout=subprocess.PIPE, bufsize=0) as process:
        try:
            event = h2["read_event"](process)
            assert event["event"] == "ready", event
            yield process, event["port"]
        finally:
            process.terminate()
            process.wait(timeout=5)


def expect_not_found(executable, port, path, secure, encrypted, method="POST", content="application/grpc"):
    args = arguments(executable, port, path, secure, encrypted)
    result = json.loads(subprocess.check_output(
        args + ["-method", method, "-content", content], timeout=5,
    ))
    assert result == {"status": 404, "http": "HTTP/2.0", "content": "text/plain; charset=utf-8",
                      "body": "404 page not found\n"}, result


def verify(binary, executable, tcp, udp, cert, key, ech_keys, protocol="trojan"):
    ctl, mixed, clear, tls = free_ports(4)
    base = {"type": protocol, "listen": LOOPBACK}
    if protocol == "vless":
        vless = runpy.run_path(str(CASES / "vless-inbound-parity.py"))
        base["users"] = [{"username": "grpc", "uuid": vless["ALIAS"]}]
    else:
        base["users"] = [{"username": "grpc", "password": "local"}]
    listeners = [
        base | {"name": "Clear", "port": clear, "allow-insecure": True, "grpc-service-name": "Service"},
        base | {"name": "Secure", "port": tls, "certificate": "server.pem", "private-key": "server.key",
                "grpc-service-name": "/custom/route"},
    ]
    settings = f"""mixed-port: {mixed}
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
    config = settings + "listeners: " + json.dumps(listeners) + "\n"
    target = trojan["target"]

    def open_stream(wire, network, *, denied=False):
        port = tcp if network == "tcp" else udp
        if protocol == "vless":
            credential = "wrong" if denied else vless["ALIAS"]
            command = vless["TCP"] if network == "tcp" else vless["UDP"]
            vless["handshake"](wire, credential, command, vless["address"](LOOPBACK, port))
            return vless["Reply"](wire)
        password = "wrong" if denied else "local"
        trojan["handshake"](wire, password, target(LOOPBACK, port), command=1 if network == "tcp" else 3)
        return wire

    def udp_echo(wire, payload):
        if protocol == "vless":
            return vless["udp_echo"](wire, payload, b"U")
        return trojan["udp"](wire, target(LOOPBACK, udp), payload, b"U")

    with tempfile.TemporaryDirectory(prefix=f"mahoro-{protocol}-grpc-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, fixtures, env=env):
            for name, port, service, secure in (
                ("Clear", clear, "Service", False),
                ("Secure", tls, "/custom/route?source=probe", True),
            ):
                encrypted = ech_config if secure else ""
                with probe(executable, port, service, secure, encrypted) as (process, entry), ExitStack() as clients:
                    first = open_stream(clients.enter_context(trojan["connect"](entry)), "tcp")
                    trojan["tcp_echo"](first, b"T", b"first stream")
                    physical = h2["read_event"](process)
                    assert physical["event"] == "transport", physical
                    second = open_stream(clients.enter_context(trojan["connect"](entry)), "udp")
                    udp_source = udp_echo(second, b"second stream")
                    third = open_stream(clients.enter_context(trojan["connect"](entry)), "udp")
                    assert udp_echo(third, b"third stream") != udp_source
                    continued = b"continued datagrams" if protocol == "vless" else b""
                    assert udp_echo(second, continued) == udp_source
                    trojan["tcp_echo"](first, b"T", b"interleaved")
                    assert not select.select([process.stdout], [], [], 0)[0], "the probe opened another connection"
                    status, _, info = trojan["request"](ctl, "GET", "/connections")
                    assert status == 200, info
                    entries = [row for row in info["connections"] if row["metadata"]["inboundName"] == name]
                    assert sorted(row["metadata"]["network"] for row in entries) == ["tcp", "udp", "udp"], entries
                    for row in entries:
                        meta = row["metadata"]
                        assert (meta["type"], meta["inboundUser"], meta["inboundPort"], meta["sourcePort"]) == (
                            protocol.capitalize(), "grpc", str(port), str(physical["port"]),
                        ), row
                        assert row["chains"] == ["DIRECT"] and row["rule"] == "InUser", row

                    if protocol == "vless":
                        mux = vless["mux"]
                        with trojan["connect"](entry) as packed:
                            vless["handshake"](packed, vless["ALIAS"], vless["MUX"])
                            session = mux["Session"](vless["Reply"](packed))
                            destination = vless["address"](LOOPBACK, udp)
                            session.send(2, mux["NEW"], destination=bytes([mux["UDP"]]) + destination,
                                         payload=b"XUDP in gRPC")
                            source = session.udp(2, destination, b"U", b"XUDP in gRPC")
                            assert source != int.from_bytes(udp_source, "big")

                    with trojan["connect"](entry) as denied:
                        open_stream(denied, "tcp", denied=True)
                        trojan["expect_closed"](denied)
                    trojan["tcp_echo"](first, b"T", b"still multiplexed")
                    assert not select.select([process.stdout], [], [], 0)[0], "the probe opened another connection"

                for path, method, content in (
                    ("/wrong", "POST", "application/grpc"),
                    (service, "GET", "application/grpc"),
                    (service, "POST", "text/plain"),
                ):
                    expect_not_found(executable, port, path, secure, encrypted, method, content)

            with socket.create_connection((LOOPBACK, clear), timeout=4) as raw:
                raw.sendall(b"GET /Service/Tun HTTP/1.1\r\nHost: localhost\r\n\r\n")
                trojan["expect_closed"](raw)
            if protocol == "vless":
                listeners[0]["grpc-service-name"] = "Changed"
                updated = settings + "listeners: " + json.dumps(listeners) + "\n"
                assert trojan["request"](ctl, "PUT", "/configs", {"payload": updated})[0] == 204
                expect_not_found(executable, clear, "Service", False, "")
                with probe(executable, clear, "Changed", False, "") as (_, entry):
                    with trojan["connect"](entry) as wire:
                        trojan["tcp_echo"](open_stream(wire, "tcp"), b"T", b"after path reload")
        assert not fallback.exists() or not fallback.read_bytes(), binary
    tls_mode = "TLS with ECH" if ech_keys is not None else "TLS"
    checks = "stream isolation, rejection and metadata"
    if protocol == "vless":
        checks += ", XUDP and path reload"
    print(f"{binary}: {protocol} gRPC cleartext, {tls_mode}, {checks} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("trojan", "vless"), default="trojan")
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
                verify(str(Path(binary).resolve()), executable, tcp, udp, cert, key, ech_keys, args.protocol)


if __name__ == "__main__":
    main()
