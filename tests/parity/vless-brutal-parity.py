#!/usr/bin/env python3
"""Compare VLESS TCP Brutal results across raw, TLS and HTTP carriers on Linux."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
vless = runpy.run_path(str(CASES / "vless-inbound-parity.py"))
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
brutal = runpy.run_path(str(CASES / "trojan-brutal-parity.py"))
LOOPBACK, UUID, daemon, free_ports, request, serving, trojan, smux = (
    vless[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving", "trojan", "smux")
)
ws = shared["ws"]
socks_tcp = runpy.run_path(str(CASES / "vless-vision-parity.py"))["socks_tcp"]
GRPC = "/gun/Tun"


def exercise(binary, client, probe, identity, echo, *, shim=None):
    control, mixed, raw, tls_port, web, grpc, disabled, xhttp, outbound_ctl, outbound = free_ports(10)
    common = {"type": "vless", "listen": LOOPBACK, "allow-insecure": True,
              "users": [{"username": "verified", "uuid": UUID}]}
    enabled = {"enabled": True, "up": "2 MBps", "down": "20 Mbps"}
    plain = common | {"name": "Raw", "port": raw, "mux-option": {"brutal": enabled}}
    tls = plain | {"name": "TLS", "port": tls_port, "certificate": "server.pem", "private-key": "server.key"}
    listeners = [
        plain,
        tls,
        tls | {"name": "Web", "port": web, "ws-path": "GET /socket", "xhttp-config": {"path": "/xhttp"},
               "grpc-service-name": GRPC},
        plain | {"name": "XHTTP", "port": xhttp, "xhttp-config": {"path": "/xhttp", "mode": "auto"}},
        plain | {"name": "Gun", "port": grpc, "grpc-service-name": GRPC},
        common | {"name": "Disabled", "port": disabled},
    ]
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
              "rules": ["IN-USER,verified,DIRECT", "MATCH,REJECT"]}
    cert, key = identity
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols(["http/1.1"])
    results = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-brutal-") as directory:
        fallback = Path(directory, "fallback.log")
        rates = Path(directory, "rates.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if shim:
            env.update({"LD_PRELOAD": str(shim), "MAHORO_BRUTAL_SOCKOPT_LOG": str(rates)})
        with daemon(binary, json.dumps(config), control, mixed, files, env=env):
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            for name, port, tls in (
                ("raw", raw, None), ("tls", tls_port, context), ("ws", web, context),
                ("upgrade", web, context), ("grpc", grpc, None), ("shared-grpc", web, context),
                ("shared-grpc-padded", web, context), ("disabled", disabled, None),
            ):
                with ExitStack() as stack:
                    if "grpc" in name:
                        _, port = stack.enter_context(ws["grpc"]["probe"](probe, port, GRPC, tls is not None, ""))
                        tls = None
                    wire = stack.enter_context(trojan["connect"](port, tls))
                    if name in ("ws", "upgrade"):
                        ws["upgrade"](wire, "/socket", framed=name == "ws")
                        if name == "ws":
                            wire = ws["WebSocket"](wire)
                    vless["handshake"](wire, UUID, vless["TCP"], vless["address"]("sp.mux.sing-box.arpa", 444))
                    wire = vless["Reply"](wire)
                    if name.endswith("-padded"):
                        wire.sendall(b"\x01\x00\x01\x00\x01x")
                        wire = brutal["sing"]["Padding"](wire)
                    else:
                        wire.sendall(b"\0\0")
                    results[name] = brutal["exchange"](smux["Session"](wire), echo)
            nodes = [
                {"name": name, "type": "vless", "server": LOOPBACK, "port": port, "uuid": UUID,
                 "network": "xhttp", "xhttp-opts": {"path": "/xhttp", "mode": "stream-one"}}
                | ({"tls": True, "servername": "localhost", "skip-cert-verify": True} if tls else {})
                for name, port, tls in (("xhttp", xhttp, False), ("shared-xhttp", web, True))
            ]
            proxy = {"mixed-port": outbound, "mode": "rule", "log-level": "warning", "proxies": nodes,
                     "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]}],
                     "rules": ["MATCH,Route"]}
            with daemon(client, json.dumps(proxy), outbound_ctl, outbound):
                assert request(outbound_ctl, "PUT", "/configs", {"payload": json.dumps(proxy)})[0] == 204
                for node in nodes:
                    name = node["name"]
                    assert request(outbound_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                    with socks_tcp(outbound, "sp.mux.sing-box.arpa", 444) as stream:
                        stream.sendall(b"\0\0")
                        results[name] = brutal["exchange"](smux["Session"](stream), echo)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        observed_rates = rates.read_text().splitlines() if rates.exists() else []
    return results, observed_rates


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vless-brutal-files-")))
        shim = temp / "sockopts.so"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", shim,
                        CASES.parent / "fixtures/tcp-brutal-sockopt.c", "-ldl"], check=True)
        probe = shared["xhttp"]["go_fixture"](stack, "trojan-grpc-probe")
        identity = stack.enter_context(trojan["mtls"]["provider"]["loopback_certificate"]("localhost"))
        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        server.tag = b"T"
        echo = stack.enter_context(serving(server))
        expected, _ = exercise(original, original, probe, identity, echo)
        print(f"{original}: recorded ten TCP Brutal results and verified continued relay", flush=True)
        for binary in (args.build, args.front_door):
            if binary:
                path = str(Path(binary).resolve())
                observed, _ = exercise(path, original, probe, identity, echo)
                assert observed == expected, (path, observed, expected)
                configured, rates = exercise(path, original, probe, identity, echo, shim=shim)
                assert configured == (expected | dict.fromkeys(("raw", "tls", "ws", "upgrade"), 2_500_000)), configured
                assert rates == ["1000000 20"] * 4, rates
                print(f"{path}: ten TCP Brutal results and four accepted socket exchanges match", flush=True)


if __name__ == "__main__":
    main()
