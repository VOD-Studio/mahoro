#!/usr/bin/env python3
"""Compare authenticated VLESS XHTTP over JLS with the pinned Go listener."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import tempfile
from urllib.parse import urlencode

CASES = Path(__file__).resolve().parent
xhttp = runpy.run_path(str(CASES / "vless-restls-xhttp-parity.py"))
jls = runpy.run_path(str(CASES / "trojan-jls-parity.py"))
wire = xhttp["wire"]
LOOPBACK, UUID, daemon, free_ports, proxy_client, request, serving = (
    wire[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "proxy_client", "request", "serving")
)
PATH = "/jls-xhttp"
HOST = "xhttp.fixture"
PROFILES = ("", "chrome", "firefox")


def node(port, mode, alpn, profile=""):
    proxy = {
        "name": profile or "default", "type": "vless", "uuid": UUID, "server": LOOPBACK,
        "port": port, "udp": True, "network": "xhttp", "tls": True, "servername": "localhost",
        "jls-opts": jls["OUTER"], "xhttp-opts": {"host": HOST, "path": PATH, "mode": mode},
        "packet-encoding": "packetaddr" if alpn == ["http/1.1"] else "xudp",
    }
    if alpn:
        proxy["alpn"] = alpn
    if profile:
        proxy["client-fingerprint"] = profile
    return proxy


def exercise(binary, mode, version, port, target, echo):
    ctl, mixed = free_ports(2)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-xhttp-jls-")))
        fallback = home / "fallback.log"
        probes, nodes = {}, []
        for profile in PROFILES:
            # Absent and mixed ALPN each select HTTP/2, which forces a single h2 offer under JLS.
            alpn = ["http/1.1", "h3"] if profile else []
            if version == "http/1.1":
                alpn = [version]
            proxy = node(port, mode, alpn, profile)
            if profile:
                probes[proxy["name"]], proxy["port"] = wire["tls"]["capture_client_hello"](stack, port, profile)
            nodes.append(proxy)
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
            "rules": ["MATCH,Route"], "proxy-groups": [
                {"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]},
            ],
        }
        stack.enter_context(daemon(binary, json.dumps(settings), ctl, mixed, home=home,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
        observed = {}
        for proxy in nodes:
            name = proxy["name"]
            assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            with proxy_client(mixed, target, "socks5") as stream:
                stream.sendall(wire["MESSAGE"])
                assert wire["tls"]["mux"]["read"](stream, len(wire["MESSAGE"])) == wire["MESSAGE"]
            with ExitStack() as association:
                udp = wire["udp"]
                sock = udp["start_client"](association, seconds=5)
                udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"verified VLESS JLS XHTTP UDP")
            if name in probes:
                hello, _ = probes[name].hellos.get(timeout=5)
                extensions = dict(hello[-1])
                assert bytes.fromhex(extensions[0]).endswith(b"localhost"), extensions
                assert extensions[16] == jls["ALPN_WIRE"]["gRPC" if version == "h2" else "WebSocket"], extensions
                observed[name] = hello
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: VLESS JLS XHTTP {version}/{mode} passed TCP/UDP for {len(nodes)} profiles, "
          f"with {len(observed)} browser ClientHellos captured", flush=True)
    return observed


def check_http3_rejection(binary, mode, target):
    ctl, mixed = free_ports(2)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quic, \
            tempfile.TemporaryDirectory(prefix="mahoro-xhttp-jls-h3-") as directory:
        quic.bind((LOOPBACK, 0))
        home = Path(directory)
        fallback = home / "fallback.log"
        proxy = node(quic.getsockname()[1], mode, ["h3"]) | {"name": "h3"}
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "proxies": [proxy], "rules": ["MATCH,h3"],
        }
        with daemon(binary, json.dumps(settings), ctl, mixed, home=home,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
            query = urlencode({"url": f"http://{LOOPBACK}:{target}/", "timeout": 1500})
            status, _, body = request(ctl, "GET", f"/proxies/h3/delay?{query}")
            assert (status, body) == (503, {"message": "An error occurred in the delay test"}), (
                binary, mode, status, body,
            )
            assert not select.select([quic], [], [], 0.1)[0], (binary, mode, "attempted a QUIC dial")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: VLESS JLS XHTTP HTTP/3/{mode} dial rejected before QUIC", flush=True)


def verify(original, candidates, versions, modes):
    with ExitStack() as stack:
        cover_binary = xhttp["go_fixture"](stack, "vless-restls-cover")
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        for version in versions:
            with ExitStack() as peer:
                cover, _ = peer.enter_context(wire["tls_cover"](cover_binary, identity, "tls13", version))
                ctl, mixed, *ports = free_ports(2 + len(modes))
                listeners = [{
                    "type": "vless", "name": mode, "listen": LOOPBACK, "port": port,
                    "users": [{"username": "verified-vless", "uuid": UUID}],
                    "jls-config": {"enable": True, "dest": f"{LOOPBACK}:{cover}", "sni": "localhost",
                                   "users": [jls["OUTER"]], "alpn": [version]},
                    "xhttp-config": {"host": HOST, "path": PATH, "mode": mode},
                } for mode, port in zip(modes, ports, strict=True)]
                settings = {
                    "mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
                    "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
                }
                peer.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
                assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
                for mode, port in zip(modes, ports, strict=True):
                    common = (mode, version, port, target, echo)
                    expected = exercise(original, *common)
                    for binary in candidates:
                        actual = exercise(binary, *common)
                        assert actual == expected, (binary, version, mode, actual, expected)
        for binary in (original, *candidates):
            for mode in modes:
                check_http3_rejection(binary, mode, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--version", action="append", choices=xhttp["VERSIONS"])
    parser.add_argument("--mode", action="append", choices=xhttp["MODES"])
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    verify(original, candidates, args.version or xhttp["VERSIONS"], args.mode or xhttp["MODES"])


if __name__ == "__main__":
    main()
