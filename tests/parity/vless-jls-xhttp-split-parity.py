#!/usr/bin/env python3
"""Compare independent VLESS XHTTP upload and download JLS settings on loopback."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import subprocess
import tempfile
from urllib.parse import urlencode

CASES = Path(__file__).resolve().parent
suite = runpy.run_path(str(CASES / "vless-jls-xhttp-parity.py"))
split = runpy.run_path(str(CASES / "vless-restls-xhttp-split-parity.py"))
wire, jls, xhttp = (suite[name] for name in ("wire", "jls", "xhttp"))
LOOPBACK, daemon, free_ports, proxy_client, request, serving = (
    suite[name] for name in ("LOOPBACK", "daemon", "free_ports", "proxy_client", "request", "serving")
)
OUTER = jls["OUTER"]
DOWN = {"username": "download-user", "password": "download-only-local-password"}
CLEARED = {"username": "", "password": ""}
READ_EVENT = split["http"]["http2"]["read_event"]


@dataclass(frozen=True)
class Route:
    alpn: str
    credentials: dict | None = None
    profile: str = ""
    sni: str = "localhost"
    standard_tls: bool = False


UPLOAD = Route("h2", OUTER, "firefox")
INHERITED = Route("http/1.1", OUTER, "chrome", "download.fixture.test")
REPLACED = Route("h2", DOWN, "chrome", "download.fixture.test")
SPLITS = (
    ("inherited", "stream-up", UPLOAD, INHERITED),
    ("inherited-null", "packet-up", UPLOAD, INHERITED),
    ("replaced", "packet-up", Route("http/1.1", OUTER, "firefox"), REPLACED),
    ("download-only", "auto", Route("h2"), REPLACED),
    ("cleared", "packet-up", UPLOAD, Route("http/1.1")),
    ("cleared-with-tls", "stream-up", UPLOAD, Route("http/1.1", standard_tls=True)),
)


def endpoint(stack, route, backend, cover, executable, identity):
    if route.credentials:
        options = ["-username", route.credentials["username"], "-password", route.credentials["password"],
                   "-sni", route.sni]
    elif route.standard_tls:
        cert, key = identity
        options = ["-cert", str(cert), "-key", str(key)]
    else:
        return backend
    return stack.enter_context(jls["jls_relay"](
        executable, backend, cover, route.alpn, READ_EVENT, options=options,
    ))


def route_config(stack, route, port, cert):
    # A mixed list selects HTTP/2 and exercises the forced h2 offer on each route.
    alpn = ["http/1.1", "h3"] if route.alpn == "h2" else [route.alpn]
    options = {
        "server": LOOPBACK, "port": port, "alpn": alpn, "tls": bool(route.credentials or route.standard_tls),
        "servername": route.sni, "client-fingerprint": route.profile, "jls-opts": route.credentials or CLEARED,
    }
    if route.standard_tls:
        der = ssl.PEM_cert_to_DER_cert(cert.read_text())
        options["fingerprint"] = hashlib.sha256(der).hexdigest()
    capture = None
    if route.credentials:
        capture, options["port"] = wire["tls"]["capture_client_hello"](stack, port, route.profile)
    return options, capture


def node(mode, upload, download):
    proxy = suite["node"](upload["port"], mode, upload["alpn"]) | upload
    proxy["xhttp-opts"]["download-settings"] = download
    return proxy


def hello(route, probe):
    value, _ = probe.hellos.get(timeout=5)
    extensions = dict(value[-1])
    assert bytes.fromhex(extensions[0]).endswith(route.sni.encode()), extensions[0]
    assert extensions[16] == jls["ALPN_WIRE"]["gRPC" if route.alpn == "h2" else "WebSocket"], extensions
    return value


def exercise(binary, name, mode, routes, endpoints, cert, target, echo):
    with ExitStack() as stack:
        proxies, probes = [], {}
        for kind in ("tcp", "udp"):
            upload, up = route_config(stack, routes[0], endpoints[0], cert)
            download, down = route_config(stack, routes[1], endpoints[1], cert)
            if name == "inherited":
                del download["jls-opts"]
            elif name == "inherited-null":
                download["jls-opts"] = None
            proxies.append(node(mode, upload, download) | {"name": kind})
            probes[kind] = (up, down)
        with split["client"](stack, binary, proxies, ()) as (ctl, mixed):
            observed = {}
            for kind, pair in probes.items():
                assert request(ctl, "PUT", "/proxies/Route", {"name": kind})[0] == 204
                if kind == "tcp":
                    with proxy_client(mixed, target, "socks5") as stream:
                        stream.sendall(wire["MESSAGE"])
                        assert wire["tls"]["mux"]["read"](stream, len(wire["MESSAGE"])) == wire["MESSAGE"]
                else:
                    udp = wire["udp"]
                    sock = udp["start_client"](stack, seconds=5)
                    udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"verified split JLS UDP")
                observed[kind] = tuple(hello(route, probe) if probe else None
                                       for route, probe in zip(routes, pair, strict=True))
    print(f"{binary}: VLESS XHTTP JLS {name}/{mode} passed TCP and UDP", flush=True)
    return observed


def exercise_http3(binary, mode, forbidden, endpoint_port, cert, target):
    with ExitStack() as stack:
        quic = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        quic.bind((LOOPBACK, 0))
        secured, probe = route_config(stack, UPLOAD, endpoint_port, cert)
        h3 = secured | {"port": quic.getsockname()[1], "alpn": ["h3"]}
        up, down = (h3, secured) if forbidden == "upload" else (secured, h3)
        proxy = node(mode, up, down.copy()) | {"name": "h3"}
        del proxy["xhttp-opts"]["download-settings"]["jls-opts"]
        with split["client"](stack, binary, [proxy], ()) as (ctl, _):
            query = urlencode({"url": f"http://{LOOPBACK}:{target}/", "timeout": 1500})
            status, _, body = request(ctl, "GET", f"/proxies/h3/delay?{query}")
            # Packet-up can accept the write before its asynchronous upload dial fails.
            expected = (504, {"message": "Timeout"}) if (mode, forbidden) == ("packet-up", "upload") else (
                503, {"message": "An error occurred in the delay test"},
            )
            assert (status, body) == expected, (binary, mode, forbidden, status, body)
            if forbidden == "upload":
                hello(UPLOAD, probe)
            else:
                assert probe.hellos.empty(), (binary, mode, "upload started before rejected download")
            assert not select.select([quic], [], [], 0.1)[0], (binary, mode, forbidden, "attempted a QUIC dial")
    print(f"{binary}: JLS HTTP/3 {forbidden}/{mode} returned {status} without sending QUIC packets", flush=True)


def check_configs(binary):
    base = suite["node"](33224, "stream-up", ["h2"], "firefox")
    prefix = "'xhttp-opts.download-settings.jls-opts' has unset fields: "
    cases = (
        ({}, ""),
        ({"jls-opts": None}, ""),
        ({"jls-opts": {}}, prefix + "password, username"),
        ({"jls-opts": {"username": "fixture"}}, prefix + "password"),
        ({"jls-opts": {"username": "fixture", "password": ""}}, "jls: password is required"),
        ({"tls": False}, "xhttp download-settings: JLS requires TLS"),
        ({"tls": False, "jls-opts": CLEARED}, ""),
        ({"jls-opts": CLEARED}, ""),
        ({"restls-opts": {"password": "fixture", "version-hint": "tls13"}},
         "xhttp download-settings security modes are mutually exclusive: Restls, JLS"),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-jls-split-config-") as home:
        path = Path(home, "config.yaml")
        for changes, error in cases:
            proxy = base | {"xhttp-opts": base["xhttp-opts"] | {"download-settings": changes}}
            path.write_text(json.dumps({"proxies": [proxy]}))
            result = subprocess.run([binary, "-d", home, "-f", path, "-t"],
                                    capture_output=True, text=True, timeout=5)
            assert (result.returncode != 0) == bool(error), (binary, changes, result.stdout, result.stderr)
            assert error in result.stdout + result.stderr, (binary, changes, result.stdout, result.stderr)
    print(f"{binary}: VLESS XHTTP split JLS passed {len(cases)} config checks", flush=True)


def verify(original, candidates):
    binaries = (original, *candidates)
    for binary in binaries:
        check_configs(binary)
    with ExitStack() as stack:
        cover_binary = xhttp["go_fixture"](stack, "vless-restls-cover")
        relay_binary = xhttp["go_fixture"](stack, "jls-relay")
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        cover, _ = stack.enter_context(wire["tls_cover"](cover_binary, identity, "tls13", "h2"))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        ctl, mixed, backend = free_ports(3)
        listener = {
            "name": "vless", "type": "vless", "listen": LOOPBACK, "port": backend, "allow-insecure": True,
            "users": [{"username": "verified-vless", "uuid": suite["UUID"]}],
            "xhttp-config": {"path": suite["PATH"], "host": suite["HOST"], "mode": "auto"},
        }
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
            "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
        }
        stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
        for name, mode, upload, download in SPLITS:
            with ExitStack() as peers:
                routes = (upload, download)
                ports = tuple(endpoint(peers, route, backend, cover, relay_binary, identity) for route in routes)
                common = (name, mode, routes, ports, identity[0], target, echo)
                expected = exercise(original, *common)
                for binary in candidates:
                    actual = exercise(binary, *common)
                    assert actual == expected, (binary, name, actual, expected)
        secured = endpoint(stack, UPLOAD, backend, cover, relay_binary, identity)
        for binary in binaries:
            for mode in ("stream-up", "packet-up"):
                for forbidden in ("upload", "download"):
                    exercise_http3(binary, mode, forbidden, secured, identity[0], target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    verify(original, candidates)


if __name__ == "__main__":
    main()
