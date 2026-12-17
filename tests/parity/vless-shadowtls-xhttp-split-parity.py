#!/usr/bin/env python3
"""Compare independent VLESS XHTTP upload and download ShadowTLS settings on loopback."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import hashlib
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import ssl
import subprocess
import tempfile
from urllib.parse import urlencode

CASES = Path(__file__).resolve().parent
suite = runpy.run_path(str(CASES / "vless-shadowtls-xhttp-parity.py"))
split = runpy.run_path(str(CASES / "vless-restls-xhttp-split-parity.py"))
wire, gun, xhttp = (suite[name] for name in ("wire", "gun", "xhttp"))
LOOPBACK, daemon, free_ports, proxy_client, request, serving = (
    suite[name] for name in ("LOOPBACK", "daemon", "free_ports", "proxy_client", "request", "serving")
)
READ_EVENT = split["http"]["http2"]["read_event"]
PASSWORD = "shadowtls-local-upload"
DOWNLOAD_PASSWORD = "shadowtls-local-download"
DOWN_SNI = "download.fixture.test"


@dataclass(frozen=True)
class Route:
    alpn: str
    version: int = 0
    hint: str = "tls13"
    password: str = PASSWORD
    profile: str = "firefox"
    sni: str = "localhost"
    standard_tls: bool = False


UPLOAD = Route("h2", version=3)
DOWNLOAD = Route("http/1.1", version=3, profile="chrome", sni=DOWN_SNI)
LEGACY = Route("http/1.1", version=2, hint="tls12")
SPLITS = (
    ("inherited", "stream-up", UPLOAD, DOWNLOAD),
    ("inherited-null", "packet-up", LEGACY, Route("h2", version=2, profile="chrome", sni=DOWN_SNI)),
    ("replaced", "packet-up", LEGACY, Route("h2", version=3, password=DOWNLOAD_PASSWORD, sni=DOWN_SNI)),
    ("download-only", "auto", Route("h2"), Route("http/1.1", version=1, hint="tls12", sni=DOWN_SNI)),
    ("cleared", "packet-up", UPLOAD, Route("http/1.1")),
    ("cleared-with-tls", "stream-up", UPLOAD, Route("http/1.1", profile="", standard_tls=True)),
)


def endpoint(stack, route, backend, identity, cover_binary, relay_binary):
    if route.version:
        cover, sessions = stack.enter_context(wire["tls_cover"](cover_binary, identity, route.hint, route.alpn))
        options = ["-shadow-version", str(route.version), "-password", route.password if route.version > 1 else ""]
    elif route.standard_tls:
        cover, sessions = 0, None
        options = ["-cert", str(identity[0]), "-key", str(identity[1])]
    else:
        return backend, None
    port = stack.enter_context(gun["jls"]["jls_relay"](
        relay_binary, backend, cover, route.alpn, READ_EVENT, options=options,
    ))
    return port, sessions


def route_config(stack, route, endpoint, pin):
    port, sessions = endpoint
    alpn = ["http/1.1", "h3"] if route.alpn == "h2" else [route.alpn]
    options = {"server": LOOPBACK, "port": port, "alpn": alpn,
               "tls": bool(route.version or route.standard_tls), "shadow-tls-opts": {}}
    if not options["tls"]:
        return options, None
    options.update({"servername": route.sni, "name-cert-verify": "localhost",
                    "fingerprint": pin, "client-fingerprint": route.profile})
    if route.standard_tls:
        return options, None
    options["shadow-tls-opts"] = {"version": route.version}
    if route.version > 1:
        options["shadow-tls-opts"]["password"] = route.password
    parsed = "none" if route.version == 1 else route.profile
    capture, options["port"] = wire["tls"]["capture_client_hello"](stack, port, parsed)
    capture.standard_order = route.version == 3
    return options, (capture, sessions)


def node(mode, upload, download):
    proxy = suite["proxy"](upload["port"], {}, mode, upload["alpn"]) | upload
    proxy["xhttp-opts"]["download-settings"] = download
    return proxy


def hello(route, probe, *, complete=True):
    capture, sessions = probe
    value, _ = capture.hellos.get(timeout=5)
    extensions = dict(value[-1])
    assert bytes.fromhex(extensions[0]).endswith(route.sni.encode()), extensions[0]
    policy = "both" if route.alpn == "h2" and route.version > 1 else route.alpn
    assert extensions[16] == suite["ALPN"][policy], extensions[16]
    if complete:
        tls = "303" if route.hint == "tls12" else "304"
        assert sessions.get(timeout=5) == f"{tls} {route.alpn}", route
    return (extensions[0], extensions[16]) if route.version == 1 else value


def exercise(binary, name, mode, routes, endpoints, pin, target, echo):
    with ExitStack() as stack:
        proxies, probes = [], {}
        for kind in ("tcp", "udp"):
            upload, up = route_config(stack, routes[0], endpoints[0], pin)
            download, down = route_config(stack, routes[1], endpoints[1], pin)
            if name == "inherited":
                del download["shadow-tls-opts"]
            elif name == "inherited-null":
                download["shadow-tls-opts"] = None
            elif name == "cleared-with-tls":
                download["shadow-tls-opts"] = {"version": 0, "password": ""}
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
                    udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"verified split ShadowTLS UDP")
                observed[kind] = tuple(hello(route, probe) if probe else None
                                       for route, probe in zip(routes, pair, strict=True))
    print(f"{binary}: VLESS XHTTP ShadowTLS {name}/{mode} passed TCP and UDP", flush=True)
    return observed


def check_failure(binary, mode, forbidden, endpoint_port, pin, target, *, quic_route):
    with ExitStack() as stack:
        up, up_probe = route_config(stack, UPLOAD, endpoint_port, pin)
        down, down_probe = route_config(stack, UPLOAD, endpoint_port, pin)
        del down["shadow-tls-opts"]
        bad = up if forbidden == "upload" else down
        if quic_route:
            quic = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            quic.bind((LOOPBACK, 0))
            bad.update({"port": quic.getsockname()[1], "alpn": ["h3"]})
        else:
            bad["fingerprint"] = "00" * 32
        proxy = node(mode, up, down) | {"name": "blocked"}
        with split["client"](stack, binary, [proxy], ()) as (ctl, _):
            query = urlencode({"url": f"http://{LOOPBACK}:{target}/", "timeout": 1500})
            status, _, body = request(ctl, "GET", f"/proxies/blocked/delay?{query}")
            expected = (503, {"message": "An error occurred in the delay test"})
            if (mode, forbidden) == ("packet-up", "upload"):
                expected = (504, {"message": "Timeout"})
            assert (status, body) == expected, (binary, mode, forbidden, quic_route, status, body)
            if forbidden == "upload":
                hello(UPLOAD, down_probe)
            else:
                assert up_probe[0].hellos.empty(), (binary, mode, "upload started before rejected download")
            if quic_route:
                assert not select.select([quic], [], [], 0.1)[0], (binary, mode, forbidden, "attempted a QUIC dial")
            else:
                hello(UPLOAD, up_probe if forbidden == "upload" else down_probe, complete=False)
    reason = "HTTP/3 without sending QUIC packets" if quic_route else "invalid certificate pin"
    print(f"{binary}: ShadowTLS {forbidden}/{mode} rejected {reason} with {status}", flush=True)


def check_configs(binary):
    security = {"shadow-tls-opts": {"version": 3, "password": PASSWORD}}
    base = suite["proxy"](33224, security, "stream-up", ["h2"])
    cases = (
        ({}, ""),
        ({"shadow-tls-opts": None}, ""),
        ({"shadow-tls-opts": {}}, ""),
        ({"shadow-tls-opts": {"version": 0, "password": ""}, "tls": False}, ""),
        ({"shadow-tls-opts": {"version": 1}}, ""),
        ({"shadow-tls-opts": {"version": 1}, "tls": False}, "xhttp download-settings: ShadowTLS requires TLS"),
        ({"shadow-tls-opts": {"version": 4}, "tls": False}, "shadow-tls: unknown protocol version: 4"),
        ({"shadow-tls-opts": {"version": 1}, "restls-opts": {"password": "fixture", "version-hint": "tls13"}},
         "xhttp download-settings security modes are mutually exclusive: ShadowTLS, Restls"),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-split-config-") as home:
        path = Path(home, "config.yaml")
        for changes, error in cases:
            proxy = base | {"xhttp-opts": base["xhttp-opts"] | {"download-settings": changes}}
            path.write_text(json.dumps({"proxies": [proxy]}))
            result = subprocess.run([binary, "-d", home, "-f", path, "-t"],
                                    capture_output=True, text=True, timeout=5)
            assert (result.returncode != 0) == bool(error), (binary, changes, result.stdout, result.stderr)
            assert error in result.stdout + result.stderr, (binary, changes, result.stdout, result.stderr)
    print(f"{binary}: VLESS XHTTP split ShadowTLS passed {len(cases)} config checks", flush=True)


def verify(original, candidates):
    binaries = (original, *candidates)
    for binary in binaries:
        check_configs(binary)
    with ExitStack() as stack:
        cover_binary = xhttp["go_fixture"](stack, "vless-restls-cover")
        relay_binary = xhttp["go_fixture"](stack, "jls-relay")
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        der = ssl.PEM_cert_to_DER_cert(identity[0].read_text())
        pin = hashlib.sha256(der).hexdigest()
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
        relay_args = (backend, identity, cover_binary, relay_binary)
        for name, mode, upload, download in SPLITS:
            with ExitStack() as peers:
                routes = (upload, download)
                ports = tuple(endpoint(peers, route, *relay_args) for route in routes)
                common = (name, mode, routes, ports, pin, target, echo)
                expected = exercise(original, *common)
                for binary in candidates:
                    actual = exercise(binary, *common)
                    assert actual == expected, (binary, name, actual, expected)
        secured = endpoint(stack, UPLOAD, *relay_args)
        for binary in binaries:
            for forbidden in ("upload", "download"):
                check_failure(binary, "stream-up", forbidden, secured, pin, target, quic_route=False)
                for mode in ("stream-up", "packet-up"):
                    check_failure(binary, mode, forbidden, secured, pin, target, quic_route=True)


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
