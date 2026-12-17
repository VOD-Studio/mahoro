#!/usr/bin/env python3
"""Compare VLESS XHTTP upload and download Restls routes independently."""

import argparse
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import tempfile
from urllib.parse import urlencode

CASES = Path(__file__).resolve().parent
xhttp = runpy.run_path(str(CASES / "vless-restls-xhttp-parity.py"))
http = runpy.run_path(str(CASES / "vless-restls-http-parity.py"))
wire = xhttp["wire"]
LOOPBACK, UUID, daemon, free_ports, proxy_client, request, serving = (
    wire[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "proxy_client", "request", "serving")
)
PATH, HOST = xhttp["PATH"], xhttp["HOST"]


@dataclass(frozen=True)
class Route:
    alpn: str
    hint: str | None = None
    profile: str = ""
    password: str = wire["OUTER"]
    sni: str = "localhost"
    pin: bool = True


INHERITED_UPLOAD = Route("h2", "tls12", "firefox")
INHERITED_DOWNLOAD = Route("http/1.1", "tls12", "firefox", sni="download.fixture")
SPLITS = (
    ("inherited", "stream-up", INHERITED_UPLOAD, INHERITED_DOWNLOAD),
    ("inherited-null", "packet-up", INHERITED_UPLOAD, INHERITED_DOWNLOAD),
    ("replaced", "packet-up", Route("http/1.1", "tls13"),
     Route("h2", "tls12", "safari", "download-only-secret", "download.fixture", False)),
    ("download-only", "stream-up", Route("h2"),
     Route("http/1.1", "tls13", "firefox", "download-only-secret", "download.fixture")),
    ("cleared", "packet-up", Route("http/1.1", "tls12", "firefox"), Route("h2")),
)


@contextmanager
def endpoint(route, backend, identity, cover_binary, relay_binary):
    with ExitStack() as stack:
        port, sessions = backend, None
        if route.hint is not None:
            cover, sessions = stack.enter_context(wire["tls_cover"](cover_binary, identity, route.hint, route.alpn))
            port = stack.enter_context(http["restls_peer"](relay_binary, cover, backend, password=route.password))
        yield port, sessions


def route_config(stack, route, endpoint, certificate):
    port, sessions = endpoint
    options = {"server": LOOPBACK, "port": port, "alpn": [route.alpn], "tls": route.hint is not None}
    if route.hint is None:
        return options | {"restls-opts": {}}, None
    profile = wire["gun"]["RESTLS_PROFILE"].get(route.profile, "chrome_psk_shuffle")
    capture, options["port"] = wire["tls"]["capture_client_hello"](stack, port, profile)
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate.read_text())).hexdigest()
    options.update({
        "servername": route.sni, "name-cert-verify": "localhost", "client-fingerprint": route.profile,
        "fingerprint": fingerprint if route.pin else "",
        "restls-opts": {"version-hint": route.hint, "password": route.password,
                        "restls-script": wire["HTTP_SCRIPT"]},
    })
    return options, (capture, sessions)


def proxy_config(name, mode, upload, download):
    if name.startswith("inherited"):
        download = download | {"client-fingerprint": "safari"}
        del download["restls-opts"]
        if name == "inherited-null":
            download["restls-opts"] = None
    return upload | {
        "name": name, "type": "vless", "uuid": UUID, "udp": True, "network": "xhttp",
        "packet-encoding": "packetaddr" if name == "replaced" else "xudp",
        "xhttp-opts": {"path": PATH, "host": HOST, "mode": mode, "download-settings": download},
    }


def hello(route, route_probe):
    if route_probe is None:
        return None
    capture, sessions = route_probe
    value, _ = capture.hellos.get(timeout=5)
    extensions = dict(value[-1])
    assert bytes.fromhex(extensions[0]).endswith(route.sni.encode()), (route, extensions[0])
    assert extensions[16] == "000c02683208687474702f312e31", (route, extensions[16])
    expected_tls = "303" if route.hint == "tls12" else "304"
    assert sessions.get(timeout=5) == f"{expected_tls} {route.alpn}", route
    return value


@contextmanager
def client(stack, binary, nodes, identities):
    ctl, mixed = free_ports(2)
    home = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-restls-xhttp-split-"))
    fallback = Path(home, "fallback.log")
    settings = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "proxies": nodes, "rules": ["MATCH,Route"],
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]}],
        "tls": {"custom-certifactes": [cert.read_text() for cert, _ in identities]},
    }
    stack.enter_context(daemon(binary, json.dumps(settings), ctl, mixed, home=home,
                               env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
    assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
    yield ctl, mixed
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def exercise(binary, name, mode, routes, endpoints, identities, target, echo):
    with ExitStack() as stack:
        nodes, probes = [], {}
        for kind in ("tcp", "udp"):
            up, up_probe = route_config(stack, routes[0], endpoints[0], identities[0][0])
            down, down_probe = route_config(stack, routes[1], endpoints[1], identities[1][0])
            nodes.append(proxy_config(name, mode, up, down) | {"name": kind})
            probes[kind] = (up_probe, down_probe)
        with client(stack, binary, nodes, identities) as (ctl, mixed):
            results = {}
            for kind, pair in probes.items():
                assert request(ctl, "PUT", "/proxies/Route", {"name": kind})[0] == 204
                if kind == "tcp":
                    with proxy_client(mixed, target, "socks5") as stream:
                        stream.sendall(wire["MESSAGE"])
                        assert wire["tls"]["mux"]["read"](stream, len(wire["MESSAGE"])) == wire["MESSAGE"]
                else:
                    udp = wire["udp"]
                    sock = udp["start_client"](stack, seconds=5)
                    udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"verified XHTTP split UDP")
                results[kind] = tuple(hello(route, probe) for route, probe in zip(routes, pair, strict=True))
    print(f"{binary}: {name} split passed TCP and UDP", flush=True)
    return results


def exercise_http3(binary, forbidden, ordinary, peer, identities, target, *, health=True):
    with ExitStack() as stack:
        quic = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        quic.bind((LOOPBACK, 0))
        secured, probe = route_config(stack, ordinary, peer, identities[0][0])
        h3 = secured | {"port": quic.getsockname()[1], "alpn": ["h3"]}
        upload, download = (h3, secured) if forbidden == "upload" else (secured, h3)
        node = proxy_config("h3", "stream-up", upload, download)
        with client(stack, binary, [node], identities) as (ctl, mixed):
            if health:
                query = urlencode({"url": f"http://{LOOPBACK}:{target}/", "timeout": 1500})
                status, _, body = request(ctl, "GET", f"/proxies/h3/delay?{query}")
                assert (status, body) == (503, {"message": "An error occurred in the delay test"}), (binary, forbidden, status, body)
            else:
                with proxy_client(mixed, target, "socks5") as stream:
                    try:
                        stream.sendall(wire["MESSAGE"] * 24)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    wire["gun"]["require_closed"](stream)
            if forbidden == "upload":
                hello(ordinary, probe)
            else:
                assert probe[0].hellos.empty(), (binary, "upload started before rejected download")
            assert not select.select([quic], [], [], 0.1)[0], (binary, forbidden, "attempted a QUIC dial")
    checked = "delay returned 503" if health else "SOCKS writer closed"
    print(f"{binary}: HTTP/3 {forbidden} with Restls blocked, {checked}", flush=True)


def verify(original, candidates):
    with ExitStack() as stack:
        cover = xhttp["go_fixture"](stack, "vless-restls-cover")
        relay = xhttp["go_fixture"](stack, "vless-restls-relay")
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identities = tuple(stack.enter_context(certificate("localhost")) for _ in range(2))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        ctl, mixed, backend = free_ports(3)
        listener = {
            "name": "vless", "type": "vless", "listen": LOOPBACK, "port": backend, "allow-insecure": True,
            "users": [{"username": "verified-vless", "uuid": UUID}],
            "xhttp-config": {"path": PATH, "host": HOST, "mode": "auto"},
        }
        settings = {
            "mixed-port": mixed, "listeners": [listener], "log-level": "warning",
            "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
        }
        stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
        for name, mode, upload, download in SPLITS:
            routes = (upload, download)
            with ExitStack() as peers:
                endpoints = tuple(peers.enter_context(endpoint(route, backend, identity, cover, relay))
                                  for route, identity in zip(routes, identities, strict=True))
                args = (name, mode, routes, endpoints, identities, target, echo)
                expected = exercise(original, *args)
                for binary in candidates:
                    assert exercise(binary, *args) == expected, (binary, name, "split ClientHello mismatch")
        ordinary = Route("h2", "tls13")
        with endpoint(ordinary, backend, identities[0], cover, relay) as peer:
            for forbidden in ("upload", "download"):
                args = (forbidden, ordinary, peer, identities, target)
                for binary in (original, *candidates):
                    exercise_http3(binary, *args)
                    if forbidden == "upload":
                        exercise_http3(binary, *args, health=False)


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
