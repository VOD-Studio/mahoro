#!/usr/bin/env python3
"""Compare VLESS XHTTP ShadowTLS versions, ALPN and authenticated traffic on loopback."""

import argparse
from contextlib import ExitStack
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
wire, gun = xhttp["wire"], xhttp["wire"]["gun"]
LOOPBACK, UUID, daemon, free_ports, proxy_client, request, serving = (
    wire[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "proxy_client", "request", "serving")
)
PATH = "/shadowtls-xhttp"
HOST = "xhttp.fixture"
SNI = "cover.fixture.test"
VARIANTS = ((1, "tls12"), (2, "tls12"), (2, "tls13"), (3, "tls13"))
ALPN = {"h2": "0003026832", "http/1.1": "000908687474702f312e31", "both": "000c02683208687474702f312e31"}


def proxy(port, shadow, mode, alpn):
    result = {
        "name": "default", "type": "vless", "uuid": UUID, "server": LOOPBACK, "port": port,
        "udp": True, "network": "xhttp", "tls": True, "servername": "localhost",
        "packet-encoding": "packetaddr" if alpn == ["http/1.1"] else "xudp",
        "xhttp-opts": {"host": HOST, "path": PATH, "mode": mode}, **shadow,
    }
    if alpn:
        result["alpn"] = alpn
    return result


def exercise(binary, version, hint, mode, alpn, server_port, shadow, cover, cert, target, echo):
    ctl, mixed = free_ports(2)
    profiles = ("", "chrome") if version == 1 else ("", "chrome", "firefox")
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-xhttp-")))
        fallback = home / "fallback.log"
        certificate = cert.read_text()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest()
        nodes, probes = [], {}
        for profile in profiles:
            configured_alpn = ["http/1.1", "h3"] if profile else []
            if alpn == "http/1.1":
                configured_alpn = [alpn]
            node = proxy(server_port, shadow, mode, configured_alpn)
            if profile:
                node.update({"name": profile, "client-fingerprint": profile, "servername": SNI,
                             "name-cert-verify": "localhost", "fingerprint": pin})
            else:
                del node["servername"]
                node["server"] = "localhost"
            if profile or version == 1:
                parsed = "none" if version == 1 else profile
                capture, node["port"] = wire["tls"]["capture_client_hello"](stack, server_port, parsed)
                capture.standard_order = version == 3
                probes[node["name"]] = capture
            nodes.append(node)
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
            "rules": ["MATCH,Route"], "tls": {"custom-certifactes": [certificate]},
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]}],
        }
        stack.enter_context(daemon(binary, json.dumps(settings), ctl, mixed, home=home,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
        observed = {}
        for node in nodes:
            name = node["name"]
            assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            with proxy_client(mixed, target, "socks5") as stream:
                stream.sendall(wire["MESSAGE"])
                assert wire["tls"]["mux"]["read"](stream, len(wire["MESSAGE"])) == wire["MESSAGE"]
            with ExitStack() as association:
                udp = wire["udp"]
                sock = udp["start_client"](association, seconds=5)
                udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"verified ShadowTLS XHTTP UDP")
            assert cover.get(timeout=5) == f"{'303' if hint == 'tls12' else '304'} {alpn}"
            if name in probes:
                value, _ = probes[name].hellos.get(timeout=5)
                extensions = dict(value[-1])
                expected_sni = SNI if name != "default" else "localhost"
                assert bytes.fromhex(extensions[0]).endswith(expected_sni.encode()), extensions[0]
                policy = "both" if alpn == "h2" and version > 1 else alpn
                assert extensions[16] == ALPN[policy], (binary, version, alpn, name, extensions[16])
                observed[name] = (extensions[0], extensions[16]) if version == 1 else value
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: ShadowTLS v{version}/{hint}/{alpn}/{mode} passed TCP/UDP for {len(nodes)} profiles "
          f"and checked {len(observed)} ClientHellos", flush=True)
    return observed


def check_http3(binary, version, mode, target):
    ctl, mixed = free_ports(2)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quic, \
            tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-xhttp-h3-") as directory:
        quic.bind((LOOPBACK, 0))
        home = Path(directory)
        fallback = home / "fallback.log"
        _, shadow = gun["layers"](f"shadow{version}", 0)
        node = proxy(quic.getsockname()[1], shadow, mode, ["h3"]) | {"name": "h3"}
        settings = {"mixed-port": mixed, "mode": "rule", "proxies": [node], "rules": ["MATCH,h3"]}
        with daemon(binary, json.dumps(settings), ctl, mixed, home=home,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
            query = urlencode({"url": f"http://{LOOPBACK}:{target}/", "timeout": 1500})
            status, _, body = request(ctl, "GET", f"/proxies/h3/delay?{query}")
            assert (status, body) == (503, {"message": "An error occurred in the delay test"}), (
                binary, version, mode, status, body,
            )
            assert not select.select([quic], [], [], 0.1)[0], (binary, version, mode, "attempted a QUIC dial")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: ShadowTLS v{version}/HTTP3/{mode} returned 503 without sending QUIC packets", flush=True)


def verify(original, candidates, variants, carriers, modes):
    with ExitStack() as stack:
        executable = xhttp["go_fixture"](stack, "vless-restls-cover")
        certificate = gun["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), gun["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        for version, hint in variants:
            for alpn in carriers:
                with ExitStack() as peer:
                    cover, sessions = peer.enter_context(wire["tls_cover"](executable, identity, hint, alpn))
                    inbound, outbound = gun["layers"](f"shadow{version}", cover)
                    handshake = {"dest": f"{LOOPBACK}:{cover}", "proxy": "DIRECT"}
                    inbound["shadow-tls"]["handshake"] = handshake
                    inbound["shadow-tls"]["handshake-for-server-name"] = {SNI: handshake}
                    ctl, mixed, *ports = free_ports(2 + len(modes))
                    listeners = [{
                        "name": mode, "type": "vless", "listen": LOOPBACK, "port": port,
                        "users": [{"username": "verified-vless", "uuid": UUID}],
                        "xhttp-config": {"host": HOST, "path": PATH, "mode": mode}, **inbound,
                    } for mode, port in zip(modes, ports, strict=True)]
                    settings = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
                                "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"]}
                    peer.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
                    assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
                    for mode, port in zip(modes, ports, strict=True):
                        common = (version, hint, mode, alpn, port, outbound, sessions, identity[0], target, echo)
                        expected = exercise(original, *common)
                        for binary in candidates:
                            actual = exercise(binary, *common)
                            assert actual == expected, (binary, version, hint, alpn, mode, actual, expected)
        for binary in (original, *candidates):
            for version in sorted({version for version, _ in variants}):
                for mode in modes:
                    check_http3(binary, version, mode, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--version", action="append", type=int, choices=(1, 2, 3))
    parser.add_argument("--carrier", action="append", choices=xhttp["VERSIONS"])
    parser.add_argument("--mode", action="append", choices=xhttp["MODES"])
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    variants = tuple((version, hint) for version, hint in VARIANTS if not args.version or version in args.version)
    verify(original, candidates, variants, args.carrier or xhttp["VERSIONS"], args.mode or xhttp["MODES"])


if __name__ == "__main__":
    main()
