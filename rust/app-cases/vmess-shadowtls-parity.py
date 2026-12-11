#!/usr/bin/env python3
"""Compare VMess and VLESS ShadowTLS named listeners with pinned mihomo."""

import argparse
from contextlib import ExitStack, suppress
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading


CASES = Path(__file__).resolve().parent
vmess = runpy.run_path(str(CASES / "vmess-inbound-parity.py"))
shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
LOOPBACK, daemon, free_ports, config, request, serving = (
    vmess[name] for name in ("LOOPBACK", "daemon", "free_ports", "config", "request", "serving")
)
mux, udp = vmess["mux"], vmess["udp"]
UUID = "62b27657-9539-4e00-8135-db07f42d2558"
OUTER = "shadowtls-fixture"
CARRIERS = ("TCP", "WebSocket", "HTTPUpgrade", "gRPC")


class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        with suppress(OSError), self.server.context.wrap_socket(self.request, server_side=True) as stream:
            self.server.observed.put((stream.version(), stream.selected_alpn_protocol(),
                                      bool(stream.getpeercert(binary_form=True))))
            while data := stream.recv(4096):
                stream.sendall(data)


def check_configs(binary):
    node = {"name": "Local", "type": "vmess", "server": LOOPBACK, "port": 33224, "alterId": 0,
            "uuid": UUID, "cipher": "aes-128-gcm", "tls": True, "servername": "localhost",
            "shadow-tls-opts": {"version": 2, "password": OUTER}}
    variants = (
        ({}, True), ({"tls": False}, False), ({"network": "mkcp"}, False),
        ({"shadow-tls-opts": {"version": 5}}, False),
        ({"restls-opts": {"password": "fixture", "version-hint": "tls13"}}, False),
        ({"jls-opts": {"username": "outer", "password": "fixture"}}, False),
        ({"tls": False, "shadow-tls-opts": {}}, True),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-shadowtls-config-") as home:
        path = Path(home, "config.yaml")
        for overrides, valid in variants:
            path.write_text(json.dumps({"proxies": [node | overrides]}))
            result = subprocess.run([binary, "-d", home, "-f", str(path), "-t"],
                                    capture_output=True, timeout=5, text=True)
            assert (result.returncode == 0) == valid, (binary, overrides, result.stdout, result.stderr)
    print(f"{binary}: {len(variants)} VMess ShadowTLS config cases passed", flush=True)


def exercise(client, server, covers, client_identity, tcp, origin, protocol="vmess"):
    cases = [(version, carrier, "modern" if version == 3 else "legacy")
             for version in (1, 2, 3) for carrier in CARRIERS]
    cases += [(1, "MutualFile", "mutual"), (1, "MutualPEM", "mutual"), (2, "Modern", "v2-modern")]
    ctl, mixed, client_ctl, client_mixed, conflict, *ports = free_ports(5 + len(cases))
    upstreams = {name: {"dest": f"{LOOPBACK}:{cover.server_address[1]}", "proxy": "Cover"}
                 for name, cover in covers.items()}
    cert, key = covers["legacy"].identity
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    client_cert, client_key = client_identity
    listeners, proxies = [], []
    for (version, carrier, cover), port in zip(cases, ports, strict=True):
        name = f"V{version}-{carrier}"
        layer = {"enable": True, "version": version, "handshake": upstreams["legacy"]}
        if version == 2:
            layer["password"] = OUTER
        if version == 3:
            layer.update({"strict-mode": True, "users": [{"name": "outside", "password": OUTER}]})
        if cover == "mutual":
            layer["handshake"] = upstreams["mutual"]
        hostname = "localhost"
        if cover in ("modern", "v2-modern"):
            hostname = "mapped.test"
            layer["handshake-for-server-name"] = {hostname: upstreams[cover]}
        user = {"username": "inside", "uuid": UUID}
        if protocol == "vmess":
            user["alterId"] = 1
        listeners.append({"type": protocol, "name": name, "listen": LOOPBACK, "port": port,
                          "shadow-tls": layer, "users": [user]})
        options = {"version": version}
        if version != 1:
            options["password"] = OUTER
        if name == "V2-TCP":
            del options["version"]
        node = {"type": protocol, "name": name, "server": LOOPBACK, "port": port, "uuid": UUID,
                "tls": True, "servername": hostname, "udp": True, "shadow-tls-opts": options,
                "fingerprint": pin, "name-cert-verify": "localhost"}
        if protocol == "vmess":
            node.update({"cipher": "aes-128-gcm", "alterId": int(carrier in ("TCP", "HTTPUpgrade"))})
        else:
            node["packet-encoding"] = "packetaddr" if carrier == "WebSocket" else "xudp"
        if carrier in ("WebSocket", "HTTPUpgrade"):
            listeners[-1]["ws-path"] = "/bridge/"
            node["network"] = "ws"
            node["ws-opts"] = {"path": "/bridge/session", "v2ray-http-upgrade": carrier == "HTTPUpgrade",
                               "max-early-data": 8, "early-data-header-name": "Sec-WebSocket-Protocol"}
            if carrier == "WebSocket":
                del node["servername"]
                node["ws-opts"]["headers"] = {"Host": hostname}
        elif carrier == "gRPC":
            listeners[-1]["grpc-service-name"] = "Bridge"
            node["network"] = "grpc"
            node["grpc-opts"] = {"grpc-service-name": "Bridge"}
        elif carrier == "MutualFile":
            node.update({"certificate": "client.pem", "private-key": "client.key"})
        elif carrier == "MutualPEM":
            node.update({"certificate": client_cert.read_text(), "private-key": client_key.read_text()})
        proxies.append(node)

    listeners.append(listeners[0] | {"name": "Conflict", "port": conflict,
                                     "certificate": "server.pem", "private-key": "server.key"})
    v3 = next(proxy for proxy in proxies if proxy["name"] == "V3-TCP")
    proxies.extend((v3 | {"name": "WrongInner", "uuid": "80d8bcff-54a2-489b-9e34-485868b82756"},
                    v3 | {"name": "WrongOuter", "shadow-tls-opts": {"version": 3, "password": "wrong"}}))
    relay = config(mixed, listeners=listeners, proxies=[{"name": "Cover", "type": "direct"}],
                   rules=["IN-USER,inside,DIRECT", "MATCH,REJECT"])
    outgoing = config(client_mixed, proxies=proxies, rules=["MATCH,Route"], **{
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in proxies]}],
    })
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    client_files = {"client.pem": client_cert.read_bytes(), "client.key": client_key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-shadowtls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, relay, ctl, mixed, files, env=env),
              daemon(client, outgoing, client_ctl, client_mixed, client_files, env=env)):
            for version, carrier, cover in cases:
                name = f"V{version}-{carrier}"
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                with mux["grpc"]["tunnel"](client_mixed, tcp, b"TCP over ShadowTLS"), ExitStack() as clients:
                    channel = udp["start_client"](clients, seconds=5)
                    udp["exchange"](channel, client_mixed, udp["target"](LOOPBACK, origin), b"ShadowTLS UDP")
                    vmess["inspect"](ctl, "tcp", name, "inside", tcp, protocol.capitalize())
                    vmess["inspect"](ctl, "udp", name, "inside", origin, protocol.capitalize())
                assert request(ctl, "DELETE", "/connections")[0] == 204
                tls = "TLSv1.3" if cover in ("modern", "v2-modern") else "TLSv1.2"
                for _ in range(1 if carrier == "gRPC" else 2):
                    observed = covers[cover].observed.get(timeout=5)
                    assert observed[0] == tls and observed[2] == (cover == "mutual"), observed
                    expected_alpn = {"TCP": "h2", "WebSocket": "http/1.1",
                                     "HTTPUpgrade": "http/1.1", "gRPC": "h2"}.get(carrier)
                    if expected_alpn is not None:
                        assert observed[1] == expected_alpn, (name, observed)
                print(f"{client} -> {server}: {name} TCP and UDP passed", flush=True)

            for name in ("WrongInner", "WrongOuter"):
                covers["modern"].client_hello.clear()
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                vmess["brutal"]["failed_tunnel"](client_mixed, tcp)
                assert covers["modern"].client_hello.wait(3), name
                if name == "WrongInner":
                    assert covers["modern"].observed.get(timeout=5)[0] == "TLSv1.3"
            with suppress(queue.Empty):
                while True:
                    covers["modern"].observed.get_nowait()
            assert not vmess["flows"](ctl)
            shadow["trojan"]["tunnel"]["closed"](conflict)
            print(f"{client} -> {server}: credential and listener conflicts passed", flush=True)

            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, v3["port"]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="mapped.test") as stream):
                stream.sendall(b"plain TLS")
                assert shadow["read"](stream, 9) == b"plain TLS"
            assert covers["modern"].observed.get(timeout=5)[0] == "TLSv1.3"
            print(f"{server}: SNI-selected ordinary TLS fallback passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("vmess", "vless"), default="vmess")
    parser.add_argument("--inbound-only", action="store_true", help="use only the pinned outbound")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    if args.protocol == "vmess":
        for binary in (args.original, args.build, args.front_door):
            if binary:
                check_configs(str(Path(binary).resolve()))
    with ExitStack() as stack:
        mtls = shadow["trojan"]["mtls"]
        identity = stack.enter_context(mtls["provider"]["loopback_certificate"]("localhost"))
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vmess-shadowtls-ca-")))
        ca, client_identity, _ = mtls["credentials"](home)
        covers = {}
        for name in ("legacy", "modern", "v2-modern", "mutual"):
            cover = shadow["handshake_server"](stack, identity, ca if name == "mutual" else None, handler=Cover)
            tls = ssl.TLSVersion.TLSv1_3 if name in ("modern", "v2-modern") else ssl.TLSVersion.TLSv1_2
            cover.context.minimum_version = cover.context.maximum_version = tls
            if tls == ssl.TLSVersion.TLSv1_3:
                cover.context.num_tickets = 0 if name == "v2-modern" else 1
            cover.observed = queue.Queue()
            cover.client_hello = threading.Event()
            cover.context.set_servername_callback(lambda *_args, event=cover.client_hello: event.set())
            covers[name] = cover
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        origin = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        case = covers, client_identity, tcp, origin, args.protocol
        exercise(original, original, *case)
        for binary in (args.build, args.front_door):
            if binary:
                native = str(Path(binary).resolve())
                exercise(original, native, *case)
                if not args.inbound_only:
                    exercise(native, original, *case)
        if args.build and not args.inbound_only:
            native = str(Path(args.build).resolve())
            exercise(native, native, *case)


if __name__ == "__main__":
    main()
