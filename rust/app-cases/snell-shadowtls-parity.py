#!/usr/bin/env python3
"""Compare Snell over ShadowTLS in both directions with live mihomo."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import tempfile


CASES = Path(__file__).resolve().parent
tcp = runpy.run_path(str(CASES / "snell-tcp-parity.py"))
reuse = runpy.run_path(str(CASES / "snell-reuse-parity.py"))
udp = runpy.run_path(str(CASES / "socks-udp-parity.py"))
shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v2-parity.py"))
daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    tcp[key] for key in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "snapshot")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
PSK = "snell-shadowtls-fixture"
PASSWORD = "outer-credential"


def verify(client, server, covers, client_identity, tcp_port, udp_port):
    cases = [
        ("V1-Snell3", 1, 3, "", False),
        ("V2-Snell4", 2, 4, "", False),
        ("V2-Snell6", 2, 6, "unshaped", True),
        ("V3-Snell5", 3, 5, "", False),
        ("V3-Snell6", 3, 6, "unsafe-raw", True),
    ]
    ctl, mixed, client_ctl, client_mixed, *ports = free_ports(4 + len(cases))
    upstreams = [
        {"dest": f"{LOOPBACK}:{cover.server_address[1]}", "proxy": "Cover"}
        for cover in covers
    ]
    legacy, modern, mutual = upstreams
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(covers[1].identity[0].read_text())).hexdigest()
    client_cert, client_key = client_identity
    credentials = {"client.pem": client_cert.read_bytes(), "client.key": client_key.read_bytes()}
    listeners, proxies = [], []
    for (name, outer, snell, mode, tls13), port in zip(cases, ports, strict=True):
        password = PASSWORD if outer != 3 or tls13 else "another-credential"
        obfs = {"mode": "shadow-tls", "host": "localhost", "password": password,
                "skip-cert-verify": True}
        if name != "V2-Snell4":
            obfs["version"] = outer
        layer = {"enable": True, "version": outer, "password": PASSWORD, "handshake": legacy}
        if outer == 1:
            layer["handshake"] = mutual
            obfs.update({"certificate": "client.pem", "private-key": "client.key"})
        if name == "V2-Snell6":
            obfs.update({"host": "cover.test", "name-cert-verify": "localhost",
                         "skip-cert-verify": False, "fingerprint": pin, "alpn": ["http/1.1"]})
        if tls13:
            layer["handshake-for-server-name"] = {obfs["host"]: modern}
        if outer == 3:
            layer["strict-mode"] = tls13
            layer["users"] = [
                {"name": "alice", "password": PASSWORD},
                {"name": "bob", "password": "another-credential"},
            ]
        options = {"type": "snell", "name": name, "port": port, "psk": PSK,
                   "udp": True, "version": snell}
        if mode:
            options["mode"] = mode
        listener = options | {"listen": LOOPBACK, "shadow-tls": layer}
        if outer < 3:
            listener["proxy"] = "Unauthenticated"
        listeners.append(listener)
        proxies.append(options | {"server": LOOPBACK, "obfs-opts": obfs,
                                  "reuse": name == "V2-Snell4"})

    names = [case[0] for case in cases]
    relay_config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
proxies: [{{name: Cover, type: direct}}, {{name: Alice, type: direct}}, {{name: Bob, type: direct}}, {{name: Unauthenticated, type: direct}}]
rules: ['IN-USER,alice,Alice', 'IN-USER,bob,Bob', 'MATCH,REJECT']
listeners: {json.dumps(listeners)}
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]
rules: ['MATCH,Choose']
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-snell-shadowtls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, relay_config, ctl, mixed, env=env),
              daemon(client, client_config, client_ctl, client_mixed, credentials, env=env)):
            for name, outer, _, _, tls13 in cases:
                user = ("alice" if tls13 else "bob") if outer == 3 else ""
                chain = [user.capitalize() if user else "Unauthenticated"]
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with ExitStack() as flows:
                    stream = flows.enter_context(proxy_client(client_mixed, tcp_port, "socks5"))
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    sock = udp["start_client"](flows, seconds=5)
                    udp["exchange"](sock, client_mixed, udp["target"](LOOPBACK, udp_port), b"datagram")
                    ingress = {
                        row["metadata"]["network"]: row for row in snapshot(ctl)["connections"]
                        if row["metadata"]["inboundName"] == name
                    }
                    assert set(ingress) == {"tcp", "udp"}, ingress
                    for network, row in ingress.items():
                        metadata = row["metadata"]
                        port = tcp_port if network == "tcp" else udp_port
                        assert metadata["type"] == "Snell" and metadata["destinationPort"] == str(port), row
                        assert metadata["inboundUser"] == user and row["chains"] == chain, row
                    if name == "V2-Snell4":
                        carrier_port = ingress["tcp"]["metadata"]["sourcePort"]
                        client_port = str(stream.getsockname()[1])
                        reuse["finish"](stream)
                        reuse["wait_for_close"](client_ctl, client_port)
                        with proxy_client(client_mixed, tcp_port, "socks5") as reused:
                            reuse["exchange"](reused, b"reused through ShadowTLS")
                            assert reuse["ingress"](ctl, name, tcp_port) == carrier_port
                            reuse["finish"](reused)
                print(f"{client} -> {server}: {name} TCP and UDP passed", flush=True)

            # A regular TLS connection to the v3 listener reaches the exact SNI upstream.
            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, ports[-1]), timeout=5) as stream,
                  context.wrap_socket(stream, server_hostname="localhost") as tls):
                tls.sendall(b"tls fallback")
                assert read(tls, 12) == b"tls fallback"
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert = shadow["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        legacy = shadow["handshake_server"](stack, identity, handler=shadow["TLSHandshake"])
        legacy.context.maximum_version = ssl.TLSVersion.TLSv1_2
        modern = shadow["handshake_server"](stack, identity, handler=shadow["TLSEcho"])
        modern.context.minimum_version = ssl.TLSVersion.TLSv1_3
        modern.context.num_tickets = 1
        credential_home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-snell-ca-")))
        ca, client_identity, _ = shadow["v1"]["trojan"]["mtls"]["credentials"](credential_home)
        mutual = shadow["handshake_server"](stack, identity, ca=ca, handler=shadow["TLSHandshake"])
        mutual.context.maximum_version = ssl.TLSVersion.TLSv1_2
        echo_tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["tcp"]["Echo"])))
        echo_udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        case = ((legacy, modern, mutual), client_identity, echo_tcp, echo_udp)
        verify(original, original, *case)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(original, binary, *case)
                verify(binary, original, *case)
                verify(binary, binary, *case)


if __name__ == "__main__":
    main()
