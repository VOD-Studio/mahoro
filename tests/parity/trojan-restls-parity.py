#!/usr/bin/env python3
"""Compare Trojan and VMess outbounds and named listeners over Restls with pinned mihomo."""

import argparse
from contextlib import ExitStack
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


CASES = Path(__file__).resolve().parent
restls = runpy.run_path(str(CASES / "snell-restls-parity.py"))
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
LOOPBACK, GREETING, PAYLOAD, daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    restls[name] for name in (
        "LOOPBACK", "GREETING", "PAYLOAD", "daemon", "free_ports", "proxy_client", "read",
        "request", "serving", "snapshot",
    )
)
udp = restls["udp"]
OUTER = "restls-trojan-loopback"
INNER = "trojan-restls-fixture"
VMESS_UUID = "62072a54-1446-4d88-b4ac-f12e7cfedaf3"
SCRIPT = "250?20,350~100,600"
CARRIERS = [
    ("TLS12", "tls12", "tcp"),
    ("TLS13", "tls13", "tcp"),
    ("WebSocket", "tls13", "ws"),
    ("HTTPUpgrade", "tls13", "httpupgrade"),
    ("gRPC", "tls13", "grpc"),
]


def check_vmess_configs(binary):
    node = {"name": "Local", "type": "vmess", "server": LOOPBACK, "port": 33445, "alterId": 0,
            "uuid": VMESS_UUID, "cipher": "aes-128-gcm", "tls": True, "servername": "localhost",
            "restls-opts": {"password": OUTER, "version-hint": "tls13", "restls-script": SCRIPT}}
    cases = (
        ({}, True),
        ({"tls": False}, False),
        ({"network": "mkcp"}, False),
        ({"restls-opts": {"password": OUTER, "version-hint": "invalid"}}, False),
        ({"shadow-tls-opts": {"version": 2, "password": "fixture"}}, False),
        ({"jls-opts": {"username": "outer", "password": "fixture"}}, False),
        ({"tls": False, "restls-opts": {}}, True),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-restls-config-") as home:
        path = Path(home, "config.yaml")
        for changes, valid in cases:
            path.write_text(json.dumps({"proxies": [node | changes]}))
            result = subprocess.run([binary, "-d", home, "-f", str(path), "-t"],
                                    capture_output=True, timeout=5, text=True)
            assert (result.returncode == 0) == valid, (binary, changes, result.stdout, result.stderr)
    print(f"{binary}: {len(cases)} VMess Restls config validation cases passed", flush=True)


def verify(client, server, covers, raw_cover, tcp_port, udp_port, *, reference_client, protocol):
    ctl, mixed, client_ctl, client_mixed, raw_port, conflict, needs_cert, *ports = (
        free_ports(7 + len(CARRIERS))
    )
    listeners, proxies = [], []
    vmess = protocol == "vmess"
    v2ray = protocol in ("vmess", "vless")
    fields = {"uuid": VMESS_UUID} if v2ray else {"password": INNER}
    base = {"type": protocol, "listen": LOOPBACK, "users": [{"username": "inside", **fields}]}
    if vmess:
        base["users"][0]["alterId"] = 1
    for (name, hint, network), port in zip(CARRIERS, ports, strict=True):
        cover = covers[hint]
        layer = {"enable": True, "password": OUTER, "proxy": "Cover", "restls-script": SCRIPT,
                 "dest": f"{LOOPBACK}:{cover.server_address[1]}"}
        listener = base | {"name": name, "port": port, "res-tls": layer}
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cover.identity[0].read_text())).hexdigest()
        proxy = {"name": name, "type": protocol, "server": LOOPBACK, "port": port,
                 "udp": True, **fields, "fingerprint": pin,
                 "restls-opts": {"password": OUTER, "version-hint": hint, "restls-script": SCRIPT}}
        if v2ray:
            proxy.update({"tls": True, "servername": "localhost"})
        else:
            proxy["sni"] = "localhost"
        if vmess:
            proxy.update({"cipher": "aes-128-gcm",
                          "alterId": int(network == "httpupgrade" or hint == "tls12")})
            if name == "TLS13":
                proxy.update({"servername": "restls.test", "name-cert-verify": "localhost"})
        if protocol == "vless":
            proxy["packet-encoding"] = "packetaddr" if network == "ws" else "xudp"
        if network in ("ws", "httpupgrade"):
            listener["ws-path"] = "/" + protocol
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/" + protocol, "v2ray-http-upgrade": network == "httpupgrade"}
            if vmess:
                proxy["ws-opts"].update({"max-early-data": 8, "early-data-header-name": "Sec-WebSocket-Protocol"})
                # The reference client's fast-open path intermittently closes with Restls.
                if network == "httpupgrade" and not reference_client:
                    proxy["ws-opts"]["v2ray-http-upgrade-fast-open"] = True
            if vmess and network == "ws":
                del proxy["servername"]
                proxy["ws-opts"]["headers"] = {"Host": "localhost"}
        if network == "grpc":
            listener["grpc-service-name"] = "Bridge"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Bridge"}
        listeners.append(listener)
        proxies.append(proxy)
    tls13 = listeners[1]["res-tls"]
    listeners.extend([
        base | {"name": "RawCover", "port": raw_port,
                "res-tls": tls13 | {"dest": f"{LOOPBACK}:{raw_cover}"}},
        base | {"name": "Conflict", "port": conflict, "res-tls": tls13,
                "certificate": "cover.pem", "private-key": "cover.key"},
        base | {"name": "MissingClientAuthCertificate", "port": needs_cert, "res-tls": tls13,
                "client-auth-type": "require-any"},
    ])
    wrong_inner = {"uuid": "654b2ec0-9de5-4969-a188-b68df2f90878"} if v2ray else {"password": "wrong-password"}
    proxies.append(proxies[1] | {"name": "WrongInnerPassword"} | wrong_inner)
    rejected = ["WrongInnerPassword"]
    if not reference_client:
        tls13_client = proxies[1]
        proxies.extend([
            tls13_client | {"name": "WrongOuterPassword",
                            "restls-opts": tls13_client["restls-opts"] | {"password": "wrong"}},
            tls13_client | {"name": "WrongCoverPin", "fingerprint": "00" * 32},
        ])
        rejected.extend(("WrongOuterPassword", "WrongCoverPin"))
    server_config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies:
  - {{name: Cover, type: direct}}
  - {{name: Relay, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: Datagram, type: direct}}
rules: ['AND,((IN-USER,inside),(DST-PORT,{tcp_port})),Relay',
        'AND,((IN-USER,inside),(DST-PORT,{udp_port})),Datagram', 'MATCH,REJECT']
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([proxy['name'] for proxy in proxies])}}}]
rules: ['MATCH,Choose']
"""
    cert, key = covers["tls13"].identity
    fixtures = {"cover.pem": cert.read_bytes(), "cover.key": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix=f"mahoro-{protocol}-restls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, server_config, ctl, mixed, fixtures, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for name, hint, network in CARRIERS:
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with ExitStack() as flows:
                    stream = flows.enter_context(proxy_client(client_mixed, tcp_port, "socks5"))
                    if v2ray:
                        stream.sendall(PAYLOAD)
                    assert read(stream, len(GREETING)) == GREETING
                    if not v2ray:
                        stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    sock = udp["start_client"](flows, seconds=5)
                    udp["exchange"](sock, client_mixed, udp["target"](LOOPBACK, udp_port), b"restls udp")
                    ingress = {row["metadata"]["network"]: row for row in snapshot(ctl)["connections"]
                               if row["metadata"]["inboundName"] == name}
                    assert set(ingress) == {"tcp", "udp"}, ingress
                    for transport, row in ingress.items():
                        assert row["metadata"]["type"] == protocol.capitalize() and row["metadata"]["inboundUser"] == "inside", row
                        assert row["chains"] == ["Relay" if transport == "tcp" else "Datagram"], row
                cover = covers[hint]
                seen = [cover.sessions.get(timeout=5) for _ in range(1 if network == "grpc" else 2)]
                if hint == "tls12":
                    resumes = reference_client or protocol == "trojan"
                    assert seen == [("TLSv1.2", False), ("TLSv1.2", resumes)], seen
                else:
                    assert all(version == "TLSv1.3" for version, _ in seen), seen
                print(f"{client} -> {server}: {protocol} Restls {name} TCP and UDP passed", flush=True)

            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, ports[1]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="localhost") as stream):
                stream.sendall(b"ordinary TLS")
                assert read(stream, 12) == b"ordinary TLS"
            assert covers["tls13"].sessions.get(timeout=5) == ("TLSv1.3", False)
            with socket.create_connection((LOOPBACK, raw_port), timeout=5) as stream:
                stream.sendall(b"not TLS")
                assert read(stream, 7) == b"not TLS"
            print(f"{server}: {protocol} Restls TLS and raw fallback passed", flush=True)

            for name in rejected:
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with proxy_client(client_mixed, tcp_port, "socks5") as denied:
                    denied.sendall(b"rejected proxy credentials")
                    trojan["expect_closed"](denied)
                if name == "WrongInnerPassword":
                    assert covers["tls13"].sessions.get(timeout=5) == ("TLSv1.3", False)
            for port in (conflict, needs_cert):
                trojan["tunnel"]["closed"](port)
            print(f"{server}: {protocol} authentication and incompatible listener security modes passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", choices=("trojan", "vmess", "vless"), default="trojan")
    parser.add_argument("--inbound-only", action="store_true", help="use only the pinned outbound")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    if args.protocol == "vmess":
        for binary in (args.original, args.build, args.front_door):
            if binary:
                check_vmess_configs(str(Path(binary).resolve()))
    with ExitStack() as stack:
        tls = restls["tls"]
        certificate = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        covers = {}
        for hint, version in (("tls12", ssl.TLSVersion.TLSv1_2), ("tls13", ssl.TLSVersion.TLSv1_3)):
            cover = tls["handshake_server"](stack, identity, handler=restls["Cover"])
            cover.context.minimum_version = cover.context.maximum_version = version
            cover.sessions = queue.Queue()
            covers[hint] = cover
        raw = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["RawEcho"])))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["ConnectEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        verify(original, original, covers, raw, tcp, datagram, reference_client=True, protocol=args.protocol)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(original, binary, covers, raw, tcp, datagram, reference_client=True, protocol=args.protocol)
                if not args.inbound_only:
                    verify(binary, original, covers, raw, tcp, datagram, reference_client=False, protocol=args.protocol)
        if args.build and not args.inbound_only:
            build = str(Path(args.build).resolve())
            verify(build, build, covers, raw, tcp, datagram, reference_client=False, protocol=args.protocol)


if __name__ == "__main__":
    main()
