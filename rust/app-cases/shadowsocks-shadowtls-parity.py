#!/usr/bin/env python3
"""Compare Shadowsocks outbounds and named ShadowTLS listeners with pinned mihomo."""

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
import tempfile
import threading


CASES = Path(__file__).resolve().parent
jls = runpy.run_path(str(CASES / "shadowsocks-jls-parity.py"))
restls = jls["restls"]
daemon, free_ports, serving, proxy_client, read, select, expect_session = (
    jls[name] for name in ("daemon", "free_ports", "serving", "proxy_client", "read", "select", "expect_session")
)
LOOPBACK, GREETING, PAYLOAD, socks = (jls[name] for name in ("LOOPBACK", "GREETING", "PAYLOAD", "socks"))
PASSWORD = "ss-shadowtls-fixture"
METHODS = (*jls["METHODS"], ("SS2022Outer", "2022-blake3-aes-128-gcm", jls["udp"]["PSK16"], ""))
PROFILES = [(1, "mutual"), (2, "legacy"), (2, "modern-v2"), (3, "legacy"), (3, "modern"), (3, "modern")]
CIPHERS = [(*method, *profile) for method, profile in zip(METHODS, PROFILES, strict=True)]


def verify(client, server, covers, client_identity, tcp_port, udp_port, *, reference_client):
    ctl, mixed, client_ctl, client_mixed, conflict, *ports = free_ports(5 + 2 * len(CIPHERS))
    tcp_ports, stream_ports = ports[:len(CIPHERS)], ports[len(CIPHERS):]
    upstreams = {name: {"dest": f"{LOOPBACK}:{cover.server_address[1]}", "proxy": "Cover"}
                 for name, cover in covers.items()}
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(covers["modern"].identity[0].read_text())).hexdigest()
    ciphers = [case[:-1] + ("modern",) if case[-1] == "modern-v2" and not reference_client else case
               for case in CIPHERS]
    listeners, proxies = [], []
    for (name, cipher, password, inner, version, cover), port, stream_port in zip(
            ciphers, tcp_ports, stream_ports, strict=True):
        obfs = {"host": "localhost", "password": PASSWORD, "skip-cert-verify": True}
        if name != "Stream":
            obfs["version"] = version
        layer = {"enable": True, "version": version, "password": PASSWORD, "handshake": upstreams["legacy"]}
        if version == 1:
            layer["handshake"] = upstreams["mutual"]
            obfs.update({"certificate": "client.pem", "private-key": "client.key"})
        if cover.startswith("modern"):
            layer["handshake-for-server-name"] = {"modern.test": upstreams[cover]}
            obfs.update({"host": "modern.test", "name-cert-verify": "localhost",
                         "skip-cert-verify": False, "fingerprint": pin, "alpn": ["http/1.1"]})
        if version == 3:
            layer.update({"strict-mode": cover == "modern", "users": [{"name": "outer", "password": PASSWORD}]})
        listener = {"type": "shadowsocks", "name": name, "listen": LOOPBACK, "port": port,
                    "cipher": cipher, "password": password, "udp": True, "shadow-tls": layer}
        client_password = password
        if inner:
            listener["users"] = {"inner": inner}
            client_password = f"{password}:{inner}" if password else inner
        listeners.extend((listener, listener | {"name": f"{name}-Uot", "port": stream_port, "udp": False}))
        node = {"name": name, "type": "ss", "server": LOOPBACK, "port": port, "cipher": cipher,
                "password": client_password, "udp": True, "plugin": "shadow-tls", "plugin-opts": obfs}
        proxies.append(node)
        proxies.extend(node | {"name": f"{name}-Uot{version}", "port": stream_port,
                               "udp-over-tcp": True, "udp-over-tcp-version": version}
                       for version in (1, 2))
    listeners.append(listeners[0] | {"name": "Conflict", "port": conflict, "udp": False,
                                     "res-tls": {"enable": True, "password": "unused", **upstreams["legacy"]}})
    classic_user = next(node for node in proxies if node["name"] == "ClassicUser")
    outer = next(node for node in proxies if node["name"] == "SS2022Outer")
    proxies.extend([
        classic_user | {"name": "WrongInner", "password": "wrong"},
        outer | {"name": "WrongOuter", "plugin-opts": outer["plugin-opts"] | {"password": "wrong"}},
    ])
    server_config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
listeners: {json.dumps(listeners)}
proxies:
  - {{name: Cover, type: direct}}
  - {{name: Relay, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: Datagram, type: direct}}
rules: ['DST-PORT,{tcp_port},Relay', 'DST-PORT,{udp_port},Datagram', 'MATCH,REJECT']
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([proxy['name'] for proxy in proxies])}}}]
rules: ['MATCH,Choose']
"""
    cert, key = client_identity
    credentials = {"client.pem": cert.read_bytes(), "client.key": key.read_bytes()}
    udp_target = socks["target"](LOOPBACK, udp_port)
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowsocks-shadowtls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, server_config, ctl, mixed, env=env),
              daemon(client, client_config, client_ctl, client_mixed, credentials, env=env)):
            for name, _, _, inner, version, cover in ciphers:
                user = "inner" if inner else "outer" if version == 3 else ""
                select(client_ctl, name)
                with proxy_client(client_mixed, tcp_port, "socks5") as stream:
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    expect_session(ctl, name, "tcp", user, "Relay")
                for uot in (None, 1, 2):
                    if uot:
                        select(client_ctl, f"{name}-Uot{uot}")
                    with ExitStack() as flows:
                        sock = socks["start_client"](flows, seconds=5)
                        socks["exchange"](sock, client_mixed, udp_target, b"shadowtls datagram")
                        listener = f"{name}-Uot" if uot else name
                        expect_session(ctl, listener, "udp", user if uot or inner else "", "Datagram")
                expected = "TLSv1.3" if cover.startswith("modern") else "TLSv1.2"
                observed = [covers[cover].sessions.get(timeout=5)[0] for _ in range(3)]
                assert observed == [expected] * 3, observed
                print(f"{client} -> {server}: Shadowsocks ShadowTLS v{version} {name} TCP, UDP and UoT passed",
                      flush=True)

            select(client_ctl, "WrongInner")
            jls["obfs"]["named"]["denied_tcp"](client_mixed, tcp_port)
            assert covers["legacy"].sessions.get(timeout=5)[0] == "TLSv1.2"
            modern = covers["modern"]
            modern.client_hello.clear()
            select(client_ctl, "WrongOuter")
            jls["obfs"]["named"]["denied_tcp"](client_mixed, tcp_port)
            assert modern.client_hello.wait(2), "wrong ShadowTLS credential did not reach the TLS upstream"
            while not modern.sessions.empty():
                modern.sessions.get_nowait()
            with ExitStack() as flows:
                sock = socks["start_client"](flows, seconds=5)
                socks["exchange"](sock, client_mixed, udp_target, b"native UDP without ShadowTLS")
                expect_session(ctl, "SS2022Outer", "udp", "", "Datagram")
            with socket.socket() as check:
                assert check.connect_ex((LOOPBACK, conflict)) != 0
            print(f"{server}: Shadowsocks and ShadowTLS credential rejection and UDP independence passed", flush=True)

            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, tcp_ports[-1]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="modern.test") as stream):
                stream.sendall(b"ordinary TLS")
                assert read(stream, 12) == b"ordinary TLS"
            assert modern.sessions.get(timeout=5)[0] == "TLSv1.3"
            print(f"{server}: Shadowsocks ShadowTLS routed TLS fallback passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tls = restls["tls"]
        mtls = tls["v1"]["trojan"]["mtls"]
        identity = stack.enter_context(mtls["provider"]["loopback_certificate"]("localhost"))
        client_home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ss-shadowtls-ca-")))
        ca, client_identity, _ = mtls["credentials"](client_home)
        covers = {}
        for name in ("legacy", "modern", "modern-v2", "mutual"):
            cover = tls["handshake_server"](stack, identity, ca=ca if name == "mutual" else None,
                                            handler=restls["Cover"])
            if name.startswith("modern"):
                cover.context.minimum_version = ssl.TLSVersion.TLSv1_3
                # The reference v2 reader treats late TLS tickets as application data.
                cover.context.num_tickets = 0 if name == "modern-v2" else 1
            else:
                cover.context.maximum_version = ssl.TLSVersion.TLSv1_2
            cover.sessions = queue.Queue()
            cover.client_hello = threading.Event()
            cover.context.set_servername_callback(lambda *_, fixture=cover: fixture.client_hello.set())
            covers[name] = cover
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["ConnectEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        verify(original, original, covers, client_identity, tcp, datagram, reference_client=True)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(original, binary, covers, client_identity, tcp, datagram, reference_client=True)
                verify(binary, original, covers, client_identity, tcp, datagram, reference_client=False)
        if args.build:
            build = str(Path(args.build).resolve())
            verify(build, build, covers, client_identity, tcp, datagram, reference_client=False)


if __name__ == "__main__":
    main()
