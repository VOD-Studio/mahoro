#!/usr/bin/env python3
"""Compare Shadowsocks outbounds and named Restls listeners with pinned mihomo."""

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
import time


CASES = Path(__file__).resolve().parent
jls = runpy.run_path(str(CASES / "shadowsocks-jls-parity.py"))
restls = jls["restls"]
daemon, free_ports, request, serving, proxy_client, read, select, expect_session = (
    jls[name] for name in ("daemon", "free_ports", "request", "serving", "proxy_client", "read", "select",
                           "expect_session")
)
LOOPBACK, GREETING, PAYLOAD, socks = (jls[name] for name in ("LOOPBACK", "GREETING", "PAYLOAD", "socks"))
PASSWORD = "ss-restls-fixture"
SCRIPT = "250?20,350~100,600"
COVER_NAMES = ("tls12", "tls13", "tls13", "force-tls12", "tls13")
METHODS = [(*method, cover) for method, cover in zip(jls["METHODS"], COVER_NAMES, strict=True)]


def verify(client, server, covers, raw_cover, tcp_port, udp_port, *, reference_client):
    ctl, mixed, client_ctl, client_mixed, raw_port, conflict, *ports = free_ports(6 + 2 * len(METHODS))
    tcp_ports, stream_ports = ports[:len(METHODS)], ports[len(METHODS):]
    listeners, proxies = [], []
    for (name, cipher, password, inner, profile), port, stream_port in zip(METHODS, tcp_ports, stream_ports, strict=True):
        cover = covers[profile]
        layer = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}", "password": PASSWORD,
                 "proxy": "Cover", "restls-script": SCRIPT, "min-record-len": 64,
                 "rate-limit": restls["RATE_LIMIT"]}
        listener = {"type": "shadowsocks", "name": name, "listen": LOOPBACK, "port": port,
                    "cipher": cipher, "password": password, "udp": True, "res-tls": layer}
        client_password = password
        if inner:
            listener["users"] = {"inner": inner}
            client_password = f"{password}:{inner}" if password else inner
        listeners.extend((listener, listener | {"name": f"{name}-Uot", "port": stream_port, "udp": False}))
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cover.identity[0].read_text())).hexdigest()
        obfs = {"host": "localhost", "password": PASSWORD, "version-hint": profile.removeprefix("force-"),
                "restls-script": SCRIPT, "fingerprint": pin}
        if profile == "force-tls12":
            obfs["force-tls12"] = True
        node = {"name": name, "type": "ss", "server": LOOPBACK, "port": port,
                "cipher": cipher, "password": client_password, "udp": True, "plugin": "restls",
                "plugin-opts": obfs}
        proxies.append(node)
        proxies.extend(node | {"name": f"{name}-Uot{version}", "port": stream_port,
                               "udp-over-tcp": True, "udp-over-tcp-version": version}
                       for version in (1, 2))
    base = listeners[0]
    listeners.extend([
        base | {"name": "RawCover", "port": raw_port, "udp": False,
                "res-tls": base["res-tls"] | {"dest": f"{LOOPBACK}:{raw_cover}"}},
        base | {"name": "Conflict", "port": conflict, "udp": False,
                "jls-config": {"enable": True, "dest": f"{LOOPBACK}:{raw_cover}", "users": [jls["OUTER"]]}},
    ])
    classic_user = next(node for node in proxies if node["name"] == "ClassicUser")
    proxies.append(classic_user | {"name": "WrongInner", "password": "wrong"})
    if not reference_client:
        stream_node = next(node for node in proxies if node["name"] == "Stream")
        options = stream_node["plugin-opts"]
        proxies.extend([
            stream_node | {"name": "WrongPin", "plugin-opts": options | {"fingerprint": "00" * 32}},
            stream_node | {"name": "WrongOuter", "plugin-opts": options | {"password": "wrong"}},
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
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowsocks-restls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, server_config, ctl, mixed, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for name, _, _, inner, profile in METHODS:
                user = "inner" if inner else ""
                select(client_ctl, name)
                with proxy_client(client_mixed, tcp_port, "socks5") as stream:
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    expect_session(ctl, name, "tcp", user, "Relay")
                for version in (None, 1, 2):
                    if version:
                        select(client_ctl, f"{name}-Uot{version}")
                    with ExitStack() as flows:
                        sock = socks["start_client"](flows, seconds=5)
                        socks["exchange"](sock, client_mixed, socks["target"](LOOPBACK, udp_port), b"restls datagram")
                        listener = f"{name}-Uot" if version else name
                        expect_session(ctl, listener, "udp", user, "Datagram")
                cover = covers[profile]
                observed = [cover.sessions.get(timeout=5) for _ in range(3)]
                expected = "TLSv1.3" if profile == "tls13" else "TLSv1.2"
                assert observed == [(expected, False)] * 3, observed
                print(f"{client} -> {server}: Shadowsocks Restls {name} TCP, UDP and UoT passed", flush=True)

            select(client_ctl, "Classic")
            with proxy_client(client_mixed, tcp_port, "socks5") as stream:
                assert read(stream, len(GREETING)) == GREETING
            assert covers["tls12"].sessions.get(timeout=5) == ("TLSv1.2", reference_client)
            mode = "ticket resumption" if reference_client else "full handshake"
            print(f"{client} -> {server}: Shadowsocks Restls TLS 1.2 {mode} passed", flush=True)

            select(client_ctl, "WrongInner")
            jls["obfs"]["named"]["denied_tcp"](client_mixed, tcp_port)
            assert covers["force-tls12"].sessions.get(timeout=5) == ("TLSv1.2", False)
            if not reference_client:
                for name in ("WrongPin", "WrongOuter"):
                    select(client_ctl, name)
                    jls["obfs"]["named"]["denied_tcp"](client_mixed, tcp_port)
                with ExitStack() as flows:
                    sock = socks["start_client"](flows, seconds=5)
                    socks["exchange"](sock, client_mixed, socks["target"](LOOPBACK, udp_port),
                                      b"independent native UDP")
                    expect_session(ctl, "Stream", "udp", "", "Datagram")
            with socket.socket() as check:
                assert check.connect_ex((LOOPBACK, conflict)) != 0
            print(f"{server}: Shadowsocks authentication and exclusive security validation passed", flush=True)

            with socket.create_connection((LOOPBACK, raw_port), timeout=5) as stream:
                stream.sendall(b"raw fallback")
                assert read(stream, 12) == b"raw fallback"
            context = ssl._create_unverified_context()
            with (socket.create_connection((LOOPBACK, tcp_ports[1]), timeout=5) as raw,
                  context.wrap_socket(raw, server_hostname="localhost") as stream):
                data = b"ordinary TLS through Shadowsocks Restls" * 1280
                start = time.monotonic()
                stream.sendall(data)
                assert read(stream, len(data)) == data
                assert time.monotonic() - start >= 0.6
            assert covers["tls13"].sessions.get(timeout=5) == ("TLSv1.3", False)
            print(f"{server}: Shadowsocks Restls TLS and raw fallback and rate limit passed", flush=True)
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
        certificate = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        covers = {}
        for name, lo, hi in (("tls12", "TLSv1_2", "TLSv1_2"), ("tls13", "TLSv1_3", "TLSv1_3"),
                             ("force-tls12", "TLSv1_2", "TLSv1_3")):
            server = tls["handshake_server"](stack, identity, handler=restls["Cover"])
            server.context.minimum_version = ssl.TLSVersion[lo]
            server.context.maximum_version = ssl.TLSVersion[hi]
            server.sessions = queue.Queue()
            covers[name] = server
        raw = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["RawEcho"])))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), restls["ConnectEcho"])))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        verify(original, original, covers, raw, tcp, datagram, reference_client=True)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(original, binary, covers, raw, tcp, datagram, reference_client=True)
                verify(binary, original, covers, raw, tcp, datagram, reference_client=False)
        if args.build:
            build = str(Path(args.build).resolve())
            verify(build, build, covers, raw, tcp, datagram, reference_client=False)


if __name__ == "__main__":
    main()
