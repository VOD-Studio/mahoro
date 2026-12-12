#!/usr/bin/env python3
"""Compare Snell outbounds and listeners over Restls with live mihomo."""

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
tcp = runpy.run_path(str(CASES / "snell-tcp-parity.py"))
reuse = runpy.run_path(str(CASES / "snell-reuse-parity.py"))
udp = runpy.run_path(str(CASES / "socks-udp-parity.py"))
tls = runpy.run_path(str(CASES / "trojan-shadowtls-v2-parity.py"))
daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "snapshot")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
PASSWORD = "restls-loopback-fixture"
PSK = "snell-restls-fixture"
RATE_LIMIT = 512_000


class Cover(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            stream = self.server.context.wrap_socket(self.request, server_side=True)
        except ssl.SSLError:
            return
        with stream:
            self.server.sessions.put((stream.version(), stream.session_reused))
            try:
                while data := stream.recv(4096):
                    stream.sendall(data)
            except (ConnectionResetError, BrokenPipeError):
                pass


class RawEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class ConnectEcho(socketserver.StreamRequestHandler):
    def handle(self):
        target = f"{LOOPBACK}:{self.server.server_address[1]}"
        assert self.rfile.readline().startswith(f"CONNECT {target} ".encode())
        for line in iter(self.rfile.readline, b"\r\n"):
            if not line:
                return
        # Let mihomo's 200 ms inbound peek finish before the upstream dial completes.
        time.sleep(0.25)
        self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n" + GREETING)
        while data := self.request.recv(32768):
            self.request.sendall(data)


def verify(client, server, covers, raw_cover, tcp_port, udp_port, reference_client):
    ctl, mixed, client_ctl, client_mixed, raw_port, *ports = free_ports(5 + len(covers))
    listeners, proxies = [], []
    for cover, port in zip(covers, ports, strict=True):
        name, hint, version, script = cover.settings
        shared = {"type": "snell", "name": name, "port": port, "psk": PSK,
                  "version": version, "udp": True}
        config = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}",
                  "password": PASSWORD, "proxy": "Cover"}
        if script:
            config.update({"restls-script": script, "min-record-len": 64, "rate-limit": RATE_LIMIT})
        obfs = {"mode": "restls", "host": "localhost", "password": PASSWORD, "version-hint": hint,
                "skip-cert-verify": hint == "tls12"}
        if name == "tls12-forced":
            obfs["force-tls12"] = True
        if hint == "tls13":
            obfs["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cover.identity[0].read_text())).hexdigest()
            if not reference_client:
                obfs["restls-script"] = script
        listeners.append(shared | {"listen": LOOPBACK, "res-tls": config})
        proxies.append(shared | {"server": LOOPBACK, "obfs-opts": obfs, "reuse": version == 6})
    failures = {"WrongPassword": {"password": "wrong-password"}, "WrongPin": {"fingerprint": "00" * 32}}
    if not reference_client:
        tls13 = proxies[-1]
        for name, values in failures.items():
            proxies.append(tls13 | {"name": name, "obfs-opts": tls13["obfs-opts"] | values})
    listeners.append({"name": "raw", "type": "snell", "port": raw_port, "listen": LOOPBACK, "psk": PSK,
                      "res-tls": {"enable": True, "password": PASSWORD,
                                  "dest": f"{LOOPBACK}:{raw_cover}", "proxy": "Cover"}})
    relay_config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
  - {{name: Cover, type: direct}}
  - {{name: Relay, type: http, server: {LOOPBACK}, port: {tcp_port}}}
  - {{name: Datagram, type: direct}}
rules: ['DST-PORT,{tcp_port},Relay', 'DST-PORT,{udp_port},Datagram', 'MATCH,REJECT']
listeners: {json.dumps(listeners)}
"""
    client_config = f"""mixed-port: {client_mixed}
mode: rule
log-level: warning
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps([proxy['name'] for proxy in proxies])}}}]
rules: ['MATCH,Choose']
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-snell-restls-") as home:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server, relay_config, ctl, mixed, env=env),
              daemon(client, client_config, client_ctl, client_mixed, env=env)):
            for cover, port in zip(covers, ports, strict=True):
                name, hint, _, _ = cover.settings
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                with ExitStack() as flows:
                    stream = flows.enter_context(proxy_client(client_mixed, tcp_port, "socks5"))
                    assert read(stream, len(GREETING)) == GREETING
                    stream.sendall(PAYLOAD)
                    assert read(stream, len(PAYLOAD)) == PAYLOAD
                    sock = udp["start_client"](flows, seconds=5)
                    udp["exchange"](sock, client_mixed, udp["target"](LOOPBACK, udp_port), b"restls datagram")
                    ingress = {row["metadata"]["network"]: row for row in snapshot(ctl)["connections"]
                               if row["metadata"]["inboundName"] == name}
                    assert set(ingress) == {"tcp", "udp"}, ingress
                    assert all(row["metadata"]["type"] == "Snell" for row in ingress.values()), ingress
                    assert ingress["tcp"]["chains"] == ["Relay"] and ingress["udp"]["chains"] == ["Datagram"], ingress
                    seen = [cover.sessions.get(timeout=5) for _ in range(2)]
                    expected_tls = "TLSv1.2" if hint == "tls12" else "TLSv1.3"
                    assert all(version == expected_tls for version, _ in seen), seen
                    if hint == "tls12":
                        resumed = reference_client or name != "tls12-forced"
                        assert [value for _, value in seen] == [False, resumed], seen
                    else:
                        source = ingress["tcp"]["metadata"]["sourcePort"]
                        local = str(stream.getsockname()[1])
                        reuse["finish"](stream)
                        reuse["wait_for_close"](client_ctl, local)
                        with proxy_client(client_mixed, tcp_port, "socks5") as reused:
                            reuse["exchange"](reused, b"reused through Restls")
                            assert reuse["ingress"](ctl, name, tcp_port) == source
                            reuse["finish"](reused)
                context = ssl._create_unverified_context()
                if hint == "tls12":
                    context.maximum_version = ssl.TLSVersion.TLSv1_2
                with (socket.create_connection((LOOPBACK, port), timeout=5) as raw,
                      context.wrap_socket(raw, server_hostname="localhost") as stream):
                    payload = b"ordinary tls" * 4096
                    start = time.monotonic()
                    stream.sendall(payload)
                    assert read(stream, len(payload)) == payload
                    if hint == "tls13":
                        assert time.monotonic() - start >= 0.65
                assert cover.sessions.get(timeout=5)[0] == expected_tls
                print(f"{client} -> {server}: {name} Restls TCP, UDP, and TLS fallback passed", flush=True)
            if not reference_client:
                for name in failures:
                    assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                    with proxy_client(client_mixed, tcp_port, "socks5") as rejected:
                        assert rejected.recv(1) == b""
                    print(f"{client} -> {server}: {name} rejected", flush=True)
            with socket.create_connection((LOOPBACK, raw_port), timeout=5) as stream:
                stream.sendall(b"non-TLS fallback")
                assert read(stream, 16) == b"non-TLS fallback"
            print(f"{server}: Restls raw fallback passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert = tls["v1"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        covers = []
        for name, hint, snell, tls_version, script in (
            ("tls12", "tls12", 3, ssl.TLSVersion.TLSv1_2, ""),
            ("tls12-forced", "tls12", 3, ssl.TLSVersion.TLSv1_2, ""),
            ("tls13", "tls13", 6, ssl.TLSVersion.TLSv1_3, "250<2,450?1<1,600~100,300,300"),
        ):
            cover = tls["handshake_server"](stack, identity, handler=Cover)
            cover.context.minimum_version = cover.context.maximum_version = tls_version
            if name == "tls12-forced":
                cover.context.set_ecdh_curve("secp384r1")
                cover.context.set_ciphers("ECDHE-RSA-CHACHA20-POLY1305")
            cover.sessions = queue.Queue()
            cover.settings = (name, hint, snell, script)
            covers.append(cover)
        echo_tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), ConnectEcho)))
        echo_udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        raw_cover = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), RawEcho)))
        verify(original, original, covers, raw_cover, echo_tcp, echo_udp, reference_client=True)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(original, binary, covers, raw_cover, echo_tcp, echo_udp, reference_client=True)
                verify(binary, original, covers, raw_cover, echo_tcp, echo_udp, reference_client=False)
        if args.build:
            build = str(Path(args.build).resolve())
            verify(build, build, covers, raw_cover, echo_tcp, echo_udp, reference_client=False)


if __name__ == "__main__":
    main()
