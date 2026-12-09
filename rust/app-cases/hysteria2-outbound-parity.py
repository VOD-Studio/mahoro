#!/usr/bin/env python3
"""Compare Hysteria 2 daemon outbounds against a pinned Mihomo named listener."""

import argparse
from contextlib import ExitStack, contextmanager, suppress
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
hysteria = runpy.run_path(str(CASES / "hysteria-outbound-parity.py"))
make_client_certificate, hop_relay = (hysteria[name] for name in ("make_client_certificate", "hop_relay"))
daemon, free_ports, request, serving, read, target, exchange = (
    socks[name] for name in ("daemon", "free_ports", "request", "serving", "read", "target", "exchange")
)
LOOPBACK = "127.0.0.1"
PASSWORD = "fixture-密码"


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(16384):
            self.request.sendall(data)


def certificate(directory):
    cert, key = Path(directory, "server.pem"), Path(directory, "server.key")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-addext", "basicConstraints=critical,CA:FALSE", "-addext", "extendedKeyUsage=serverAuth",
         "-out", cert, "-keyout", key],
        check=True, capture_output=True,
    )
    return cert, key


@contextmanager
def tcp_client(port, destination, destination_port, *, accepted=True):
    with socket.create_connection((LOOPBACK, port), timeout=4) as client:
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + target(destination, destination_port))
        try:
            reply = client.recv(2)
            if len(reply) == 1:
                reply += client.recv(1)
        except ConnectionResetError:
            reply = b""
        if reply == b"\x05\x00":
            header = read(client, 2)
            read(client, {1: 4, 4: 16}[header[1]] + 2)
            if not accepted:
                with suppress(ConnectionResetError, BrokenPipeError):
                    client.sendall(b"request with invalid credentials")
                    assert client.recv(1) == b""
        elif accepted:
            raise AssertionError((destination, reply))
        yield client


def tcp_echo(client, payload):
    client.sendall(payload)
    assert read(client, len(payload)) == payload


def exercise(binary, original, case, directory, target_port, udp_port, certificate_paths):
    ctl, mixed, server_ctl, server_mixed, server_port, hop_ctl, hop_mixed = free_ports(7)
    cert, key = certificate_paths
    pem = cert.read_text()
    peer_ip = "::1" if case in ("v6-salamander", "hop-v6") else LOOPBACK
    listener = {
        "type": "hysteria2", "name": "HY-SERVER", "listen": peer_ip, "port": server_port,
        "users": {"fixture": PASSWORD}, "certificate": pem, "private-key": key.read_text(),
    }
    proxy = {
        "type": "hysteria2", "name": "HY", "server": peer_ip, "port": str(server_port),
        "password": PASSWORD, "sni": "localhost", "udp": False,
    }
    fixtures = {}

    if case in ("v6-salamander", "dialer-proxy", "hop-v6", "hop-socks"):
        framing = {"obfs": "salamander", "obfs-password": "fixture-obfs"}
        listener.update(framing)
        proxy.update(framing)
    if case == "fixed-bandwidth":
        listener["down"] = "16 Mbps"
        proxy.update({
            "up": "30 Mbps", "down": 24, "udp-mtu": 630, "handshake-timeout": 5,
            "initial-stream-receive-window": 65_536, "max-stream-receive-window": 524_288,
            "initial-connection-receive-window": 262_144, "max-connection-receive-window": 1_048_576,
        })
    if case == "v6-salamander":
        listener["ignore-client-bandwidth"] = True
        proxy.update({"skip-cert-verify": True, "up": "1 MBps", "cwnd": 8, "bbr-profile": "conservative"})
    if case in ("wrong-pin", "dialer-proxy"):
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
        proxy["fingerprint"] = pin if case == "dialer-proxy" else "00" * 32
    if case == "dialer-proxy":
        proxy["dialer-proxy"] = "SOCKS"
        proxy["alpn"] = listener["alpn"] = ["hy2-loopback"]
        proxy.update({"sni": "hidden.test", "name-cert-verify": "localhost"})
    if case == "hop-socks":
        proxy["dialer-proxy"] = "SOCKS"
    if case == "wrong-password":
        proxy["password"] = "invalid"
    if case == "empty-alpn":
        proxy["alpn"] = []
    if case == "ech-mtls":
        generated = subprocess.check_output(
            [original, "generate", "ech-keypair", "public.hysteria.test"], text=True,
        )
        ech_config, ech_key = generated.split("Key: ", 1)
        client_cert, client_key = make_client_certificate(directory)
        listener.update({"ech-key": ech_key.strip() + "\n", "client-auth-cert": client_cert})
        proxy.update({
            "ech-opts": {"enable": True, "config": ech_config.removeprefix("Config: ").strip()},
            "certificate": "client.pem", "private-key": "client.key",
        })
        fixtures = {"client.pem": client_cert.encode(), "client.key": client_key.encode()}

    config = {
        "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "debug",
        "tls": {"custom-certifactes": [pem]}, "proxies": [proxy], "rules": ["MATCH,HY"],
    }
    server = {
        "mixed-port": server_mixed, "mode": "rule", "ipv6": True, "log-level": "debug",
        "hosts": {"echo.hysteria.test": LOOPBACK},
        "listeners": [listener], "rules": ["MATCH,DIRECT"],
    }
    fallback = Path(directory, f"fallback-{ctl}.log")
    env = {
        "SKIP_SYSTEM_IPV6_CHECK": "true", "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        "SSL_CERT_FILE": str(cert),
    }
    with ExitStack() as stack:
        stack.enter_context(daemon(original, json.dumps(server), server_ctl, server_mixed, env=env))
        if case.startswith("hop-"):
            ports, paths = stack.enter_context(hop_relay(peer_ip, server_port, 8, keep_source=True))
            delimiter = "/" if case == "hop-v6" else ","
            proxy["ports"] = delimiter.join(map(str, ports))
            proxy["hop-interval"] = "5-6" if case == "hop-v6" else 1
            del proxy["port"]
        if "dialer-proxy" in proxy:
            hop = {"mixed-port": hop_mixed, "mode": "direct", "ipv6": True}
            stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_mixed, env=env))
            config["proxies"].append({
                "type": "socks5", "name": "SOCKS", "server": LOOPBACK, "port": hop_mixed, "udp": True,
            })
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, fixtures=fixtures, env=env))
        status, _, info = request(ctl, "GET", "/proxies/HY")
        assert (status, info["type"], info["udp"]) == (200, "Hysteria2", True), info
        if "dialer-proxy" in proxy:
            assert info["dialer-proxy"] == "SOCKS", info
        if case in ("wrong-password", "wrong-pin"):
            stack.enter_context(tcp_client(mixed, LOOPBACK, target_port, accepted=False))
        else:
            first = stack.enter_context(tcp_client(mixed, "echo.hysteria.test", target_port))
            second = stack.enter_context(tcp_client(mixed, LOOPBACK, target_port))
            first.sendall(bytes(range(256)) * 512)
            second.sendall(b"concurrent stream")
            assert read(first, 128 * 1024) == bytes(range(256)) * 512
            assert read(second, 17) == b"concurrent stream"

            rows = request(server_ctl, "GET", "/connections")[2]["connections"]
            onward = [row["metadata"] for row in rows if row["metadata"]["destinationPort"] == str(target_port)]
            assert len(onward) == 2, onward
            assert {row["inboundName"] for row in onward} == {"HY-SERVER"}, onward
            assert len({row["sourcePort"] for row in onward}) == 1, onward
            clients = [socks["start_client"](stack) for _ in range(2)]
            dst = target(LOOPBACK, udp_port)
            sources = [exchange(client, mixed, dst, bytes([index]) * (3900 - index))
                       for index, client in enumerate(clients)]
            assert len(set(sources)) == 2, sources
            assert sources[0] == exchange(clients[0], mixed, dst, b"same UDP association")
            tcp_echo(second, b"TCP after UDP")
            if case.startswith("hop-"):
                deadline = time.monotonic() + 25
                while paths()[1] < 2 and time.monotonic() < deadline:
                    tcp_echo(first, b"TCP across hop")
                    assert sources[0] == exchange(clients[0], mixed, dst, b"UDP across hop")
                    time.sleep(0.25)
                assert paths()[0] == 1 and paths()[1] >= 2, paths()
                tcp_echo(second, b"same TCP stream after hop")
                assert sources[1] == exchange(clients[1], mixed, dst, b"same UDP association after hop")
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: {case} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True)
    parser.add_argument("--port-hopping", action="store_true")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-hysteria2-outbound-") as directory, ExitStack() as stack:
        cert = certificate(directory)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        udp = stack.enter_context(serving(socketserver.ThreadingUDPServer((LOOPBACK, 0), socks["Echo"])))
        cases = ("hop-v4", "hop-v6", "hop-socks") if args.port_hopping else (
            "fixed-bandwidth", "v6-salamander", "dialer-proxy", "empty-alpn", "ech-mtls",
            "wrong-password", "wrong-pin",
        )
        for binary in [args.original, *args.binaries]:
            for case in cases:
                exercise(binary, args.original, case, directory, tcp, udp, cert)


if __name__ == "__main__":
    main()
