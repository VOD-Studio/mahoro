#!/usr/bin/env python3
"""Compare Hysteria 2 daemon outbounds against a pinned Mihomo named listener."""

import argparse
import base64
from contextlib import ExitStack, contextmanager, suppress
import email.utils
import hashlib
import http.server
import json
import os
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
providers = runpy.run_path(str(CASES / "proxy-provider-parity.py"))
daemon, free_ports, request, serving, read, target, exchange = (
    socks[name] for name in ("daemon", "free_ports", "request", "serving", "read", "target", "exchange")
)
LOOPBACK = "127.0.0.1"
PASSWORD = "fixture-密码"
ECH_PUBLIC_NAME = "public.hysteria.test"


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(16384):
            self.request.sendall(data)


def certificate(directory, *, ech=False):
    cert, key = Path(directory, "server.pem"), Path(directory, "server.key")
    names = f"DNS:localhost,DNS:{ECH_PUBLIC_NAME}" if ech else "DNS:localhost"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", f"subjectAltName={names}",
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
                # The SOCKS reply can precede the proxy's retries after a QUIC authentication failure.
                client.settimeout(12)
                with suppress(ConnectionResetError, BrokenPipeError):
                    client.sendall(b"request with invalid credentials")
                    assert client.recv(1) == b""
        elif accepted:
            raise AssertionError((destination, reply))
        yield client


def tcp_echo(client, payload):
    client.sendall(payload)
    assert read(client, len(payload)) == payload


def ech_material(original):
    generated = subprocess.check_output(
        [original, "generate", "ech-keypair", ECH_PUBLIC_NAME], text=True,
    )
    config, key = generated.split("Key: ", 1)
    return config.removeprefix("Config: ").strip(), key.strip() + "\n"


def exercise_ech_rotation(binary, original, directory, target_port, udp_port, identity):
    server_ctl, server_mixed, port = free_ports(3)
    cert, key = identity
    rotation = Path(directory, f"ech-rotation-{port}")
    rotation.mkdir()
    next_cert, next_key = certificate(rotation, ech=True)
    trust = rotation / "roots.pem"
    trust.write_bytes(cert.read_bytes() + next_cert.read_bytes())
    next_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(next_cert.read_text())).hexdigest()
    old, old_keys = ech_material(original)
    new, new_keys = ech_material(original)
    bundle = b"".join(base64.b64decode("".join(pem.splitlines()[1:-1]))
                      for pem in (old_keys, new_keys))
    merged = b"-----BEGIN ECH KEYS-----\n" + base64.encodebytes(bundle) + b"-----END ECH KEYS-----\n"
    fallback = Path(directory, f"ech-rotation-{port}.log")
    env = {"SSL_CERT_FILE": str(trust), "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    listener = {
        "type": "hysteria2", "name": "ECH", "listen": LOOPBACK, "port": port,
        "certificate": "server.pem", "private-key": "server.key",
        "users": {"fixture": PASSWORD}, "ech-key": "server.ech",
    }
    server = {"mixed-port": server_mixed, "mode": "direct", "listeners": [listener]}
    replace = runpy.run_path(str(CASES / "controller-cert-rotation-parity.py"))["replace"]

    @contextmanager
    def client(config, fingerprint=None):
        ctl, mixed = free_ports(2)
        proxy = {"type": "hysteria2", "name": "HY", "server": LOOPBACK, "port": port,
                 "password": PASSWORD, "sni": "localhost", "udp": True,
                 "ech-opts": {"enable": True, "config": config}}
        if fingerprint is not None:
            proxy["fingerprint"] = fingerprint
        raw = {"mixed-port": mixed, "mode": "rule", "proxies": [proxy], "rules": ["MATCH,HY"]}
        with daemon(original, json.dumps(raw), ctl, mixed, env=env):
            yield mixed

    def fresh(config, fingerprint=None):
        with client(config, fingerprint) as mixed:
            try:
                with tcp_client(mixed, LOOPBACK, target_port) as stream:
                    tcp_echo(stream, b"fresh QUIC handshake")
                return True
            except (AssertionError, OSError):
                return False

    with ExitStack() as stack:
        files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes(), "server.ech": old_keys.encode()}
        home = stack.enter_context(daemon(binary, json.dumps(server), server_ctl, server_mixed,
                                          fixtures=files, env=env))
        mixed = stack.enter_context(client(old))
        existing = stack.enter_context(tcp_client(mixed, LOOPBACK, target_port))
        tcp_echo(existing, b"initial ECH")
        socket = socks["start_client"](stack)
        dst = target(LOOPBACK, udp_port)
        upstream = exchange(socket, mixed, dst, b"before ECH rotation")
        replace(home / "server.ech", merged)
        providers["wait_until"](lambda: fresh(new), bool, "second ECH key was not loaded")
        assert fresh(old), "first ECH key stopped working in the two-key file"
        replace(home / "server.ech", b"invalid ECH keys")
        time.sleep(0.25)
        assert fresh(new), "invalid ECH file removed the last working keys"
        replace(home / "server.ech", new_keys.encode())
        providers["wait_until"](lambda: fresh(old), lambda accepted: not accepted, "old ECH key was not retired")
        assert fresh(new), "replacement ECH key stopped working"
        replace(home / "server.pem", next_cert.read_bytes())
        time.sleep(0.25)
        assert fresh(new), "a partial identity update removed the working certificate"
        replace(home / "server.key", next_key.read_bytes())
        providers["wait_until"](lambda: fresh(new, next_fingerprint), bool, "new certificate was not loaded")
        tcp_echo(existing, b"original stream after ECH and certificate rotation")
        assert exchange(socket, mixed, dst, b"after ECH rotation") == upstream
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: ECH key and certificate rotation, duplicate config IDs and active TCP/UDP passed",
          flush=True)


def exercise(binary, original, case, directory, target_port, udp_port, certificate_paths, *, server_binary=None):
    ctl, mixed, server_ctl, server_mixed, server_port, hop_ctl, hop_mixed = free_ports(7)
    cert, key = certificate_paths
    pem = cert.read_text()
    peer_ip = "::1" if case in ("v6-salamander", "hop-v6", "v6-gecko", "ech-v6") else LOOPBACK
    listener = {
        "type": "hysteria2", "name": "HY-SERVER", "listen": peer_ip, "port": server_port,
        "users": {"fixture": PASSWORD}, "certificate": pem, "private-key": key.read_text(),
    }
    proxy = {
        "type": "hysteria2", "name": "HY", "server": peer_ip, "port": str(server_port),
        "password": PASSWORD, "sni": "localhost", "udp": False,
    }
    fixtures, server_fixtures = {}, {}

    if case in ("v6-salamander", "dialer-proxy", "hop-v6", "hop-socks", "ech-v6"):
        framing = {"obfs": "salamander", "obfs-password": "fixture-obfs"}
        listener.update(framing)
        proxy.update(framing)
    if case.endswith("-gecko"):
        framing = {"obfs": "gecko", "obfs-password": "fixture-壁虎"}
        if case == "v6-gecko":
            framing.update({"obfs-min-packet-size": 740, "obfs-max-packet-size": 740})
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
    if case in ("hop-socks", "socks-gecko"):
        proxy["dialer-proxy"] = "SOCKS"
    if case == "wrong-password":
        proxy["password"] = "invalid"
    if case == "empty-alpn":
        proxy["alpn"] = []
    if case.startswith("ech-"):
        ech_config, ech_key = ech_material(original)
        listener["ech-key"] = ech_key
        if case != "ech-plain":
            proxy["ech-opts"] = {"enable": True, "config": ech_config}
        if case == "ech-v6":
            proxy["alpn"] = listener["alpn"] = ["hy2-loopback"]
        if case == "ech-stale":
            proxy["ech-opts"]["config"] = ech_material(original)[0]
        if case in ("ech-mtls", "ech-mtls-missing"):
            client_cert, client_key = make_client_certificate(directory)
            listener["client-auth-cert"] = client_cert
            if case == "ech-mtls":
                proxy.update({"certificate": "client.pem", "private-key": "client.key"})
                fixtures = {"client.pem": client_cert.encode(), "client.key": client_key.encode()}
    if case in ("mtls", "mtls-missing"):
        client_cert, client_key = make_client_certificate(directory)
        listener.update({"certificate": "server.pem", "private-key": "server.key", "client-auth-cert": client_cert})
        server_fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
        if case == "mtls":
            proxy.update({"certificate": "client.pem", "private-key": "client.key"})
            fixtures = {"client.pem": client_cert.encode(), "client.key": client_key.encode()}

    config = {
        "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "debug",
        "tls": {"custom-certifactes": [pem]}, "proxies": [proxy], "rules": ["MATCH,HY"],
    }
    server = {
        "mixed-port": server_mixed, "mode": "rule", "ipv6": True, "log-level": "debug",
        "hosts": {"echo.hysteria.test": LOOPBACK},
        "listeners": [listener], "rules": ["IN-USER,fixture,DIRECT", "MATCH,REJECT"],
    }
    fallback = Path(directory, f"fallback-{ctl}.log")
    env = {
        "SKIP_SYSTEM_IPV6_CHECK": "true", "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        "SSL_CERT_FILE": str(cert),
    }
    with ExitStack() as stack:
        stack.enter_context(daemon(server_binary or original, json.dumps(server), server_ctl, server_mixed,
                                   fixtures=server_fixtures, env=env))
        assert request(server_ctl, "PUT", "/configs", {"payload": json.dumps(server)})[0] == 204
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
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        status, _, info = request(ctl, "GET", "/proxies/HY")
        assert (status, info["type"], info["udp"]) == (200, "Hysteria2", True), info
        if "dialer-proxy" in proxy:
            assert info["dialer-proxy"] == "SOCKS", info
        if case in ("wrong-password", "wrong-pin", "mtls-missing", "ech-mtls-missing", "ech-stale"):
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
            assert {row["inboundUser"] for row in onward} == {"fixture"}, onward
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
            if case == "reload-users":
                listener["users"]["fixture"] = "replacement"
                assert request(server_ctl, "PUT", "/configs?force=true", {"payload": json.dumps(server)})[0] == 204
                stale_ctl, stale_mixed = free_ports(2)
                stale = {**config, "mixed-port": stale_mixed}
                stack.enter_context(daemon(binary, json.dumps(stale), stale_ctl, stale_mixed, env=env))
                with tcp_client(stale_mixed, LOOPBACK, target_port, accepted=False):
                    pass
                proxy["password"] = "replacement"
                assert request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})[0] == 204
                with tcp_client(mixed, LOOPBACK, target_port) as replacement:
                    tcp_echo(replacement, b"using new listener credentials")
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name} -> {Path(server_binary or original).name}: {case} passed", flush=True)


def exercise_subscription(binary, original, directory, target_port, udp_port, certificates, over_http):
    ctl, mixed, server_ctl, server_mixed, server_port = free_ports(5)
    cert, key = certificates
    peer = "::1" if over_http else LOOPBACK
    listener = {
        "type": "hysteria2", "name": "HY-SERVER", "listen": peer, "port": server_port,
        "users": {"fixture": "fixture%3Akey:%40pass"},
        "certificate": cert.read_text(), "private-key": key.read_text(),
    }
    if over_http:
        listener.update({"obfs": "salamander", "obfs-password": "fixture key"})
        authority = f"[::1]:0{server_port:o}"
        query = "obfs=salamander&obfs-password=fixture+key&insecure=True&sni=localhost"
    else:
        authority = f"{peer}:{server_port},{server_port}"
        query = "sni=localhost&up=16&down=32&alpn=h3&unrelated=%GG"
    links = [f"{scheme}://fixture%3akey:%40pass@{authority}/?{query}#HY%20URI"
             for scheme in ("HY2", "hysteria2")]
    wire = ("\r\n".join([*links, links[0].replace("#HY%20URI", "#bad%GG")]) + "\r\n").encode()
    fallback = Path(directory, f"subscription-{ctl}.log")
    env = {"SSL_CERT_FILE": str(cert), "SKIP_SYSTEM_IPV6_CHECK": "true",
           "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    provider, files = {"type": "file", "path": "nodes.txt"}, {"nodes.txt": wire}
    server = {"mixed-port": server_mixed, "mode": "direct", "ipv6": True, "listeners": [listener]}
    with ExitStack() as stack:
        stack.enter_context(daemon(original, json.dumps(server), server_ctl, server_mixed, env=env))
        if over_http:
            encoded = base64.b64encode(wire).rstrip(b"=")
            feed = http.server.ThreadingHTTPServer((LOOPBACK, 0), providers["SubscriptionFeed"])
            feed.requests = []
            feed.responses = {"/nodes": (200, '"hy2"', encoded, None)}
            port = stack.enter_context(serving(feed))
            provider.update({"type": "http", "url": f"http://{LOOPBACK}:{port}/nodes", "proxy": "DIRECT"})
            files.clear()
        config = {
            "mixed-port": mixed, "mode": "rule", "ipv6": True,
            "tls": {"custom-certifactes": [cert.read_text()]},
            "proxy-providers": {"Nodes": provider},
            "proxy-groups": [{"name": "Choice", "type": "select", "use": ["Nodes"]}],
            "rules": ["MATCH,Choice"],
        }
        home = stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, fixtures=files, env=env))
        names = ["HY URI", "HY URI-01"]
        _, _, listed = providers["wait_until"](
            lambda: request(ctl, "GET", "/providers/proxies/Nodes"),
            lambda reply: reply[0] == 200 and len(reply[2]["proxies"]) == 2,
            "Hysteria 2 subscription did not load",
        )
        assert [node["name"] for node in listed["proxies"]] == names, listed
        assert all(node["type"] == "Hysteria2" and node["udp"] for node in listed["proxies"]), listed
        for name in names:
            assert request(ctl, "PUT", "/proxies/Choice", body={"name": name})[0] == 204
            with tcp_client(mixed, LOOPBACK, target_port) as client, ExitStack() as udp_stack:
                tcp_echo(client, b"TCP via Hysteria 2 URI")
                exchange(socks["start_client"](udp_stack), mixed, target(LOOPBACK, udp_port), b"UDP via URI")
        if over_http:
            assert (home / "nodes.txt").read_bytes() == encoded
            feed.responses["/nodes"] = (200, '"invalid"', b"invalid subscription", None)
        else:
            (home / "nodes.txt").write_text("invalid subscription")
        assert request(ctl, "PUT", "/providers/proxies/Nodes")[0] == 503
        assert [node["name"] for node in request(ctl, "GET", "/providers/proxies/Nodes")[2]["proxies"]] == names
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: {'HTTP Base64' if over_http else 'local file'} Hysteria 2 URI passed", flush=True)


def exercise_rotation(binary, original, probe, directory, target_port, udp_port, initial, mode):
    ctl, mixed, server_ctl, server_mixed, server_port = free_ports(5)
    bind = "::1" if mode == "salamander" else LOOPBACK
    address = f"[{bind}]:{server_port}" if ":" in bind else f"{bind}:{server_port}"
    root = Path(directory, f"rotate-{ctl}")
    root.mkdir()
    rotated = certificate(root)
    client_cert, client_key = make_client_certificate(root)
    trust = root / "trust.pem"
    trust.write_bytes(initial[0].read_bytes() + rotated[0].read_bytes())
    original_pin, rotated_pin = (hashlib.sha256(ssl.PEM_cert_to_DER_cert(pair[0].read_text())).hexdigest()
                                 for pair in (initial, rotated))
    fallback = root / "fallback.log"
    env = {"SSL_CERT_FILE": str(trust), "SKIP_SYSTEM_IPV6_CHECK": "true",
           "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    framing = {"obfs": "salamander", "obfs-password": "fixture-obfs"} if mode == "salamander" else {}
    listener = {
        "type": "hysteria2", "name": "ROTATE", "listen": bind, "port": server_port,
        "users": {"fixture": PASSWORD}, "certificate": "server.pem", "private-key": "server.key",
        "client-auth-type": "require-and-verify", "client-auth-cert": "clients.pem", **framing,
    }
    proxy = {
        "type": "hysteria2", "name": "ROTATE", "server": bind, "port": server_port,
        "sni": "localhost", "password": PASSWORD,
        "certificate": "client.pem", "private-key": "client.key", **framing,
    }
    server = {"mixed-port": server_mixed, "mode": "direct", "ipv6": True, "listeners": [listener]}
    client = {"mixed-port": mixed, "mode": "rule", "ipv6": True, "proxies": [proxy], "rules": ["MATCH,ROTATE"]}
    cert, key = initial
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes(), "clients.pem": client_cert.encode()}
    client_fixtures = {"client.pem": client_cert.encode(), "client.key": client_key.encode()}
    replace = runpy.run_path(str(CASES / "controller-cert-rotation-parity.py"))["replace"]
    with ExitStack() as stack:
        home = stack.enter_context(daemon(binary, json.dumps(server), server_ctl, server_mixed, fixtures, env=env))
        client_home = stack.enter_context(daemon(original, json.dumps(client), ctl, mixed, client_fixtures, env=env))
        command = [probe, "hysteria2-identity", address, mode, str(trust)]
        credentials = [str(client_home / "client.pem"), str(client_home / "client.key")]

        def get_pin():
            result = subprocess.run(command + credentials, check=True, capture_output=True, text=True, timeout=4)
            return result.stdout.strip()

        stream = stack.enter_context(tcp_client(mixed, LOOPBACK, target_port))
        datagram = socks["start_client"](stack)
        dst = target(LOOPBACK, udp_port)
        tcp_echo(stream, b"before rotation")
        upstream = exchange(datagram, mixed, dst, b"before rotation")
        assert get_pin() == original_pin

        replace(home / "server.pem", rotated[0].read_bytes())
        for _ in range(8):
            assert get_pin() == original_pin, "partial certificate/key replacement lost the working identity"
            time.sleep(0.025)
        replace(home / "server.key", rotated[1].read_bytes())
        providers["wait_until"](get_pin, lambda pin: pin == rotated_pin, "QUIC identity did not rotate")
        assert subprocess.run(command, capture_output=True, timeout=4).returncode != 0, "mTLS accepted a missing client certificate"
        tcp_echo(stream, b"after rotation")
        assert exchange(datagram, mixed, dst, b"after rotation") == upstream

        replace(home / "server.key", b"invalid key")
        for _ in range(8):
            assert get_pin() == rotated_pin
            time.sleep(0.025)
        (home / "server.pem").write_bytes(cert.read_bytes())
        (home / "server.key").write_bytes(key.read_bytes())
        providers["wait_until"](get_pin, lambda pin: pin == original_pin, "QUIC identity did not recover")
        tcp_echo(stream, b"after recovery")
        assert exchange(datagram, mixed, dst, b"after recovery") == upstream
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: {mode} certificate rotation, invalid pair and live sessions passed", flush=True)


def exercise_ephemeral(binary, original, probe, directory, target_port, udp_port, mode):
    ctl, mixed, server_ctl, server_mixed, server_port = free_ports(5)
    bind = "::1" if mode == "salamander" else LOOPBACK
    address = f"[{bind}]:{server_port}" if ":" in bind else f"{bind}:{server_port}"
    root = Path(directory, f"ephemeral-{ctl}")
    root.mkdir()
    fallback = root / "fallback.log"
    env = {"SKIP_SYSTEM_IPV6_CHECK": "true", "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    framing = {"obfs": "salamander", "obfs-password": "fixture-obfs"} if mode == "salamander" else {}
    listener = {
        "type": "hysteria2", "name": "EPHEMERAL", "listen": bind, "port": server_port,
        "users": {"fixture": PASSWORD}, "certificate": "", "private-key": "", **framing,
    }
    proxy = {
        "type": "hysteria2", "name": "EPHEMERAL", "server": bind, "port": server_port,
        "sni": "localhost", "skip-cert-verify": True, "password": PASSWORD, **framing,
    }
    fixtures = {}
    if mode == "salamander":
        client_cert, client_key = make_client_certificate(root)
        listener.update({"client-auth-type": "require-and-verify", "client-auth-cert": client_cert})
        proxy.update({"certificate": "client.pem", "private-key": "client.key"})
        fixtures = {"client.pem": client_cert.encode(), "client.key": client_key.encode()}
    server = {"mixed-port": server_mixed, "mode": "direct", "ipv6": True, "listeners": [listener]}
    client = {"mixed-port": mixed, "mode": "rule", "ipv6": True, "proxies": [proxy], "rules": ["MATCH,EPHEMERAL"]}
    pins = []
    for _ in range(2):
        with ExitStack() as stack:
            stack.enter_context(daemon(binary, json.dumps(server), server_ctl, server_mixed, env=env))
            home = stack.enter_context(daemon(original, json.dumps(client), ctl, mixed, fixtures, env=env))
            command = [probe, "hysteria2-identity", address, mode, "ephemeral"]
            credentials = [str(home / file) for file in fixtures]
            selected = subprocess.check_output(command + credentials, text=True, timeout=4).strip()
            assert len(selected) == 64
            assert subprocess.check_output(command + credentials, text=True, timeout=4).strip() == selected
            pins.append(selected)
            if credentials:
                assert subprocess.run(command, capture_output=True, timeout=4).returncode != 0
            stream = stack.enter_context(tcp_client(mixed, LOOPBACK, target_port))
            tcp_echo(stream, b"TCP with a generated identity")
            client_socket = socks["start_client"](stack)
            exchange(client_socket, mixed, target(LOOPBACK, udp_port), b"UDP with a generated identity")
    assert pins[0] != pins[1], "a restarted listener reused the previous generated identity"
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: {mode} ephemeral RSA identity and restart passed", flush=True)


def exercise_file_masquerade(binary, original, probe, directory, target_port, udp_port, identity, mode):
    ctl, mixed, server_ctl, server_mixed, server_port = free_ports(5)
    bind = "::1" if mode == "salamander" else LOOPBACK
    address = f"[{bind}]:{server_port}" if ":" in bind else f"{bind}:{server_port}"
    root = Path(directory, "file-masquerade")
    www = root / "site with space"
    listing = www / "listing"
    listing.mkdir(parents=True, exist_ok=True)
    fixtures = {
        www / "index.html": b"<html>fixture home</html>",
        www / "message.txt": b"0123456789abcdef\n",
        www / "auth": b"public auth page\n",
        listing / "one?#.txt": b"safe filename\n",
        www / "large.bin": bytes(range(256)) * 512,
        root / "outside.txt": b"outside the web root\n",
    }
    for path, payload in fixtures.items():
        if not path.exists():
            path.write_bytes(payload)
    cert, key = identity
    framed = {"obfs": "salamander", "obfs-password": "fixture-obfs"} if mode == "salamander" else {}
    fallback = root / f"fallback-{server_ctl}.log"
    env = {"SSL_CERT_FILE": str(cert), "SKIP_SYSTEM_IPV6_CHECK": "true",
           "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    listener = {
        "type": "hysteria2", "name": "WEB", "listen": bind, "port": server_port,
        "users": {"fixture": PASSWORD}, "certificate": cert.read_text(), "private-key": key.read_text(),
        "masquerade": www.as_uri(), **framed,
    }
    server = {"mixed-port": server_mixed, "mode": "direct", "ipv6": True, "listeners": [listener]}
    proxy = {"type": "hysteria2", "name": "WEB", "server": bind, "port": server_port,
             "sni": "localhost", "password": PASSWORD, **framed}
    client = {"mixed-port": mixed, "mode": "rule", "ipv6": True, "proxies": [proxy], "rules": ["MATCH,WEB"]}

    def case(path, method="GET", authority="", **headers):
        return {"path": path, "method": method, "authority": authority,
                "headers": {key.replace("_", "-"): value for key, value in headers.items()}}

    since = email.utils.formatdate((www / "message.txt").stat().st_mtime, usegmt=True)
    earlier = "Sat, 01 Jan 2000 00:00:00 GMT"
    cases = [
        case("/"), case("/index.html?source=index"), case("/listing?source=directory"), case("/listing/"),
        case("/listing/one%3F%23.txt"), case("/message.txt/"), case("/message.txt", "HEAD"),
        case("/message.txt", range="bytes=2-5"), case("/message.txt", range="bytes=0-1,14-16"),
        case("/message.txt", range="bytes=2-5", if_range=earlier),
        case("/message.txt", if_modified_since=since), case("/message.txt", range="bytes=99-"),
        case("/message.txt", range="bytes=nope"), case("/../outside.txt"), case("/large.bin"),
        case("/message.txt", "HEAD", range="bytes=2-5", if_range=since),
        case("/message.txt", if_none_match="*"), case("/message.txt", "POST", if_none_match="*"),
        case("/message.txt", if_unmodified_since=earlier),
        case("/message.txt", if_match="*", if_unmodified_since=earlier),
        case("/message.txt", if_none_match='"unrelated"', if_modified_since=since),
        case("/auth", "POST", "hysteria", hysteria_auth="wrong"),
        case("/auth", "POST", "hysteria", hysteria_auth=PASSWORD),
    ]
    with ExitStack() as stack:
        stack.enter_context(daemon(binary, json.dumps(server), server_ctl, server_mixed, env=env))
        output = subprocess.check_output(
            [probe, "hysteria2-http", address, mode, str(cert)], input=json.dumps(cases), text=True, timeout=5,
        )
        observed = []
        picked = {"content-type", "content-range", "location", "last-modified", "accept-ranges",
                  "hysteria-cc-rx", "hysteria-udp", "x-content-type-options"}
        for line in output.splitlines():
            reply = json.loads(line)
            headers = {key.lower(): value[0] for key, value in reply["headers"].items() if key.lower() in picked}
            data = base64.b64decode(reply["body"] or "")
            if headers.get("content-type", "").startswith("multipart/byteranges; boundary="):
                label, boundary = headers["content-type"].split("boundary=", 1)
                headers["content-type"] = label + "boundary=fixture"
                data = data.replace(boundary.strip('"').encode(), b"fixture")
            observed.append((reply["status"], headers, data))
        statuses = [reply[0] for reply in observed]
        assert statuses == [200, 301, 301, 200, 200, 301, 200, 206, 206, 200, 304, 416, 416, 404, 200,
                            206, 304, 412, 412, 200, 200, 200, 233], statuses
        assert observed[-2][2] == b"public auth page\n" and not observed[-1][2]
        stack.enter_context(daemon(original, json.dumps(client), ctl, mixed, env=env))
        tcp = stack.enter_context(tcp_client(mixed, LOOPBACK, target_port))
        tcp_echo(tcp, b"TCP after HTTP/3 file requests")
        udp = socks["start_client"](stack)
        exchange(udp, mixed, target(LOOPBACK, udp_port), b"UDP after HTTP/3 file requests")
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    return cases, observed


@contextmanager
def http_origin(probe, tls_paths):
    port, = free_ports(1)
    with subprocess.Popen([probe, "hysteria2-http-upstream", f"{LOOPBACK}:{port}", *tls_paths]) as child:
        try:
            for _ in range(100):
                try:
                    with socket.create_connection((LOOPBACK, port), timeout=0.1):
                        break
                except ConnectionRefusedError:
                    assert child.poll() is None, child.returncode
                    time.sleep(0.02)
            else:
                raise AssertionError("HTTP origin did not accept connections")
            yield port
        finally:
            child.terminate()
            child.wait(timeout=5)


def exercise_reverse_masquerade(binary, probe, directory, identity, origin, scheme, mode, *, reject=False):
    ctl, mixed, port = free_ports(3)
    host = "::1" if mode == "salamander" else LOOPBACK
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    cert, key = identity
    framing = {"obfs": "salamander", "obfs-password": "fixture-obfs"} if mode == "salamander" else {}
    fallback = Path(directory, f"reverse-fallback-{ctl}.log")
    listener = {
        "type": "hysteria2", "name": "REVERSE", "listen": host, "port": port,
        "users": {"fixture": PASSWORD}, "certificate": cert.read_text(), "private-key": key.read_text(),
        "masquerade": f"{scheme}://{LOOPBACK}:{origin}/site%2Fbase/?configured=1", **framing,
    }
    rules = ["MATCH,REJECT"] if reject else ["IN-TYPE,INNER,DIRECT", "MATCH,REJECT"]
    config = {"mixed-port": mixed, "mode": "rule", "ipv6": True, "listeners": [listener], "rules": rules}
    body = bytes(range(256)) * 512

    def case(path, method="GET", authority="incoming.example:8443", data=b"", **headers):
        return {"path": path, "method": method, "authority": authority, "headers": headers,
                "body": base64.b64encode(data).decode()}

    cases = [case("/resource?request=2", **{"x-echo": "yes", "forwarded": "for=10.0.0.1",
                                          "x-forwarded-for": "10.0.0.1", "te": "trailers"})]
    if not reject:
        cases.extend([
            case("/upload%2Fdata?one=a%2Bb&one=c", "POST", data=body, **{"x-echo": "large upload"}),
            case("/resource", "HEAD"), case("/redirect"),
            case("/auth", "POST", "hysteria", **{"hysteria-auth": "wrong"}),
            case("/auth", "POST", "hysteria", **{"hysteria-auth": PASSWORD}),
        ])
    env = {"SKIP_SYSTEM_IPV6_CHECK": "true", "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with daemon(binary, json.dumps(config), ctl, mixed, env=env):
        output = subprocess.check_output([probe, "hysteria2-http", address, mode, str(cert)],
                                         input=json.dumps(cases), text=True, timeout=8)
    rows = [json.loads(line) for line in output.splitlines()]
    statuses = [row["status"] for row in rows]
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    if reject:
        assert statuses == [502] and not rows[0]["body"], rows
        return
    assert statuses == [200, 200, 200, 307, 200, 233], rows
    assert rows[3]["headers"].get("Location") == ["/unchanged"] and not rows[2]["body"], rows
    for idx, request_path, request_host, size, marker in (
        (0, "/resource?configured=1&request=2", "incoming.example:8443", 0, "yes"),
        (1, "/upload%2Fdata?configured=1&one=a%2Bb&one=c", "incoming.example:8443", len(body), "large upload"),
        (4, "/auth?configured=1", "hysteria", 0, ""),
    ):
        reply = rows[idx]
        received = json.loads(base64.b64decode(reply["body"]))
        assert received == {"method": cases[idx]["method"], "path": "/site%2Fbase" + request_path,
                            "host": request_host, "proto": "HTTP/2.0" if scheme == "https" else "HTTP/1.1",
                            "echo": marker, "forwarded": "", "forwardedFor": "", "bodyLen": size,
                            "bodyHash": hashlib.sha256(body if size else b"").hexdigest(),
                            "trailers": "trailers" if idx == 0 else ""}, received
        assert {name: set(values) for name, values in (reply["trailers"] or {}).items()} == {
            "X-Upstream-Trailer": {"complete"},
        }, reply
        assert "X-Remove" not in reply["headers"], reply


def exercise_gecko_configuration(binary, identity):
    cert, key = (path.read_text() for path in identity)
    diagnostic = "gecko: invalid packet size range"
    with tempfile.TemporaryDirectory(prefix="mahoro-gecko-config-") as directory:
        path = Path(directory, "config.yaml")
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        for minimum, maximum, valid in ((0, 0, True), (2048, 2048, True), (1000, 900, False),
                                        (-1, 1200, False), (0, 2049, False)):
            ctl, mixed, port = free_ports(3)
            options = {"type": "hysteria2", "name": "Gecko", "port": port, "obfs": "gecko",
                       "obfs-password": "fixture", "obfs-min-packet-size": minimum,
                       "obfs-max-packet-size": maximum}
            proxy = {**options, "server": LOOPBACK, "password": PASSWORD}
            listener = {**options, "listen": LOOPBACK, "users": {"fixture": PASSWORD},
                        "certificate": cert, "private-key": key}
            for section, entry in (("proxies", proxy), ("listeners", listener)):
                config = json.dumps({"mixed-port": mixed, section: [entry]})
                path.write_text(config)
                outcome = subprocess.run([binary, "-d", directory, "-f", path, "-t"],
                                         capture_output=True, text=True, timeout=5, env={**os.environ, **env})
                if valid or section == "listeners":
                    assert outcome.returncode == 0, (section, minimum, maximum, outcome)
                else:
                    assert outcome.returncode != 0 and f"proxy 0: {diagnostic}" in outcome.stdout + outcome.stderr, outcome
                if section == "listeners" and not valid:
                    with daemon(binary, config, ctl, mixed, env=env) as home:
                        deadline = time.monotonic() + 3
                        log = home / "process.log"
                        while diagnostic not in log.read_text() and time.monotonic() < deadline:
                            time.sleep(0.02)
                        assert diagnostic in log.read_text(), log.read_text()
                        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                            udp.bind((LOOPBACK, port))
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: Gecko configuration validation 13/13 passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--port-hopping", action="store_true")
    mode.add_argument("--subscription", action="store_true")
    mode.add_argument("--inbound", action="store_true")
    mode.add_argument("--server-ech", action="store_true")
    mode.add_argument("--cert-rotation", action="store_true")
    mode.add_argument("--ephemeral-tls", action="store_true")
    mode.add_argument("--file-masquerade", action="store_true")
    mode.add_argument("--reverse-masquerade", action="store_true")
    mode.add_argument("--gecko", action="store_true")
    parser.add_argument("--peer", help="pinned Go QUIC probe executable for TLS identity and HTTP/3 modes")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    if (args.cert_rotation or args.ephemeral_tls or args.file_masquerade or args.reverse_masquerade) and not args.peer:
        parser.error("TLS identity and masquerade modes require --peer")
    with tempfile.TemporaryDirectory(prefix="mahoro-hysteria2-outbound-") as directory, ExitStack() as stack:
        cert = certificate(directory, ech=args.server_ech)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        udp = stack.enter_context(serving(socketserver.ThreadingUDPServer((LOOPBACK, 0), socks["Echo"])))
        if args.gecko:
            binaries = [args.original, *args.binaries]
            for binary in binaries:
                exercise_gecko_configuration(binary, cert)
                for server in binaries:
                    for case in ("v4-gecko", "v6-gecko", "socks-gecko", "hop-gecko"):
                        exercise(binary, args.original, case, directory, tcp, udp, cert, server_binary=server)
            return
        if args.reverse_masquerade:
            for scheme, tls_paths in (("http", ()), ("https", cert)):
                origin = stack.enter_context(http_origin(args.peer, tls_paths))
                for framing in ("plain", "salamander"):
                    for binary in [args.original, *args.binaries]:
                        exercise_reverse_masquerade(binary, args.peer, directory, cert, origin, scheme, framing)
                        exercise_reverse_masquerade(binary, args.peer, directory, cert, origin, scheme, framing, reject=True)
                        print(f"{Path(binary).name}: {framing} {scheme} reverse masquerade 7/7 passed", flush=True)
            return
        if args.file_masquerade:
            for framing in ("plain", "salamander"):
                reference = None
                for binary in [args.original, *args.binaries]:
                    cases, responses = exercise_file_masquerade(binary, args.original, args.peer, directory,
                                                                 tcp, udp, cert, framing)
                    if reference is None:
                        reference = responses
                    for spec, expected, actual in zip(cases, reference, responses, strict=True):
                        assert expected == actual, (spec, expected[:2], actual[:2], expected[2][:140], actual[2][:140])
                    print(f"{Path(binary).name}: {framing} HTTP/3 file masquerade {len(cases)}/{len(cases)} passed", flush=True)
            return
        cases = ("hop-v4", "hop-v6", "hop-socks") if args.port_hopping else (
            "fixed-bandwidth", "v6-salamander", "dialer-proxy", "empty-alpn", "ech-mtls",
            "wrong-password", "wrong-pin",
        )
        if args.inbound:
            cases = ("fixed-bandwidth", "v6-salamander", "dialer-proxy", "mtls", "mtls-missing",
                     "wrong-password", "wrong-pin", "reload-users")
        if args.server_ech:
            cases = ("ech-mtls", "ech-v6", "ech-plain", "ech-stale", "ech-mtls-missing")
        for binary in [args.original, *args.binaries]:
            if args.ephemeral_tls:
                for framing in ("plain", "salamander"):
                    exercise_ephemeral(binary, args.original, args.peer, directory, tcp, udp, framing)
                continue
            if args.cert_rotation:
                for framing in ("plain", "salamander"):
                    exercise_rotation(binary, args.original, args.peer, directory, tcp, udp, cert, framing)
                continue
            if args.subscription:
                for over_http in (False, True):
                    exercise_subscription(binary, args.original, directory, tcp, udp, cert, over_http)
                continue
            for case in cases:
                if args.inbound or args.server_ech:
                    exercise(args.original, args.original, case, directory, tcp, udp, cert, server_binary=binary)
                else:
                    exercise(binary, args.original, case, directory, tcp, udp, cert)
            if args.server_ech:
                if binary != args.original:
                    exercise(binary, args.original, "ech-v6", directory, tcp, udp, cert, server_binary=binary)
                exercise_ech_rotation(binary, args.original, directory, tcp, udp, cert)


if __name__ == "__main__":
    main()
