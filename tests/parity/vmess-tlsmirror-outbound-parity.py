#!/usr/bin/env python3
"""Compare VMess TLSMirror clients and named listeners against pinned mihomo."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
vmess = runpy.run_path(str(CASES / "vmess-inbound-parity.py"))
LOOPBACK, UUID, daemon, serving, free_ports, config, request, flows, inspect = (
    vmess[name]
    for name in ("LOOPBACK", "UUID", "daemon", "serving", "free_ports", "config", "request", "flows", "inspect")
)
mux, udp = vmess["mux"], vmess["udp"]
KEY = base64.b64encode(bytes(range(32))).decode()
REPLACEMENT_KEY = base64.b64encode(bytes(reversed(range(32)))).decode()
KCP = {"tti": 20, "seed": "mahoro-tlsmirror-outbound", "header": "dtls"}


def node(name, port):
    return {
        "type": "vmess", "name": name, "server": LOOPBACK, "port": port,
        "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", "udp": True, "tls": True,
        "servername": "localhost", "tlsmirror-opts": {"primary-key": KEY},
    }


def check_configs(binary):
    proxy = node("Mirror", 33224)
    options = proxy["tlsmirror-opts"]
    variants = (
        ({}, True),
        ({"tls": False}, False),
        ({"tls": False, "tlsmirror-opts": {}}, True),
        ({"tlsmirror-opts": options | {"primary-key": "invalid"}}, True),
        ({"tlsmirror-opts": options | {"explicit-nonce-ciphersuites": ["0xc02b", None]}}, True),
        ({"tlsmirror-opts": options | {"explicit-nonce-ciphersuites": "0xc02b"}}, False),
        ({"tlsmirror-opts": options | {"transport-layer-padding": True}}, False),
        ({"tlsmirror-opts": options | {"defer-instance-derived-write-time": []}}, False),
        ({"shadow-tls-opts": {"version": 2, "password": "fixture"}}, False),
        ({"restls-opts": {"password": "fixture", "version-hint": "tls13"}}, False),
        ({"reality-opts": {"public-key": KEY.rstrip("=")}}, False),
        ({"network": "mkcp"}, True),
        ({"network": "mekya"}, True),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-tlsmirror-config-") as home:
        path = Path(home, "config.yaml")
        for changes, valid in variants:
            path.write_text(json.dumps({"proxies": [proxy | changes]}))
            result = subprocess.run([binary, "-d", home, "-f", str(path), "-t"],
                                    capture_output=True, text=True, timeout=5)
            assert (result.returncode == 0) == valid, (binary, changes, result.stdout, result.stderr)
    print(f"{binary}: {len(variants)} VMess TLSMirror config cases passed", flush=True)


def start_cover(stack, peer, profile, *client_auth, command="cover"):
    process = subprocess.Popen([peer, command, profile, *client_auth],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    stack.callback(process.wait, 5)
    stack.callback(process.stdin.close)
    stack.callback(process.stdout.close)
    address = process.stdout.readline().decode().strip()
    cert = base64.b64decode(process.stdout.readline()).decode()
    return process, address, hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()


def cover(stack, peer, profile, *client_auth):
    _, address, pin = start_cover(stack, peer, profile, *client_auth)
    return address, pin


def profiles(ports, covers, hop):
    listeners, proxies = [], []
    for name, port in zip(("TCP", "WebSocket", "HTTPUpgrade", "gRPC", "mKCP", "Mekya", "Chained"),
                          ports, strict=True):
        tls12 = name in ("HTTPUpgrade", "mKCP")
        address, fingerprint = covers["tls12" if tls12 else "ca" if name == "TCP" else "modern"]
        options = {"primary-key": KEY}
        if name != "TCP":
            options.update({"sequence-watermarking-enabled": True, "transport-layer-padding": {"enabled": True},
                            "defer-instance-derived-write-time": {
                                "base-nanoseconds": 5_000_000, "uniform-random-multiplier-nanoseconds": 1_000_000,
                            }})
        if tls12:
            options["explicit-nonce-ciphersuites"] = [49195]
        listener = {"name": name, "type": "vmess", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "inside", "uuid": UUID, "alterId": 16}],
                    "tlsmirror-config": options | {"dest": address, "proxy": "DIRECT"}}
        proxy = node(name, port) | {
            "tlsmirror-opts": options, "fingerprint": fingerprint, "name-cert-verify": "localhost",
        }
        if name == "TCP":
            proxy["servername"] = "outer.test"
        elif name in ("WebSocket", "HTTPUpgrade"):
            listener["ws-path"] = "/mirror/"
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/mirror/session", "v2ray-http-upgrade": name == "HTTPUpgrade",
                                "headers": {"Host": "inner.test"},
                                "max-early-data": 8, "early-data-header-name": "Sec-WebSocket-Protocol"}
            proxy["alpn"] = ["http/1.1"]
        elif name == "gRPC":
            listener["grpc-service-name"] = "Mirror"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Mirror", "max-connections": 1}
        elif name == "mKCP":
            listener["mkcp-config"] = KCP | {"enable": True}
            proxy.update({"network": "mkcp", "mkcp-opts": KCP, "alterId": 1})
        elif name == "Mekya":
            listener["mekya-config"] = {
                "enable": True, "max-write-duration-ms": 90, "max-write-size": 4096,
                "max-simultaneous-write-connection": 5, "packet-writing-buffer": 256, "kcp": KCP,
            }
            proxy.update({"network": "mekya", "mekya-opts": {
                "url": "https://local-mekya.test/mirror", "h2-pool-size": 2, "max-request-size": 4096,
                "max-write-delay": 4, "polling-interval-initial": 20, "kcp": KCP,
            }})
        elif name == "Chained":
            proxy["dialer-proxy"] = "Hop"
        listeners.append(listener)
        proxies.append(proxy)
    proxies.extend([
        proxies[0] | {"name": "WrongCertificate", "name-cert-verify": "wrong.test"},
        proxies[0] | {"name": "WrongFingerprint", "fingerprint": "00" * 32},
        proxies[0] | {"name": "InvalidKey", "tlsmirror-opts": {"primary-key": "invalid"}},
        {"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop},
    ])
    return listeners, proxies


def select(ctl, name):
    assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204


def tls_echo(stack, listener, version):
    raw = stack.enter_context(socket.create_connection((LOOPBACK, listener["port"]), timeout=5))
    context = ssl._create_unverified_context()
    context.minimum_version = context.maximum_version = version
    conn = stack.enter_context(context.wrap_socket(raw, server_hostname="localhost"))
    assert conn.version() == ("TLSv1.2" if version == ssl.TLSVersion.TLSv1_2 else "TLSv1.3")
    message = b"ordinary TLS reaches its upstream"
    conn.sendall(message)
    assert mux["read"](conn, len(message)) == message
    return conn


def upstream_uses(control, address, proxy):
    port = address.rsplit(":", 1)[1]
    return any(row["metadata"]["destinationPort"] == port and row["metadata"]["type"] == "Inner"
               and row["chains"] == [proxy] for row in flows(control))


def assert_closed(conn):
    conn.settimeout(2)
    try:
        conn.sendall(b"after key reload")
        assert conn.recv(32) == b""
    except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
        pass


def exercise(client, server, covers, tcp, target, *, inbound=False):
    ctl, mixed, remote_ctl, remote_mixed, hop_ctl, hop_mixed, conflict, *ports = free_ports(14)
    listeners, proxies = profiles(ports, covers, hop_mixed)
    server_proxies = []
    relay_rules = ["IN-USER,inside,DIRECT", "MATCH,REJECT"]
    hop_rules = [f"DST-PORT,{ports[-1]},DIRECT", "MATCH,REJECT"]
    if inbound:
        cover_port = covers["ca"][0].rsplit(":", 1)[1]
        relay_rules.insert(1, f"DST-PORT,{cover_port},DIRECT")
        listeners[0]["tlsmirror-config"].pop("proxy")
        listeners[-1]["tlsmirror-config"]["proxy"] = "Cover"
        server_proxies.append({"name": "Cover", "type": "socks5", "server": LOOPBACK, "port": hop_mixed})
        hop_rules.insert(1, f'DST-PORT,{covers["modern"][0].rsplit(":", 1)[1]},DIRECT')
        conflict_listener = listeners[0] | {"name": "Conflict", "port": conflict, "shadow-tls": {
            "enable": True, "version": 1, "handshake": {"dest": covers["ca"][0]},
        }}
        replacement = proxies[0] | {"name": "Replacement", "tlsmirror-opts": {"primary-key": REPLACEMENT_KEY}}
        proxies.insert(-1, replacement)
    else:
        conflict_listener = None

    def relay():
        active = listeners + ([conflict_listener] if conflict_listener else [])
        return config(remote_mixed, listeners=active, proxies=server_proxies, rules=relay_rules)

    outgoing = config(mixed, proxies=proxies, rules=["MATCH,Route"], **{
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": [proxy["name"] for proxy in proxies[:-1]]}],
    })
    hop = config(hop_mixed, rules=hop_rules)
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-tlsmirror-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        remote_home = stack.enter_context(daemon(server, relay(), remote_ctl, remote_mixed, env=env))
        stack.enter_context(daemon(server, hop, hop_ctl, hop_mixed, env=env))
        stack.enter_context(daemon(client, outgoing, ctl, mixed, env=env))
        if conflict_listener:
            with socket.socket() as probe:
                probe.settimeout(1)
                assert probe.connect_ex((LOOPBACK, conflict)) != 0
            log = (remote_home / "process.log").read_text()
            assert "security modes are mutually exclusive: tlsmirror, shadow-tls" in log, log
        for listener in listeners:
            name = listener["name"]
            select(ctl, name)
            with mux["grpc"]["tunnel"](mixed, tcp, b"VMess over TLSMirror") as conn, ExitStack() as association:
                payload = bytes(range(256)) * 512
                conn.sendall(payload)
                assert mux["read"](conn, len(payload)) == payload
                inspect(remote_ctl, "tcp", name, "inside", tcp)
                sock = udp["start_client"](association, seconds=5)
                address = udp["target"](LOOPBACK, target)
                source = udp["exchange"](sock, mixed, address, bytes(range(251)) * 5)
                assert udp["exchange"](sock, mixed, address, b"another VMess datagram") == source
                inspect(remote_ctl, "udp", name, "inside", target)
                if name == "Chained":
                    assert any(row["metadata"]["destinationPort"] == str(ports[-1]) for row in flows(hop_ctl))
                    if inbound:
                        assert upstream_uses(remote_ctl, covers["modern"][0], "Cover")
            assert request(remote_ctl, "DELETE", "/connections")[0] == 204
            print(f"{client} -> {server}: {name} TCP and UDP passed", flush=True)
        for name in ("WrongCertificate", "WrongFingerprint", "InvalidKey"):
            select(ctl, name)
            vmess["brutal"]["failed_tunnel"](mixed, tcp)
        print(f"{client} -> {server}: 3 TLSMirror rejection cases passed", flush=True)
        if inbound:
            with ExitStack() as open_connections:
                tls_echo(open_connections, listeners[2], ssl.TLSVersion.TLSv1_2)
                cover_connection = tls_echo(open_connections, listeners[0], ssl.TLSVersion.TLSv1_3)
                assert upstream_uses(remote_ctl, covers["ca"][0], "DIRECT")
                assert not any(row["metadata"]["type"] == "Vmess" for row in flows(remote_ctl))
                select(ctl, "TCP")
                wire = open_connections.enter_context(mux["grpc"]["tunnel"](mixed, tcp, b"before key reload"))
                listeners[0]["tlsmirror-config"]["primary-key"] = REPLACEMENT_KEY
                assert request(remote_ctl, "PUT", "/configs", {"payload": relay()})[0] == 204
                assert_closed(wire)
                assert_closed(cover_connection)
                select(ctl, "Replacement")
                with mux["grpc"]["tunnel"](mixed, tcp, b"after key reload"):
                    inspect(remote_ctl, "tcp", "TCP", "inside", tcp)
                tls_echo(open_connections, listeners[0], ssl.TLSVersion.TLSv1_3)
            print(f"{client} -> {server}: ordinary TLS forwarding, conflicts and key reload passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), client


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--inbound", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    clients = [str(Path(binary).resolve()) for binary in (args.original, args.build, args.front_door) if binary]
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-tlsmirror-peer-") as home, ExitStack() as stack:
        peer = str(Path(home, "peer"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                        str(CASES.parent / "fixtures/tlsmirror-stream-probe.go")],
                       cwd=ROOT / "reference/mihomo", check=True)
        covers = {profile: cover(stack, peer, profile) for profile in ("modern", "tls12", "ca")}
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        datagrams = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        if args.inbound:
            for binary in clients:
                exercise(original, binary, covers, echo, datagrams, inbound=True)
            if args.build:
                native = str(Path(args.build).resolve())
                exercise(native, native, covers, echo, datagrams, inbound=True)
        else:
            for binary in clients:
                check_configs(binary)
                exercise(binary, original, covers, echo, datagrams)


if __name__ == "__main__":
    main()
