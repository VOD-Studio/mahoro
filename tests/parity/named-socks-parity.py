#!/usr/bin/env python3
"""Compare named SOCKS or Mixed listeners, their routes, TLS, and live reload."""

import argparse
import base64
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
ech = runpy.run_path(str(Path(__file__).with_name("controller-ech-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]
daemon, free_ports, read, request, serving, tcp_echo, connection, closed = (
    tunnel[name] for name in ("daemon", "free_ports", "read", "request", "serving", "tcp_echo", "connection", "closed")
)


def address(port):
    return b"\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", port)


def greeting(stream, *methods):
    stream.sendall(bytes((5, len(methods), *methods)))
    return read(stream, 2)


def authenticate(stream, user, password, methods=(0, 2)):
    assert greeting(stream, *methods) == b"\x05\x02"
    stream.sendall(bytes((1, len(user))) + user + bytes((len(password),)) + password)
    return read(stream, 2)


def command(stream, target, cmd=1):
    stream.sendall(bytes((5, cmd, 0)) + address(target))
    assert read(stream, 4) == b"\x05\x00\x00\x01"
    assert read(stream, 6) == address(stream.getpeername()[1])[1:]


def expect_route(ctl, stream, network, name, listener_port, protocol, user, chain, rule, special_rule="", proxy=""):
    state = connection(ctl, stream, network, protocol)
    metadata = state["metadata"]
    assert (metadata["inboundName"], metadata["inboundPort"], metadata["type"]) == (
        name, str(listener_port), protocol,
    ), state
    assert metadata["inboundUser"] == user, state
    assert metadata["specialRules"] == special_rule and metadata["specialProxy"] == proxy, state
    assert state["chains"] == [chain] and state["rule"] == rule, state


def http_connect(stream, target_port, credentials=None):
    authority = f"{LOOPBACK}:{target_port}"
    headers = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
    if credentials:
        auth = base64.b64encode(credentials).decode()
        headers += f"Proxy-Authorization: Basic {auth}\r\n"
    stream.sendall((headers + "\r\n").encode())
    with stream.makefile("rb") as response:
        status = int(response.readline().split()[1])
        http.client.parse_headers(response)
    return status


def keepalive_timer(stream):
    local = stream.getsockname()[1]
    remote = stream.getpeername()[1]
    for _ in range(50):
        summary = subprocess.check_output(
            ["ss", "-Hton", "state", "established", f"( sport = :{remote} and dport = :{local} )"],
            text=True, timeout=3,
        )
        assert summary.count("\n") == 1, summary
        if summary.split()[1] == "0":
            return "timer:(keepalive," in summary
        time.sleep(0.02)
    raise AssertionError(f"data remained unacknowledged on the accepted socket: {summary}")


def exercise(binary, tcp, udp, identity, clients, env, kind, tcp_options):
    ctl, mixed, first, second, inherited, open_port, tls, global_port = free_ports(8)
    target_tcp, target_udp = tcp.server_address[1], udp.server_address[1]
    cert, key = identity
    ca, (client, client_key), _ = clients
    base = f"""mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
keep-alive-idle: 29
keep-alive-interval: 17
authentication: ["global:secret"]
lan-disallowed-ips: ["127.0.0.2/32"]
skip-auth-prefixes: ["127.0.0.3/32"]
proxies:
  - {{name: ByRule, type: direct}}
  - {{name: Forced, type: direct}}
rules:
  - IN-NAME,Inherited,DIRECT
  - MATCH,REJECT
sub-rules:
  selected:
    - IN-USER,local,ByRule
    - NETWORK,UDP,ByRule
    - MATCH,REJECT
  deny: ["MATCH,REJECT"]
"""
    template = {"type": kind, "listen": LOOPBACK}
    listeners = [
        template | {"name": "Local", "port": f"{second}/{first}", "rule": "selected",
                    "users": [{"username": "local", "password": "before"}]},
        template | {"name": "Inherited", "port": inherited},
        template | {"name": "Open", "port": open_port, "udp": False, "users": [], "proxy": "Forced", "rule": "deny"},
        template | {"name": "TLS", "port": tls, "users": [], "proxy": "Forced",
                    "certificate": "server.pem", "private-key": "server.key",
                    "client-auth-type": "require-and-verify", "client-auth-cert": "client-ca.pem"},
    ]

    def config(entries):
        global_listener = f"socks-port: {global_port}\n" if tcp_options else ""
        return base + global_listener + "listeners: " + json.dumps(entries) + "\n"

    def connect(port, source=LOOPBACK):
        return socket.create_connection((LOOPBACK, port), timeout=3, source_address=(source, 0))

    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes(), "client-ca.pem": ca.read_bytes()}
    with daemon(str(binary), config(listeners), ctl, mixed, fixtures, env=env) as home, ExitStack() as routed:
        deadline = time.monotonic() + 5
        while True:
            try:
                with ExitStack() as opening:
                    existing = opening.enter_context(connect(first, "127.0.0.2"))
                    assert authenticate(existing, b"local", b"before") == b"\x01\x00"
                    command(existing, target_tcp)
                    tcp_echo(existing, b"T", b"named and authenticated")
                    routed.enter_context(opening.pop_all())
                break
            except (AssertionError, OSError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        if tcp_options:
            assert keepalive_timer(existing)
            with connect(global_port) as stream:
                assert authenticate(stream, b"global", b"secret") == b"\x01\x00"
                assert keepalive_timer(stream)
        expect_route(ctl, existing, "tcp", "Local", first, "Socks5", "local", "ByRule", "InUser", "selected")

        with connect(second, "127.0.0.3") as stream:
            assert authenticate(stream, b"local", b"before", methods=(0,)) == b"\x01\x00"
            command(stream, target_tcp)
            tcp_echo(stream, b"T", b"server selected configured authentication")
        with connect(second) as stream:
            assert authenticate(stream, b"global", b"secret", methods=(0,)) == b"\x01\x01"
        with connect(inherited, "127.0.0.2") as stream:
            try:
                stream.sendall(b"\x05\x01\x00")
                assert stream.recv(2) == b""
            except ConnectionResetError:
                pass
        for source in (LOOPBACK, "127.0.0.3"):
            with connect(inherited, source) as stream:
                user = "global" if source == LOOPBACK else ""
                if user:
                    assert authenticate(stream, b"global", b"secret") == b"\x01\x00"
                else:
                    assert greeting(stream, 0) == b"\x05\x00"
                command(stream, target_tcp)
                tcp_echo(stream, b"T", b"inherited policy")
                expect_route(ctl, stream, "tcp", "Inherited", inherited, "Socks5", user, "DIRECT", "InName")

        with connect(open_port, "127.0.0.2") as stream:
            stream.sendall(b"\x04\x01" + address(target_tcp)[-2:] + socket.inet_aton(LOOPBACK) + b"ident\x00")
            assert read(stream, 8)[:2] == b"\x00\x5a"
            tcp_echo(stream, b"T", b"SOCKS4 with explicit empty users")
            expect_route(ctl, stream, "tcp", "Open", open_port, "Socks4", "ident", "Forced", "", "deny", "Forced")

        with connect(open_port, "127.0.0.2") as stream:
            assert authenticate(stream, b"ident", b"unused", methods=(2,)) == b"\x01\x00"
            command(stream, target_tcp)
            tcp_echo(stream, b"T", b"SOCKS5 password-only greeting with explicit empty users")
            expect_route(ctl, stream, "tcp", "Open", open_port, "Socks5", "ident", "Forced", "", "deny", "Forced")

        for unsupported in (2, 0x80):
            with connect(open_port) as stream:
                assert greeting(stream, 0) == b"\x05\x00"
                stream.sendall(bytes((5, unsupported, 0)) + address(target_tcp))
                assert stream.recv(1) == b""

        context = ssl.create_default_context(cafile=str(cert))
        context.load_cert_chain(client, client_key)
        with connect(tls) as raw, context.wrap_socket(raw, server_hostname=ech["INNER"]) as stream:
            assert greeting(stream, 0) == b"\x05\x00"
            command(stream, target_tcp)
            tcp_echo(stream, b"T", b"SOCKS over mutually authenticated TLS")

        if kind == "mixed":
            with connect(second) as stream:
                assert http_connect(stream, target_tcp, b"local:before") == 200
                tcp_echo(stream, b"T", b"HTTP CONNECT on the SOCKS port")
                expect_route(ctl, stream, "tcp", "Local", second, "HTTPS", "local", "ByRule", "InUser", "selected")
            with connect(second, "127.0.0.3") as stream:
                assert http_connect(stream, target_tcp) == 407
            with connect(second) as stream:
                assert http_connect(stream, target_tcp, b"global:secret") == 403
            with connect(tls) as raw, context.wrap_socket(raw, server_hostname=ech["INNER"]) as stream:
                assert http_connect(stream, target_tcp) == 200
                tcp_echo(stream, b"T", b"HTTP CONNECT on the TLS SOCKS port")
                expect_route(ctl, stream, "tcp", "TLS", tls, "HTTPS", "", "Forced", "", proxy="Forced")

        with connect(second) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
            assert authenticate(control, b"local", b"before") == b"\x01\x00"
            command(control, 0, cmd=3)
            datagram.settimeout(3)
            datagram.bind(("127.0.0.2", 0))
            framing = b"\x00\x00\x00" + address(target_udp)
            payload = b"named UDP relay"
            datagram.sendto(framing + payload, (LOOPBACK, second))
            reply, sender = datagram.recvfrom(1024)
            assert sender == (LOOPBACK, second)
            assert reply[:len(framing) + 1] == framing + b"U" and reply[len(framing) + 3:] == payload
            expect_route(ctl, datagram, "udp", "Local", second, "Socks5", "", "ByRule", "Network", "selected")

            datagram.sendto(framing + payload, (LOOPBACK, first))
            same_session, sender = datagram.recvfrom(1024)
            assert sender == (LOOPBACK, first) and same_session == reply

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as no_udp:
            no_udp.bind((LOOPBACK, open_port))

        check = tunnel["check_config"]
        check(str(binary), home, config(listeners), env=env)
        malformed = config([listeners[0] | {"udp": "yes"}])
        error = "listener 0: 'udp' expected type 'bool', got unconvertible type 'string'"
        check(str(binary), home, malformed, error, env=env)
        bad = request(ctl, "PUT", "/configs", {"payload": malformed})
        assert bad[0] == 400 and bad[2] == {"message": error}, bad

        updated = [listeners[0] | {"port": second, "udp": False,
                                  "users": [{"username": "local", "password": "after"}]}, listeners[1]]
        result = request(ctl, "PUT", "/configs", {"payload": config(updated)})
        assert result[0] == 204, result
        closed(first)
        closed(open_port)
        tcp_echo(existing, b"T", b"connection survived listener replacement")
        with connect(second) as stream:
            assert authenticate(stream, b"local", b"before") == b"\x01\x01"
        with connect(second) as stream:
            assert authenticate(stream, b"local", b"after") == b"\x01\x00"
            command(stream, target_tcp)
            tcp_echo(stream, b"T", b"updated listener")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as no_udp:
            no_udp.bind((LOOPBACK, second))
    if tcp_options:
        disabled = config([listeners[2]]) + "disable-keep-alive: true\n"
        with daemon(str(binary), disabled, ctl, mixed, env=env):
            for port in (global_port, open_port):
                with connect(port) as stream:
                    # The top-level listener uses the global authentication store.
                    if port == global_port:
                        assert authenticate(stream, b"global", b"secret") == b"\x01\x00"
                    else:
                        assert greeting(stream, 0) == b"\x05\x00"
                    assert not keepalive_timer(stream)
    print(f"{binary}: named {kind} TLS, TCP and UDP routes, authentication, and reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--kind", choices=("socks", "mixed"), default="socks")
    parser.add_argument("--tcp-options", action="store_true", help="verify accepted keepalive timers with Linux ss")
    args = parser.parse_args()
    tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
    udp = socketserver.ThreadingUDPServer((LOOPBACK, 0), tunnel["UdpEcho"])
    tcp.daemon_threads = True
    tcp.tag, udp.tag = b"T", b"U"
    with tempfile.TemporaryDirectory(prefix="mahoro-named-socks-") as directory, serving(tcp), serving(udp):
        root = Path(directory)
        identity = ech["certificate"](root, "proxy")
        clients = ech["mtls"]["credentials"](root)
        binaries = [args.original, args.build]
        if args.front_door:
            binaries.append(args.front_door)
        for binary in binaries:
            fallback = root / "fallback.jsonl"
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
            exercise(binary.resolve(), tcp, udp, identity, clients, env, args.kind, args.tcp_options)
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
