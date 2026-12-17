#!/usr/bin/env python3
"""Exercise named Trojan listeners with an independent wire client."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import struct
import tempfile
import time


CASES = Path(__file__).resolve().parent
tunnel = runpy.run_path(str(CASES / "tunnel-inbound-parity.py"))
mtls = runpy.run_path(str(CASES / "controller-mtls-parity.py"))
daemon, free_ports, read, request, serving, tcp_echo, connection = (
    tunnel[name] for name in ("daemon", "free_ports", "read", "request", "serving", "tcp_echo", "connection")
)
target = tunnel["socks"]["target"]
LOOPBACK = tunnel["LOOPBACK"]


def connect(port, context=None):
    stream = socket.create_connection((LOOPBACK, port), timeout=4, source_address=("127.0.0.2", 0))
    if context is None:
        return stream
    try:
        return context.wrap_socket(stream, server_hostname="localhost")
    except Exception:
        stream.close()
        raise


def handshake(stream, password, address, command=1):
    key = hashlib.sha224(password.encode()).hexdigest().encode()
    stream.sendall(key + b"\r\n" + bytes([command]) + address + b"\r\n")


def datagram(address, payload):
    return address + struct.pack("!H", len(payload)) + b"\r\n" + payload


def udp_reply(stream, address, payload, tag):
    assert read(stream, len(address)) == address
    length, delimiter = struct.unpack("!H2s", read(stream, 4))
    assert delimiter == b"\r\n"
    data = read(stream, length)
    assert data[:1] == tag and data[3:] == payload, data
    return struct.unpack("!H", data[1:3])[0]


def udp(stream, address, payload, tag):
    stream.sendall(datagram(address, payload))
    return udp_reply(stream, address, payload, tag)


def expect_route(ctl, stream, network, name, user, chain, rule, special_rule="", proxy=""):
    state = connection(ctl, stream, network, "Trojan")
    metadata = state["metadata"]
    assert (metadata["inboundName"], metadata["inboundPort"], metadata["inboundUser"]) == (
        name, str(stream.getpeername()[1]), user,
    ), state
    assert (metadata["specialRules"], metadata["specialProxy"]) == (special_rule, proxy), state
    assert state["chains"] == [chain] and state["rule"] == rule, state
    return state


def expect_closed(stream):
    try:
        assert stream.recv(1) == b""
    except (ConnectionResetError, ssl.SSLError):
        pass


def exercise(binary, tcp, udp_ports, identity, authorized, verify_expiry):
    ctl, mixed, raw, second, secure, disabled = free_ports(6)
    cert, key, ca = identity
    cert_client, key_client = authorized
    config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
authentication: ["global:secret"]
lan-disallowed-ips: ["127.0.0.2/32"]
hosts:
  trojan-target.test: {LOOPBACK}
proxies:
  - {{name: ByUser, type: direct}}
  - {{name: Forced, type: direct}}
rules: ["MATCH,REJECT"]
sub-rules:
  allowed: ["IN-USER,local,ByUser", "MATCH,REJECT"]
"""
    base = {"type": "trojan", "listen": LOOPBACK}
    auth = [{"username": "local", "password": "before"}, {"password": "anonymous"}]
    listeners = [
        base | {"name": "Local", "port": f"{raw}/{second}", "allow-insecure": True, "users": auth, "rule": "allowed",
                "shadow-tls": {"enable": False, "handshake": {"dest": "localhost:443"},
                               "handshake-for-server-name": {"localhost": {"dest": "localhost:443"}},
                               "users": [{"name": "unused", "password": "unused"}]},
                "res-tls": {"enable": 0, "dest": "localhost:443", "password": "unused"}},
        base | {"name": "TLS", "port": secure, "users": auth, "proxy": "Forced", "certificate": "server.pem",
                "private-key": "server.key", "client-auth-cert": "client-ca.pem",
                "jls-config": {"enable": None, "dest": "localhost:443", "alpn": ["h2"],
                               "users": [{"username": "unused", "password": "unused"}]},
                "reality-config": {"dest": "localhost:443", "private-key": "", "short-id": [],
                                   "server-names": ["localhost"], "limit-fallback-upload": {"after-bytes": 0}}},
        base | {"name": "Disabled", "port": disabled, "users": auth},
    ]

    def body(entries):
        return config + "listeners: " + json.dumps(entries) + "\n"

    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes(), "client-ca.pem": ca.read_bytes()}
    client_context = ssl.create_default_context(cafile=str(cert))
    client_context.load_cert_chain(cert_client, key_client)
    missing_cert = ssl.create_default_context(cafile=str(cert))
    plain_target = target(LOOPBACK, tcp)
    domain_target = target("trojan-target.test", tcp)
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, body(listeners), ctl, mixed, fixtures, env=env) as home:
            tunnel["check_config"](binary, home, body(listeners), env=env)
            for invalid, error in (
                (base | {"name": "bad"}, "'' has unset fields: users"),
                (base | {"name": "bad", "users": [{"username": "missing-password"}]},
                 "'users[0]' has unset fields: password"),
                (base | {"name": "bad", "users": [], "allow-insecure": "other"},
                 "'allow-insecure' expected type 'bool', got unconvertible type 'string'"),
            ):
                tunnel["check_config"](binary, home, body([invalid]), "listener 0: " + error, env=env)
            tunnel["closed"](disabled)

            with connect(raw) as client:
                handshake(client, "before", domain_target)
                tcp_echo(client, b"T", b"authenticated TCP")
                entry = expect_route(ctl, client, "tcp", "Local", "local", "ByUser", "InUser", "allowed")
                assert entry["metadata"]["host"] == "trojan-target.test", entry

                with connect(second) as association, connect(second) as other:
                    first, followup = udp_ports
                    handshake(association, "before", first, command=3)
                    handshake(other, "before", first, command=3)
                    source = udp(association, first, b"one", b"A")
                    assert udp(association, first, b"", b"A") == source
                    assert udp(association, followup, b"second target", b"B") == source
                    assert udp(other, first, b"independent", b"A") != source
                    tracked = expect_route(ctl, association, "udp", "Local", "local", "ByUser", "InUser", "allowed")
                    assert (tracked["upload"], tracked["download"]) == (16, 25), tracked
                    pending = datagram(first, b"after close")
                    association.sendall(pending[:5])
                    assert request(ctl, "DELETE", "/connections/" + tracked["id"])[0] == 204
                    association.sendall(pending[5:])
                    udp_reply(association, first, b"after close", b"A")
                    renewed = expect_route(ctl, association, "udp", "Local", "local", "ByUser", "InUser", "allowed")
                    assert renewed["id"] != tracked["id"], renewed

                with connect(second) as retiring:
                    handshake(retiring, "before", udp_ports[0], command=3)
                    udp(retiring, udp_ports[0], b"retained route", b"A")
                    started = time.monotonic()
                    retained = expect_route(ctl, retiring, "udp", "Local", "local", "ByUser", "InUser", "allowed")

                def still_tracked():
                    status, _, info = request(ctl, "GET", "/connections")
                    assert status == 200, info
                    return any(row["id"] == retained["id"] for row in info["connections"] or [])

                time.sleep(0.15)
                assert still_tracked(), retained
                if not verify_expiry:
                    assert request(ctl, "DELETE", "/connections/" + retained["id"])[0] == 204
                    assert not still_tracked()

                for password in ("anonymous", "wrong", "secret"):
                    with connect(raw) as denied:
                        handshake(denied, password, plain_target)
                        expect_closed(denied)

                with connect(secure, client_context) as protected:
                    handshake(protected, "anonymous", plain_target)
                    tcp_echo(protected, b"T", b"mutually authenticated TLS")
                    expect_route(ctl, protected, "tcp", "TLS", "", "Forced", "", proxy="Forced")

                try:
                    with connect(secure, missing_cert) as denied:
                        handshake(denied, "before", plain_target)
                        expect_closed(denied)
                except ssl.SSLError:
                    pass

                changed = [listeners[0] | {"users": [{"username": "local", "password": "after"}]}] + listeners[1:]
                assert request(ctl, "PUT", "/configs", {"payload": body(changed)})[0] == 204
                tcp_echo(client, b"T", b"existing session")
                with connect(second) as stale:
                    handshake(stale, "before", plain_target)
                    expect_closed(stale)
                with connect(second) as fresh:
                    handshake(fresh, "after", plain_target)
                    tcp_echo(fresh, b"T", b"updated credentials")

            if verify_expiry:
                while still_tracked() and time.monotonic() - started < 65:
                    time.sleep(0.5)
                elapsed = time.monotonic() - started
                assert 59 <= elapsed < 65 and not still_tracked(), (elapsed, retained)
                print(f"{binary}: UDP idle expiry after {elapsed:.1f}s", flush=True)

        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: Trojan inbound TCP, UDP, routing, authentication, mTLS and reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--verify-expiry", action="store_true", help="wait for the UDP association's idle timeout")
    args = parser.parse_args()
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trojan-tls-")))
        cert, key = stack.enter_context(mtls["provider"]["loopback_certificate"]("localhost"))
        ca, authorized, _ = mtls["credentials"](home)
        tcp_server = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
        tcp_server.tag = b"T"
        tcp = stack.enter_context(serving(tcp_server))
        udp_targets = []
        for tag in (b"A", b"B"):
            server = socketserver.UDPServer((LOOPBACK, 0), tunnel["UdpEcho"])
            server.tag = tag
            udp_targets.append(stack.enter_context(serving(server)))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), tcp,
                         [target(LOOPBACK, endpoint) for endpoint in udp_targets],
                         (cert, key, ca), authorized, args.verify_expiry)


if __name__ == "__main__":
    main()
