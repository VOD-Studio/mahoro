#!/usr/bin/env python3
"""Compare browser ClientHellos on ShadowTLS v2/v3 carriers outside Gun against pinned mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import runpy
import socketserver
import tempfile


CASES = Path(__file__).resolve().parent
gun = runpy.run_path(str(CASES / "gun-fingerprint-parity.py"))
tls, shadow, udp, layers, proxy_client = (
    gun[name] for name in ("tls", "shadow", "udp", "layers", "proxy_client")
)
LOOPBACK, UUID, daemon, free_ports, request, serving = (
    gun[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving")
)
SECRET = gun["SECRET"]
PSK = "shadowtls-browser-psk"
WS_PATH = "/browser"
MESSAGE = b"shadow-tls browser round trip"
CARRIERS = {
    "trojan-tcp": ("trojan", "tcp"),
    "trojan-ws": ("trojan", "ws"),
    "vmess-tcp": ("vmess", "tcp"),
    "vmess-ws": ("vmess", "ws"),
    "vless-tcp": ("vless", "tcp"),
    "vless-ws": ("vless", "ws"),
    "ss-plugin": ("ss", "tcp"),
    "snell-plugin": ("snell", "tcp"),
}
PROFILES = {
    "shadow2": ("chrome", "firefox", "safari", "ios", "firefox120", "android"),
    "shadow3": ("chrome", "firefox", "safari", "ios", "firefox120", "safari16"),
}


def endpoints(kind, network, version):
    """Returns the pinned listener fields and the client fields for one carrier."""
    outer = {"version": version, "password": SECRET}
    if kind == "ss":
        return ({"type": "shadowsocks", "cipher": "aes-128-gcm", "password": SECRET},
                {"type": "ss", "cipher": "aes-128-gcm", "password": SECRET, "udp-over-tcp": True,
                 "plugin": "shadow-tls", "plugin-opts": {"host": "localhost", **outer}})
    if kind == "snell":
        return ({"type": "snell", "psk": PSK, "version": 3},
                {"type": "snell", "psk": PSK, "version": 3,
                 "obfs-opts": {"mode": "shadow-tls", "host": "localhost", **outer}})
    credentials = {"password": SECRET} if kind == "trojan" else {"uuid": UUID}
    listener = {"type": kind, "users": [{"username": "browser", **credentials}]}
    client = {"type": kind, **credentials, "shadow-tls-opts": outer}
    if kind == "trojan":
        client["sni"] = "localhost"
    else:
        client.update({"tls": True, "servername": "localhost"})
    if kind == "vmess":
        client.update({"cipher": "aes-128-gcm", "alterId": 0})
    if network == "ws":
        listener["ws-path"] = WS_PATH
        client.update({"network": "ws", "ws-opts": {"path": WS_PATH}})
    return listener, client


def browser_cases(binary, backend, kind, network, carrier, profiles, target, echo, cert):
    ctl, mixed = free_ports(2)
    _, client = endpoints(kind, network, int(carrier[-1]))
    base = {"server": LOOPBACK, "udp": True, **client}
    with ExitStack() as stack:
        home = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-shadowtls-browser-"))
        fallback = Path(home, "fallback.log")
        captures, proxies = {}, []
        for profile in profiles:
            capture, port = tls["capture_client_hello"](stack, backend, profile)
            # WebSocket carriers append an http/1.1 ALPN extension to Android's fixed order.
            capture.standard_order = carrier == "shadow3" or (network == "ws" and profile == "android")
            captures[profile] = capture
            proxies.append(base | {"name": profile, "port": port, "client-fingerprint": profile})
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "proxies": proxies,
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": list(profiles)}],
            "rules": ["MATCH,Route"], "tls": {"custom-certifactes": [cert.read_text()]},
        }
        stack.enter_context(daemon(binary, json.dumps(settings), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        observed = {}
        for profile in profiles:
            assert request(ctl, "PUT", "/proxies/Route", {"name": profile})[0] == 204
            with proxy_client(mixed, target, "socks5") as conn:
                conn.sendall(MESSAGE)
                try:
                    observed[profile], _ = captures[profile].hellos.get(timeout=5)
                    assert tls["mux"]["read"](conn, len(MESSAGE)) == MESSAGE
                except (AssertionError, OSError, queue.Empty) as error:
                    raise AssertionError(f"{binary}: {kind}/{network}/{carrier} {profile} TCP failed") from error
            with ExitStack() as association:
                sock = udp["start_client"](association, seconds=5)
                udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"shadow-tls browser udp")
            # Every new carrier offers the same preset.
            assert captures[profile].hellos.empty() or all(
                hello == observed[profile] for hello, _ in iter_queue(captures[profile].hellos)
            ), (binary, kind, network, carrier, profile)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return observed


def iter_queue(items):
    while True:
        try:
            yield items.get_nowait()
        except queue.Empty:
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--carrier", action="append", choices=CARRIERS)
    parser.add_argument("--version", action="append", choices=PROFILES)
    parser.add_argument("--profile", action="append")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]
    total = 0
    for name in args.carrier or CARRIERS:
        kind, network = CARRIERS[name]
        for carrier in args.version or PROFILES:
            profiles = tuple(profile for profile in PROFILES[carrier]
                             if not args.profile or profile in args.profile)
            if not profiles:
                continue
            with ExitStack() as stack:
                cert = shadow["trojan"]["mtls"]["provider"]["loopback_certificate"]
                identity = stack.enter_context(cert("localhost"))
                cover = shadow["handshake_server"](stack, identity, handler=gun["restls"]["restls"]["Cover"])
                cover.sessions = queue.Queue()
                if carrier == "shadow2":
                    # Pinned Go can pass late TLS 1.3 tickets to the inner protocol.
                    cover.context.num_tickets = 0
                tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
                    (LOOPBACK, 0), shadow["h2"]["shared"]["TcpEcho"],
                )))
                echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                ctl, mixed, backend = free_ports(3)
                inbound, _ = layers(carrier, cover.server_address[1])
                listener, _ = endpoints(kind, network, int(carrier[-1]))
                listener.update({"name": "Shadow", "listen": LOOPBACK, "port": backend, "udp": True, **inbound})
                cert_file, key_file = identity
                settings = {"mixed-port": mixed, "mode": "direct", "log-level": "warning", "listeners": [listener]}
                server_files = {"cert.pem": cert_file.read_bytes(), "key.pem": key_file.read_bytes()}
                stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed, server_files))
                compared = browser_cases(original, backend, kind, network, carrier, profiles, tcp, echo, cert_file)
                print(f"{original}: {name}/{carrier} passed {len(profiles)} browser cases", flush=True)
                for binary in binaries:
                    actual = browser_cases(binary, backend, kind, network, carrier, profiles, tcp, echo, cert_file)
                    for profile in profiles:
                        assert actual[profile] == compared[profile], (
                            name, carrier, profile, compared[profile], actual[profile])
                    print(f"{binary}: {name}/{carrier} matched {len(profiles)} browser cases", flush=True)
                total += len(profiles)
    print(f"ShadowTLS browser ClientHellos matched: {total} cases per binary", flush=True)


if __name__ == "__main__":
    main()
