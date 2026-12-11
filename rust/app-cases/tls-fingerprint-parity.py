#!/usr/bin/env python3
"""Compare browser ClientHellos on ordinary TLS carriers outside Gun against pinned mihomo."""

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
tls, shadow, udp, ech, proxy_client, require_closed = (
    gun[name] for name in ("tls", "shadow", "udp", "ech", "proxy_client", "require_closed")
)
LOOPBACK, UUID, daemon, free_ports, request, serving = (
    gun[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving")
)
SECRET = gun["SECRET"]
WS_PATH = "/browser"
MESSAGE = b"browser tls round trip"
NETWORKS = ("tcp", "ws", "httpupgrade", "h2", "http")
# Pinned mihomo has no h2 or http listener, so these carriers compare the ClientHello alone.
HELLO_ONLY = ("h2", "http")
PROTOCOLS = ("trojan", "vmess", "vless")
LAYERS = {
    "tls": tls["FINGERPRINTS"] + ("random",),
    "ech": ("chrome", "chrome120", "firefox", "firefox120"),
}
# One process draws one preset for `random` and one seeded shape for `randomized`.
PER_PROCESS = ("random", "randomized")


def endpoints(protocol, network):
    """Returns the pinned listener fields and the client fields for one carrier."""
    credentials = {"password": SECRET} if protocol == "trojan" else {"uuid": UUID}
    listener = {"type": protocol, "users": [{"username": "browser", **credentials}],
                "certificate": "cert.pem", "private-key": "key.pem"}
    client = {"type": protocol, **credentials}
    if protocol == "trojan":
        client["sni"] = "localhost"
    else:
        client.update({"tls": True, "servername": "localhost"})
    if protocol == "vmess":
        client.update({"cipher": "aes-128-gcm", "alterId": 0})
    if network in ("ws", "httpupgrade"):
        listener["ws-path"] = WS_PATH
        client.update({"network": "ws",
                       "ws-opts": {"path": WS_PATH, "v2ray-http-upgrade": network == "httpupgrade"}})
    elif network == "h2":
        client.update({"network": "h2", "h2-opts": {"host": ["localhost"], "path": WS_PATH}})
    elif network == "http":
        client.update({"network": "http", "http-opts": {"path": [WS_PATH]}})
    return listener, client


def drain(items):
    while True:
        try:
            yield items.get_nowait()[0]
        except queue.Empty:
            return


def browser_cases(binary, backend, protocol, network, profiles, target, echo, cert, extra):
    _, client = endpoints(protocol, network)
    base = {"server": LOOPBACK, "udp": True, **client, **extra}
    label = f"{protocol}/{network}{'/ech' if extra else ''}"
    with ExitStack() as stack:
        home = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-tls-browser-"))
        fallback = Path(home, "fallback.log")
        captures, proxies = {}, []
        for profile in profiles:
            capture, port = tls["capture_client_hello"](stack, backend, profile)
            # WebSocket carriers append an http/1.1 ALPN extension to Android's fixed order.
            capture.standard_order = network in ("ws", "httpupgrade") and profile == "android"
            capture.real_ech = bool(extra)
            captures[profile] = capture
            proxies.append(base | {"name": profile, "port": port, "client-fingerprint": profile})
        # Pick daemon ports after the captures bind so they cannot take them.
        ctl, mixed = free_ports(2)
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
            capture = captures[profile]
            with proxy_client(mixed, target, "socks5") as conn:
                conn.sendall(MESSAGE)
                if profile in tls["PSK_PRESETS"]:
                    # A PSK preset without a cached session fails before the ClientHello.
                    require_closed(conn)
                    assert capture.hellos.empty(), (binary, label, profile)
                    observed[profile] = (None, False)
                    continue
                try:
                    hello, _ = capture.hellos.get(timeout=5)
                except queue.Empty as error:
                    raise AssertionError(f"{binary}: no ClientHello on {label} for {profile}") from error
                if network in HELLO_ONLY:
                    accepted = False
                else:
                    try:
                        accepted = tls["mux"]["read"](conn, len(MESSAGE)) == MESSAGE
                    except (AssertionError, OSError):
                        accepted = False
                observed[profile] = (hello, accepted)
            if accepted:
                with ExitStack() as association:
                    sock = udp["start_client"](association, seconds=5)
                    udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"browser tls udp")
            # Every later carrier, including the UDP relay, offers the same preset.
            later = list(drain(capture.hellos))
            assert all(item == hello for item in later), (binary, label, profile, hello, later)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--protocol", action="append", choices=PROTOCOLS)
    parser.add_argument("--network", action="append", choices=NETWORKS)
    parser.add_argument("--layer", action="append", choices=LAYERS)
    parser.add_argument("--profile", action="append")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]
    total = accepted = 0
    for layer in args.layer or LAYERS:
        profiles = tuple(profile for profile in LAYERS[layer] if not args.profile or profile in args.profile)
        if not profiles:
            continue
        for protocol in args.protocol or PROTOCOLS:
            for network in args.network or NETWORKS:
                if protocol == "trojan" and network in HELLO_ONLY:
                    continue
                with ExitStack() as stack:
                    cert = shadow["trojan"]["mtls"]["provider"]["loopback_certificate"]
                    identity = stack.enter_context(cert("localhost"))
                    tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
                        (LOOPBACK, 0), shadow["h2"]["shared"]["TcpEcho"],
                    )))
                    echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                    ctl, mixed, backend = free_ports(3)
                    listener, _ = endpoints(protocol, network)
                    listener.update({"name": "Browser", "listen": LOOPBACK, "port": backend, "udp": True})
                    extra = {}
                    if layer == "ech":
                        config, key = ech["ech_key"](original)
                        listener["ech-key"] = key
                        extra["ech-opts"] = {"enable": True, "config": config}
                    cert_file, key_file = identity
                    settings = {"mixed-port": mixed, "mode": "direct", "log-level": "warning",
                                "listeners": [listener]}
                    server_files = {"cert.pem": cert_file.read_bytes(), "key.pem": key_file.read_bytes()}
                    stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed, server_files))
                    label = f"{protocol}/{network}/{layer}"
                    compared = browser_cases(original, backend, protocol, network, profiles, tcp, echo,
                                             cert_file, extra)
                    print(f"{original}: {label} passed {len(profiles)} browser cases", flush=True)
                    for binary in binaries:
                        actual = browser_cases(binary, backend, protocol, network, profiles, tcp, echo,
                                               cert_file, extra)
                        for profile in profiles:
                            expected, observed = compared[profile], actual[profile]
                            if profile in PER_PROCESS:
                                expected, observed = expected[1], observed[1]
                            assert observed == expected, (label, profile, expected, observed)
                        print(f"{binary}: {label} matched {len(profiles)} browser cases", flush=True)
                    total += len(profiles)
                    accepted += sum(1 for _, ok in compared.values() if ok)
    print(f"Ordinary TLS browser ClientHellos matched: {total} cases per binary, {accepted} carried TCP and UDP",
          flush=True)


if __name__ == "__main__":
    main()
