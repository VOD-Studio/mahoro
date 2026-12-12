#!/usr/bin/env python3
"""Compare the Snell and Shadowsocks Restls plug-in handshakes and local traffic."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
restls = runpy.run_path(str(CASES / "vless-restls-websocket-parity.py"))
gun, tls, udp = (restls[name] for name in ("gun", "tls", "udp"))
LOOPBACK, daemon, free_ports, proxy_client, request, serving = (
    restls[name] for name in ("LOOPBACK", "daemon", "free_ports", "proxy_client", "request", "serving")
)
OUTER = "restls-plugin-test"
INNER = "restls-plugin-local-credential"
GREETING = b"restls plug-in echo ready"
PAYLOAD = bytes(range(256)) * 16
PROFILES = ("", "chrome", "firefox", "safari", "ios", "chrome120")


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(GREETING)
        while data := self.request.recv(8192):
            self.request.sendall(data)


def listener(protocol, port, cover, hint):
    fields = {"psk": INNER, "version": 3 if hint == "tls12" else 6, "udp": True} if protocol == "snell" else {
        "cipher": "aes-128-gcm", "password": INNER, "udp": False,
    }
    return {
        "name": protocol, "type": protocol, "listen": LOOPBACK, "port": port,
        "res-tls": {"enable": True, "password": OUTER, "dest": f"{LOOPBACK}:{cover}", "proxy": "DIRECT"},
    } | fields


def node(protocol, port, hint, profile, fingerprint, force_tls12):
    plugin = {"host": "localhost", "password": OUTER, "version-hint": hint}
    if fingerprint:
        plugin["fingerprint"] = fingerprint
    if force_tls12:
        plugin["force-tls12"] = True
    result = {"server": LOOPBACK, "port": port, "udp": True}
    if protocol == "snell":
        result.update({
            "type": "snell", "psk": INNER, "version": 3 if hint == "tls12" else 6,
            "reuse": hint == "tls13", "obfs-opts": plugin | {"mode": "restls"},
        })
    else:
        result.update({
            "type": "ss", "cipher": "aes-128-gcm", "password": INNER,
            "plugin": "restls", "plugin-opts": plugin, "udp-over-tcp": True, "udp-over-tcp-version": 2,
        })
    if profile:
        result["client-fingerprint"] = profile
    return result


def exercise(binary, protocol, backend, hint, sessions, certificate, echo, datagram, force_tls12):
    cert = certificate.read_text()
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
    ctl, mixed = free_ports(2)
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-restls-plugin-")))
        fallback = folder / "fallback"
        proxies, captures = [], {}
        cases = [(profile or "default", profile, pin) for profile in PROFILES]
        cases.append(("trusted-root", "firefox", None))
        for name, profile, fingerprint in cases:
            preset = gun["RESTLS_PROFILE"].get(profile, "chrome_psk_shuffle")
            for kind in ("tcp", "udp"):
                selection = f"{name}-{kind}"
                capture, port = tls["capture_client_hello"](stack, backend, preset)
                proxy = node(protocol, port, hint, profile, fingerprint, force_tls12)
                proxies.append(proxy | {"name": selection})
                captures[selection] = capture
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "tls": {"custom-certifactes": [cert]},
            "proxies": proxies, "rules": ["MATCH,Route"],
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": list(captures)}],
        }
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        observed = {}
        for name, capture in captures.items():
            assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            for attempt in range(3):
                try:
                    if name.endswith("-tcp"):
                        with proxy_client(mixed, echo, "socks5") as stream:
                            assert tls["mux"]["read"](stream, len(GREETING)) == GREETING
                            stream.sendall(PAYLOAD)
                            assert tls["mux"]["read"](stream, len(PAYLOAD)) == PAYLOAD
                    else:
                        with ExitStack() as association:
                            sock = udp["start_client"](association, seconds=3)
                            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, datagram),
                                            b"verified Restls plug-in datagram")
                except (AssertionError, OSError) as error:
                    failure = error
                else:
                    failure = None
                hello, _ = capture.hellos.get(timeout=5)
                assert observed.setdefault(name, hello) == hello
                assert bytes.fromhex(dict(hello[-1])[0]).endswith(b"localhost")
                assert sessions.get(timeout=5) == f"{'303' if hint == 'tls12' else '304'} http/1.1"
                if failure is None:
                    break
                if attempt == 2:
                    raise AssertionError((binary, protocol, hint, name)) from failure
                print(f"{binary}: {protocol}/{hint}/{name} retried after a full TLS handshake", flush=True)
        assert not fallback.exists() or not fallback.read_bytes()
    print(f"{binary}: {protocol} Restls {hint} passed {len(observed)} wire and traffic cases", flush=True)
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--cover", type=Path)
    parser.add_argument("--force-tls12", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(name).resolve()) for name in (args.build, args.front_door) if name]
    with ExitStack() as stack:
        executable = args.cover.resolve() if args.cover else None
        if executable is None:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-restls-cover-")))
            executable = folder / "cover"
            subprocess.run(["go", "build", "-o", executable, CASES / "fixtures/vless-restls-cover.go"],
                           cwd=CASES.parent.parent / "reference/mihomo", check=True)
        certificate = gun["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        echo = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)))
        datagram = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        for hint in ("tls12",) if args.force_tls12 else ("tls12", "tls13"):
            with ExitStack() as case:
                cover, sessions = case.enter_context(restls["tls_cover"](executable, identity, hint))
                ctl, mixed, snell, shadowsocks = free_ports(4)
                backends = {"snell": snell, "shadowsocks": shadowsocks}
                config = {
                    "mixed-port": mixed, "mode": "rule", "log-level": "warning",
                    "rules": ["IN-NAME,snell,DIRECT", "IN-NAME,shadowsocks,DIRECT", "MATCH,REJECT"],
                    "listeners": [listener(name, port, cover, hint) for name, port in backends.items()],
                }
                case.enter_context(daemon(original, json.dumps(config), ctl, mixed))
                assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                for name, port in backends.items():
                    fixture = (name, port, hint, sessions, identity[0], echo, datagram, args.force_tls12)
                    expected = exercise(original, *fixture)
                    for candidate in candidates:
                        assert exercise(candidate, *fixture) == expected, (candidate, name, hint)


if __name__ == "__main__":
    main()
