#!/usr/bin/env python3
"""Compare AnyTLS, Trojan, VMess and VLESS Restls TLS 1.2 tickets on loopback."""

import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socketserver
import ssl
import tempfile


CASES = Path(__file__).resolve().parent
anytls = runpy.run_path(str(CASES / "anytls-outbound-parity.py"))
restls = runpy.run_path(str(CASES / "snell-restls-parity.py"))
tls = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
udp = anytls["udp"]
LOOPBACK, CERTIFICATE_NAME = (anytls[name] for name in ("LOOPBACK", "CERTIFICATE_NAME"))
daemon, free_ports, proxy_client, serving = (
    anytls[name] for name in ("daemon", "free_ports", "proxy_client", "serving")
)
PASSWORD = "restls-ticket-fixture"
TROJAN_PASSWORD = "restls-ticket-trojan-fixture"
PROFILES = {"chrome": "chrome_psk_shuffle", "firefox": "firefox105", "safari": "safari16", "ios": "ios"}


class WebCarrierNoResponse(Exception):
    pass


class TrojanEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def verify(client, server, identity, tcp_port, udp_port, profile, protocol, carrier):
    cert, _ = identity
    relay_ctl, relay_mixed, port, ctl, mixed = free_ports(5)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    with ExitStack() as stack:
        cover = shadow["handshake_server"](stack, identity, handler=restls["Cover"])
        cover.context.maximum_version = ssl.TLSVersion.TLSv1_2
        cover.sessions = queue.Queue()
        if protocol != "anytls":
            auth = {"password": TROJAN_PASSWORD} if protocol == "trojan" else {"uuid": tls["UUID"]}
            listener = {"name": "Peer", "type": protocol, "listen": LOOPBACK, "port": port,
                        "users": [{"username": "fixture"} | auth]}
            if carrier != "tcp":
                listener["ws-path"] = "/tickets"
        else:
            listener = anytls["listener"](port)
            del listener["certificate"], listener["private-key"]
        listener["res-tls"] = {
            "enable": True, "password": PASSWORD, "proxy": "DIRECT",
            "dest": f"{LOOPBACK}:{cover.server_address[1]}",
        }
        relay = {"mixed-port": relay_mixed, "mode": "direct", "listeners": [listener]}
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), tls["Capture"])
        capture.daemon_threads = True
        capture.upstream = (LOOPBACK, port)
        capture.fingerprint = PROFILES[profile]
        capture.hellos, capture.alerts = queue.Queue(), None
        capture.standard_order = True
        capture_port = stack.enter_context(serving(capture))
        options = {
            "sni": CERTIFICATE_NAME, "client-fingerprint": profile,
            "alpn": ["http/1.1"], "restls-opts": {"password": PASSWORD, "version-hint": "tls12"},
        }
        if protocol != "anytls":
            node = {"name": "Dedicated", "type": protocol, "server": LOOPBACK, "port": capture_port,
                    "udp": True, "fingerprint": pin} | auth | options
            if protocol in ("vmess", "vless"):
                node["servername"] = node.pop("sni")
                node["tls"] = True
            if protocol == "vmess":
                node.update({"cipher": "aes-128-gcm", "alterId": 0})
            elif protocol == "vless":
                node["packet-encoding"] = "xudp"
            if carrier != "tcp":
                # The ticket comparison only needs ordinary application records.
                # Use fixed padding without scripted response records during upgrade.
                listener["res-tls"]["restls-script"] = "512,512"
                node["restls-opts"]["restls-script"] = "512,512"
                node.update({"network": "ws", "alpn": ["h2"], "ws-opts": {
                    "path": listener["ws-path"], "v2ray-http-upgrade": carrier == "httpupgrade",
                }})
        else:
            node = anytls["node"]("Dedicated", capture_port, pin, **options, **{"disable-reuse": True})
        config = {"mixed-port": mixed, "mode": "rule", "proxies": [node], "rules": ["MATCH,Dedicated"]}
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-anytls-restls-ticket-"))
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, json.dumps(relay), relay_ctl, relay_mixed, env=env))
        stack.enter_context(daemon(client, json.dumps(config), ctl, mixed, env=env))
        for controller, settings in ((relay_ctl, relay), (ctl, config)):
            status, _, result = anytls["request"](controller, "PUT", "/configs",
                                                 {"payload": json.dumps(settings)})
            assert status == 204, result
        def exchange(payload):
            with proxy_client(mixed, tcp_port, "socks5") as stream:
                if protocol != "anytls":
                    if carrier == "tcp":
                        stream.sendall(payload)
                        assert anytls["read"](stream, len(payload)) == payload
                    else:
                        try:
                            stream.sendall(payload)
                            first_byte = stream.recv(1)
                        except (BrokenPipeError, ConnectionResetError, TimeoutError) as error:
                            raise WebCarrierNoResponse(payload) from error
                        if not first_byte:
                            raise WebCarrierNoResponse(payload)
                        assert first_byte + anytls["read"](stream, len(payload) - 1) == payload
                else:
                    anytls["reuse"]["exchange"](stream, payload)
                anytls["reuse"]["finish"](stream)

        for payload in (b"first carrier", b"second carrier"):
            exchange(payload)
        sock = udp["start_client"](stack, seconds=5)
        payload = b"UDP on a fresh carrier"
        try:
            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, udp_port), payload)
        except TimeoutError as error:
            if carrier == "tcp":
                raise
            raise WebCarrierNoResponse(payload) from error
        # A replacement TLS context invalidates the cover's outstanding tickets.
        replacement = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        replacement.minimum_version = replacement.maximum_version = ssl.TLSVersion.TLSv1_2
        replacement.load_cert_chain(*identity)
        replacement.set_alpn_protocols(["h2", "http/1.1"])
        cover.context = replacement
        for payload in (b"expired ticket, full handshake", b"replacement ticket"):
            exchange(payload)
        sessions = [cover.sessions.get(timeout=5) for _ in range(5)]
        hellos = [capture.hellos.get(timeout=5)[0] for _ in sessions]
        assert not fallback.exists() or not fallback.read_bytes(), fallback

    # Compare extension order and length, since the cover encrypts each ticket.
    def normalize(hello):
        entries = tuple((kind, len(data) // 2 if kind == 35 else data) for kind, data in hello[-1])
        return (*hello[:-1], entries)

    return sessions, [normalize(hello) for hello in hellos]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--protocol", choices=("anytls", "trojan", "vmess", "vless"), default="anytls")
    parser.add_argument("--carrier", choices=("tcp", "ws", "httpupgrade"), default="tcp")
    args = parser.parse_args()
    if args.protocol not in ("trojan", "vless") and args.carrier != "tcp":
        parser.error("WebSocket and HTTPUpgrade carriers require --protocol trojan or vless")
    original = str(Path(args.original).resolve())
    clients = [original]
    if not args.reference_only:
        clients.extend(str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary)
    with ExitStack() as stack:
        identity = stack.enter_context(anytls["provider"]["loopback_certificate"](CERTIFICATE_NAME))
        echo = anytls["tcp"]["Echo"] if args.protocol == "anytls" else TrojanEcho
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo)))
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        for profile in PROFILES:
            uses_tickets = profile in ("chrome", "firefox")
            oracle = None
            for client in clients:
                for server in (original,) if client == original else (original, client):
                    # The pinned binary can drop a Web carrier without returning
                    # any application bytes, including against itself. Restart
                    # the entire ticket sequence to get a fresh cache and cover.
                    attempts = 6 if args.carrier != "tcp" and original in (client, server) else 1
                    for attempt in range(1, attempts + 1):
                        try:
                            sessions, hellos = verify(
                                client, server, identity, tcp_port, udp_port, profile, args.protocol, args.carrier
                            )
                        except WebCarrierNoResponse as error:
                            if attempt == attempts:
                                raise
                            print(f"{client} -> {server}: {args.carrier} {profile} gave no response to "
                                  f"{error}; restarting ticket sequence ({attempt}/{attempts})", flush=True)
                        else:
                            break
                    assert sessions == [("TLSv1.2", resumed) for resumed in
                                        (False, uses_tickets, uses_tickets, False, uses_tickets)], sessions
                    first = dict(hellos[0][-1])
                    if uses_tickets:
                        assert first[35] == 0, first
                        assert all(dict(hello[-1])[35] > 0 for hello in hellos[1:]), hellos
                    else:
                        assert all(35 not in dict(hello[-1]) for hello in hellos), hellos
                    # The initial Chrome hello shuffles its extensions. Once it carries a
                    # ticket, its serialization and the other three profiles are stable.
                    comparable = hellos[1:] if profile == "chrome" else hellos
                    if oracle is None:
                        oracle = comparable
                    assert comparable == oracle, (profile, oracle, comparable)
                    print(f"{client} -> {server}: {args.protocol} {args.carrier} {profile} "
                          "matched five handshakes and TCP/UDP", flush=True)


if __name__ == "__main__":
    main()
