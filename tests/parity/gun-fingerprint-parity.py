#!/usr/bin/env python3
"""Compare pinned Gun browser handshakes and live TCP/UDP on loopback."""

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
tls = runpy.run_path(str(CASES / "vmess-tlsmirror-fingerprint-parity.py"))
shadow = runpy.run_path(str(CASES / "trojan-shadowtls-v1-parity.py"))
restls = runpy.run_path(str(CASES / "trojan-restls-parity.py"))
jls = runpy.run_path(str(CASES / "trojan-jls-parity.py"))
ech = runpy.run_path(str(CASES / "controller-ech-parity.py"))
LOOPBACK, UUID, daemon, free_ports, serving = (
    tls[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "serving")
)
udp = tls["udp"]
request = shadow["request"]
proxy_client = restls["proxy_client"]
PROFILES = {
    "tls": tls["FINGERPRINTS"] + ("random",),
    "tls-ech": ("chrome", "chrome120", "firefox", "firefox120"),
    "tls-mtls": ("chrome", "firefox"),
    "shadow1": ("chrome",),
    "shadow2": ("chrome", "firefox120", "android"),
    "shadow3": ("chrome", "firefox120", "safari16"),
    "restls12": ("chrome", "firefox", "safari", "ios"),
    "restls13": ("chrome", "firefox", "safari", "ios", "chrome120"),
    "jls": ("chrome", "firefox", "safari16"),
}
RESTLS_PROFILE = {"firefox": "firefox105", "ios": "ios", "safari": "safari16"}
SECRET = "gun-compatibility-test"
SERVICE = "BrowserGun"


def require_closed(conn):
    try:
        assert conn.recv(1) == b""
    except ConnectionResetError:
        pass


def layers(carrier, cover):
    destination = f"{LOOPBACK}:{cover}"
    if carrier in ("tls", "tls-ech", "tls-mtls"):
        return {"certificate": "cert.pem", "private-key": "key.pem"}, {}
    if carrier.startswith("shadow"):
        version = int(carrier[-1])
        options = {"version": version}
        if version > 1:
            options["password"] = SECRET
        server = {"enable": True, "version": version, "handshake": {"dest": destination}}
        if version == 3:
            server.update({"strict-mode": True, "users": [{"name": "cover", "password": SECRET}]})
        elif version == 2:
            server["password"] = SECRET
        return {"shadow-tls": server}, {"shadow-tls-opts": options}
    if carrier.startswith("restls"):
        options = {"password": SECRET, "restls-script": restls["SCRIPT"]}
        return ({"res-tls": options | {"enable": True, "dest": destination}},
                {"restls-opts": options | {"version-hint": f"tls{carrier[-2:]}"}})
    outer = jls["OUTER"]
    return ({"jls-config": {"enable": True, "dest": destination, "sni": "localhost", "users": [outer]}},
            {"jls-opts": outer})


def browser_cases(binary, backend, protocol, carrier, profiles, target, echo, cert, options, files):
    ctl, mixed = free_ports(2)
    credentials = {"password": SECRET} if protocol == "trojan" else {"uuid": UUID}
    base = {
        "type": protocol, "server": LOOPBACK, "udp": True, "network": "grpc",
        "grpc-opts": {"grpc-service-name": SERVICE}, **credentials, **options,
    }
    if protocol == "trojan":
        base["sni"] = "localhost"
    else:
        base.update({"tls": True, "servername": "localhost"})
    if protocol == "vmess":
        base.update({"cipher": "aes-128-gcm", "alterId": 0})
    if carrier.startswith("restls"):
        base["fingerprint"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    with ExitStack() as stack:
        fallback = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-gun-")), "fallback.log")
        captures, proxies = {}, []
        for profile in profiles:
            parsed_profile = (RESTLS_PROFILE.get(profile, "chrome_psk_shuffle")
                              if carrier.startswith("restls") else profile)
            if carrier == "shadow1":
                parsed_profile = "none"
            capture, port = tls["capture_client_hello"](stack, backend, parsed_profile)
            capture.standard_order = carrier == "shadow3"
            capture.real_ech = carrier == "tls-ech"
            captures[profile] = capture
            proxies.append(base | {"name": profile, "port": port, "client-fingerprint": profile})
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "proxies": proxies,
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": list(profiles)}],
            "rules": ["MATCH,Route"], "tls": {"custom-certifactes": [cert.read_text()]},
        }
        stack.enter_context(daemon(binary, json.dumps(settings), ctl, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        observed = {}
        for profile in profiles:
            assert request(ctl, "PUT", "/proxies/Route", {"name": profile})[0] == 204
            capture = captures[profile]
            with proxy_client(mixed, target, "socks5") as conn:
                conn.sendall(b"gun browser round trip")
                if profile in tls["PSK_PRESETS"] and not carrier.startswith("restls"):
                    require_closed(conn)
                    assert capture.hellos.empty(), profile
                    observed[profile] = (None, False)
                    continue
                hello, _ = capture.hellos.get(timeout=5)
                alpn = dict(hello[-1]).get(16, "")
                accepted = carrier != "tls" or "026832" in alpn
                if accepted:
                    try:
                        assert tls["mux"]["read"](conn, 22) == b"gun browser round trip"
                    except (AssertionError, OSError) as error:
                        raise AssertionError(f"{binary}: {protocol} {carrier} {profile} TCP failed") from error
                else:
                    require_closed(conn)
                observed[profile] = (hello, accepted)
            if accepted:
                with ExitStack() as association:
                    sock = udp["start_client"](association, seconds=5)
                    udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"browser gun udp")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--carrier", action="append", choices=PROFILES)
    parser.add_argument("--protocol", action="append", choices=("trojan", "vmess", "vless"))
    parser.add_argument("--profile", action="append")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]
    protocols = args.protocol or ("trojan", "vmess", "vless")
    for carrier in args.carrier or PROFILES:
        profiles = tuple(profile for profile in PROFILES[carrier] if not args.profile or profile in args.profile)
        if not profiles:
            continue
        for protocol in protocols:
            with ExitStack() as stack:
                cert = shadow["trojan"]["mtls"]["provider"]["loopback_certificate"]
                identity = stack.enter_context(cert("localhost"))
                cover = shadow["handshake_server"](stack, identity, handler=restls["restls"]["Cover"])
                cover.sessions = queue.Queue()
                if carrier == "shadow2":
                    # Pinned Go can pass late TLS 1.3 tickets to the inner protocol.
                    cover.context.num_tickets = 0
                if carrier.startswith("restls"):
                    version = ssl.TLSVersion.TLSv1_2 if carrier.endswith("12") else ssl.TLSVersion.TLSv1_3
                    cover.context.minimum_version = cover.context.maximum_version = version
                cover = cover.server_address[1]
                tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
                    (LOOPBACK, 0), shadow["h2"]["shared"]["TcpEcho"],
                )))
                echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                ctl, mixed, backend = free_ports(3)
                credentials = {"password": SECRET} if protocol == "trojan" else {"uuid": UUID}
                inbound, options = layers(carrier, cover)
                cert_file, key_file = identity
                server_files = {"cert.pem": cert_file.read_bytes(), "key.pem": key_file.read_bytes()}
                client_files = {}
                if carrier == "tls-ech":
                    config, key = ech["ech_key"](original)
                    inbound["ech-key"] = key
                    options["ech-opts"] = {"enable": True, "config": config}
                elif carrier == "tls-mtls":
                    directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-gun-mtls-")))
                    ca, (cert, key), _ = ech["mtls"]["credentials"](directory)
                    server_files["client-ca.pem"] = ca.read_bytes()
                    inbound.update({"client-auth-type": "require-and-verify", "client-auth-cert": "client-ca.pem"})
                    client_files = {"client.pem": cert.read_bytes(), "client.key": key.read_bytes()}
                    options.update({"certificate": "client.pem", "private-key": "client.key"})
                settings = {"mixed-port": mixed, "mode": "direct", "log-level": "warning", "listeners": [{
                    "type": protocol, "name": "Gun", "listen": LOOPBACK, "port": backend,
                    "grpc-service-name": SERVICE, "users": [{"username": "browser", **credentials}], **inbound,
                }]}
                stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed, server_files))
                compared = browser_cases(original, backend, protocol, carrier, profiles, tcp, echo,
                                         cert_file, options, client_files)
                print(f"{original}: {protocol}/{carrier} passed {len(profiles)} browser cases", flush=True)
                for binary in binaries:
                    actual = browser_cases(binary, backend, protocol, carrier, profiles, tcp, echo,
                                           cert_file, options, client_files)
                    for profile in profiles:
                        if carrier != "shadow1" and profile not in ("random", "randomized"):
                            assert actual[profile] == compared[profile], (protocol, carrier, profile, compared[profile], actual[profile])
                    print(f"{binary}: {protocol}/{carrier} matched {len(profiles)} browser cases", flush=True)


if __name__ == "__main__":
    main()
