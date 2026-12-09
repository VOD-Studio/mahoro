#!/usr/bin/env python3
"""Compare VMess Mekya outbounds against a pinned mihomo named listener."""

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
fixture = runpy.run_path(str(CASES / "vmess-inbound-parity.py"))
LOOPBACK, UUID, daemon, serving, free_ports, config, flows, inspect = (
    fixture[name] for name in ("LOOPBACK", "UUID", "daemon", "serving", "free_ports", "config", "flows", "inspect")
)
mux, udp = fixture["mux"], fixture["udp"]
KCP = {"tti": 15, "seed": "mekya-vmess-local", "header": "dtls"}
OPTIONS = {"h2-pool-size": 2, "max-request-size": 4096, "max-write-delay": 4,
           "polling-interval-initial": 20, "kcp": KCP}


def node(port):
    return {"name": "Mekya", "type": "vmess", "server": LOOPBACK, "port": port,
            "uuid": UUID, "alterId": 0, "cipher": "aes-128-gcm", "udp": True,
            "network": "mekya", "mekya-opts": OPTIONS}


def check_options(client):
    variants = (
        ({}, True, ""),
        ({"url": "//local-mekya.test/mekya"}, True, ""),
        ({"url": "HTTPS://local-mekya.test/path%2fkeep?q=1#fragment"}, True, ""),
        ({"url": "http://local-mekya.test/mekya"}, False, "unsupported url scheme"),
        ({"url": "relative/path"}, False, "empty url host"),
        ({"url": "https:///relative/path"}, False, "empty url host"),
        ({"h2-pool-size": []}, False, ""),
        ({"kcp": []}, False, ""),
    )
    with tempfile.TemporaryDirectory(prefix="mahoro-mekya-options-") as home:
        path = Path(home, "config.yaml")
        for overrides, valid, diagnostic in variants:
            path.write_text(json.dumps({"proxies": [node(33224) | {"mekya-opts": OPTIONS | overrides}]}))
            result = subprocess.run([client, "-d", home, "-f", path, "-t"],
                                    capture_output=True, timeout=5, text=True)
            assert (result.returncode == 0) == valid, (client, overrides, result.stdout, result.stderr)
            assert diagnostic in result.stdout + result.stderr, (client, overrides, result.stdout, result.stderr)
    print(f"{client}: {len(variants)} Mekya configuration checks passed", flush=True)


def exercise(client, server, protocol, chained, tcp, primary, alternate, cert, key):
    ctl, mixed, remote_ctl, remote_mixed, port, hop_ctl, hop_mixed = free_ports(7)
    listener = {"name": "Mekya", "type": "vmess", "listen": LOOPBACK, "port": port,
                "users": [{"username": "main", "uuid": UUID, "alterId": 16}],
                "mekya-config": {"enable": True, "max-write-duration-ms": 90, "max-write-size": 4096,
                                 "max-simultaneous-write-connection": 5, "packet-writing-buffer": 256, "kcp": KCP}}
    proxy = node(port)
    if protocol != "h2c":
        listener.update({"certificate": "server.pem", "private-key": "server.key"})
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        proxy.update({"tls": True, "servername": "localhost", "fingerprint": pin, "alterId": 1,
                      "mekya-opts": OPTIONS | {"url": "https://local-mekya.test/path?q=1"}})
        if protocol != "h2" or chained:
            proxy["alpn"] = [protocol]
    if protocol != "http/1.1":
        proxy["packet-encoding"] = "xudp" if chained else "packetaddr"
    proxies = [proxy]
    if chained:
        proxy["dialer-proxy"] = "Hop"
        proxies.append({"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop_mixed})
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-mekya-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        if chained:
            stack.enter_context(daemon(server, config(hop_mixed, rules=[f"DST-PORT,{port},DIRECT", "MATCH,REJECT"]),
                                       hop_ctl, hop_mixed, env=env))
        stack.enter_context(daemon(server, config(remote_mixed, listeners=[listener],
                                                  rules=["IN-USER,main,DIRECT", "MATCH,REJECT"]),
                                   remote_ctl, remote_mixed, files, env=env))
        stack.enter_context(daemon(client, config(mixed, proxies=proxies, rules=["MATCH,Mekya"]), ctl, mixed, env=env))
        with mux["grpc"]["tunnel"](mixed, tcp, b"VMess over Mekya") as wire:
            payload = bytes(range(256)) * 512
            wire.sendall(payload)
            assert mux["read"](wire, len(payload)) == payload
            inspect(remote_ctl, "tcp", "Mekya", "main", tcp)
            with mux["grpc"]["tunnel"](mixed, tcp, b"parallel Mekya conversation"):
                wire.sendall(b"first conversation")
                assert mux["read"](wire, 18) == b"first conversation"
                if chained:
                    entries = flows(hop_ctl)
                    carriers = [row for row in entries if row["metadata"]["type"] in ("Socks5", "Socks")
                                and row["metadata"]["destinationPort"] == str(port)]
                    assert len(carriers) == OPTIONS["h2-pool-size"], carriers
        with ExitStack() as association:
            sock = udp["start_client"](association, seconds=5)
            first = udp["target"](LOOPBACK, primary)
            source = udp["exchange"](sock, mixed, first, bytes(range(251)) * 30)
            assert udp["exchange"](sock, mixed, first, b"another packet") == source
            if proxy.get("packet-encoding"):
                second = udp["target"](LOOPBACK, alternate)
                assert udp["exchange"](sock, mixed, second, b"second destination") == source
            inspect(remote_ctl, "udp", "Mekya", "main", primary)
        assert not fallback.exists() or not fallback.read_bytes(), (client, server)
    print(f"{client}: {protocol}, dialer-proxy={chained}, VMess TCP and UDP passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), fixture["framing"]["TcpEcho"])))
        primary, alternate = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                              for _ in range(2)]
        certificate = mux["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        for binary in (original, args.build, args.front_door):
            if binary:
                client = str(Path(binary).resolve())
                check_options(client)
                for protocol, chained in (("h2c", False), ("h2", False), ("http/1.1", False), ("h2", True)):
                    exercise(client, original, protocol, chained, tcp, primary, alternate, *identity)


if __name__ == "__main__":
    main()
