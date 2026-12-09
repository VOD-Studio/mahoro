#!/usr/bin/env python3
"""Compare named VMess listeners with live mihomo clients and relays."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile


CASES = Path(__file__).resolve().parent
framing = runpy.run_path(str(CASES / "vmess-framing-parity.py"))
brutal = runpy.run_path(str(CASES / "sing-mux-outbound-brutal-parity.py"))
mux = brutal["mux"]
udp = framing["udp"]
LOOPBACK, UUID, daemon, serving = (framing[name] for name in ("LOOPBACK", "UUID", "daemon", "serving"))
free_ports, config, flows, request = (mux[name] for name in ("free_ports", "config", "flows", "request"))
ALIAS = "named-vmess-credential"


def inspect(control, network, name, user, origin):
    entries = [row for row in flows(control)
               if row["metadata"]["inboundName"] == name and row["metadata"]["network"] == network
               and row["metadata"]["destinationPort"] == str(origin)]
    row, = entries
    meta = row["metadata"]
    assert (meta["type"], meta["inboundUser"], row["rule"], row["chains"]) == (
        "Vmess", user, "InUser", ["DIRECT"],
    ), row


def exercise(client_binary, server_binary, tcp, primary, alternate, cert, key, *, alias, legacy):
    client_ctl, mixed, server_ctl, server_mixed, plain, secure = free_ports(6)
    users = [{"username": "main", "uuid": UUID}, {"username": "alias", "uuid": ALIAS}]
    if legacy:
        users[0]["alterId"] = 16
    listener = {"type": "vmess", "listen": LOOPBACK, "users": users}
    listeners = [listener | {"name": "Plain", "port": plain}, listener | {
        "name": "TLS", "port": secure, "certificate": "server.pem", "private-key": "server.key",
    }]
    rules = ["IN-USER,main,DIRECT", "IN-USER,alias,DIRECT", "MATCH,REJECT"]
    server = config(server_mixed, listeners=listeners, rules=rules)
    cases = [
        ("AES", plain, "aes-128-gcm", {}),
        ("AESAuthenticated", plain, "aes-128-gcm", {"authenticated-length": True, "global-padding": True}),
        ("ChaCha", plain, "chacha20-poly1305", {"global-padding": True}),
        ("ChaChaAuthenticated", plain, "chacha20-poly1305", {"authenticated-length": True}),
        ("CFB", plain, "aes-128-cfb", {}),
        ("None", plain, "none", {}),
        ("PacketAddr", plain, "aes-128-gcm", {"packet-encoding": "packetaddr"}),
        ("XUDP", plain, "chacha20-poly1305", {"packet-encoding": "xudp"}),
        ("TLS", secure, "aes-128-gcm", {"tls": True, "skip-cert-verify": True}),
    ]
    if legacy:
        cases.extend([
            ("LegacyAES", plain, "aes-128-gcm", {"alterId": 1, "authenticated-length": True, "global-padding": True}),
            ("LegacyChaCha", plain, "chacha20-poly1305", {"alterId": 16, "global-padding": True}),
            ("LegacyCFB", plain, "aes-128-cfb", {"alterId": 16}),
            ("LegacyNone", plain, "none", {"alterId": 16}),
            ("LegacyPacketAddr", plain, "aes-128-gcm", {"alterId": 16, "packet-encoding": "packetaddr"}),
            ("LegacyXUDP", plain, "chacha20-poly1305", {"alterId": 16, "packet-encoding": "xudp"}),
            ("LegacyTLS", secure, "aes-128-gcm", {"alterId": 16, "tls": True, "skip-cert-verify": True}),
        ])
    if alias:
        cases.append(("Alias", secure, "aes-128-gcm", {"tls": True, "skip-cert-verify": True, "uuid": ALIAS}))
    excluded = "64239c67-c0b0-4a42-95b9-5f7484db583b"
    cases.append(("WrongUUID", plain, "aes-128-gcm", {"uuid": excluded, "alterId": int(legacy)}))
    proxies = [{"name": name, "type": "vmess", "server": LOOPBACK, "port": port, "udp": True,
                "cipher": cipher, "uuid": UUID, "alterId": 0, **extra} for name, port, cipher, extra in cases]
    group = [{"name": "Route", "type": "select", "proxies": [entry[0] for entry in cases]}]
    client = config(mixed, proxies=proxies, rules=["MATCH,Route"],
                    hosts={"udp-target.test": LOOPBACK}, **{"proxy-groups": group})
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server_binary, server, server_ctl, server_mixed, files, env=env),
              daemon(client_binary, client, client_ctl, mixed, env=env)):
            for name, port, _, extra in cases:
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                if name == "WrongUUID":
                    brutal["failed_tunnel"](mixed, tcp)
                    assert not flows(server_ctl), flows(server_ctl)
                    print(f"{client_binary} -> {server_binary}: VMess rejected unknown UUID", flush=True)
                    continue
                user = "alias" if name == "Alias" else "main"
                listener_name = "TLS" if port == secure else "Plain"
                with mux["grpc"]["tunnel"](mixed, tcp, b"VMess inbound") as wire:
                    packet = bytes(range(256)) * 191
                    wire.sendall(packet)
                    assert mux["read"](wire, len(packet)) == packet
                    inspect(server_ctl, "tcp", listener_name, user, tcp)
                with ExitStack() as stack:
                    client_udp = udp["start_client"](stack, seconds=5)
                    first, second = udp["target"](LOOPBACK, primary), udp["target"](LOOPBACK, alternate)
                    source = udp["exchange"](client_udp, mixed, first, bytes(range(251)) * 30)
                    assert udp["exchange"](client_udp, mixed, first, b"datagram") == source
                    mode = extra.get("packet-encoding")
                    if mode:
                        assert udp["exchange"](client_udp, mixed, second, b"new destination") == source
                    assert udp["exchange"](client_udp, mixed, udp["target"]("udp-target.test", primary),
                                           b"domain", origin=first) == source
                    inspect(server_ctl, "udp", listener_name, user, primary)
                    row = udp["connection"](client_ctl, client_udp)
                    assert request(client_ctl, "DELETE", "/connections/" + row["id"])[0] == 204
                assert request(server_ctl, "DELETE", "/connections")[0] == 204
                print(f"{client_binary} -> {server_binary}: VMess inbound {name} TCP and UDP passed", flush=True)

            old = "LegacyAES" if legacy else "AES"
            assert request(client_ctl, "PUT", "/proxies/Route", {"name": old})[0] == 204
            with mux["grpc"]["tunnel"](mixed, tcp, b"before reload") as wire:
                listeners[0]["users"] = [{"username": "replacement", "uuid": excluded, "alterId": int(legacy)}]
                rules.insert(0, "IN-USER,replacement,DIRECT")
                updated = config(server_mixed, listeners=listeners, rules=rules)
                assert request(server_ctl, "PUT", "/configs", {"payload": updated})[0] == 204
                wire.sendall(b"after reload")
                assert mux["read"](wire, 12) == b"after reload"
                brutal["failed_tunnel"](mixed, tcp)
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": "WrongUUID"})[0] == 204
                with mux["grpc"]["tunnel"](mixed, tcp, b"new user"):
                    entries = flows(server_ctl)
                    assert any(row["metadata"]["inboundUser"] == "replacement" for row in entries), entries
            print(f"{client_binary} -> {server_binary}: VMess inbound credential reload passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), (client_binary, server_binary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--legacy", action="store_true", help="also exercise legacy and AEAD on one listener")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        primary, alternate = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                              for _ in range(2)]
        certificate = mux["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        exercise(original, original, tcp, primary, alternate, *identity, alias=True, legacy=args.legacy)
        for binary in (args.build, args.front_door):
            if binary:
                native = str(Path(binary).resolve())
                exercise(original, native, tcp, primary, alternate, *identity, alias=True, legacy=args.legacy)
                exercise(native, native, tcp, primary, alternate, *identity, alias=False, legacy=args.legacy)


if __name__ == "__main__":
    main()
