#!/usr/bin/env python3
"""Compare named VMess listeners with live mihomo clients and relays."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
framing = runpy.run_path(str(CASES / "vmess-framing-parity.py"))
brutal = runpy.run_path(str(CASES / "sing-mux-outbound-brutal-parity.py"))
mux = brutal["mux"]
udp = framing["udp"]
LOOPBACK, UUID, daemon, serving = (framing[name] for name in ("LOOPBACK", "UUID", "daemon", "serving"))
free_ports, config, flows, request = (mux[name] for name in ("free_ports", "config", "flows", "request"))
ALIAS = "named-vmess-credential"
SERVICE, CUSTOM_PATH, RELOADED_SERVICE = "Vmess", "/vmess/transport", "Replacement"


def inspect(control, network, name, user, origin):
    entries = [row for row in flows(control)
               if row["metadata"]["inboundName"] == name and row["metadata"]["network"] == network
               and row["metadata"]["destinationPort"] == str(origin)]
    row, = entries
    meta = row["metadata"]
    assert (meta["type"], meta["inboundUser"], row["rule"], row["chains"]) == (
        "Vmess", user, "InUser", ["DIRECT"],
    ), row
    return meta


def exercise(client_binary, server_binary, tcp, primary, alternate, cert, key, *, alias, legacy,
             grpc_probe=None, ech_keys=None):
    client_ctl, mixed, server_ctl, server_mixed, plain, secure = free_ports(6)
    users = [{"username": "main", "uuid": UUID}, {"username": "alias", "uuid": ALIAS}]
    if legacy:
        users[0]["alterId"] = 16
    listener = {"type": "vmess", "listen": LOOPBACK, "users": users}
    listeners = [listener | {"name": "Plain", "port": plain}, listener | {
        "name": "TLS", "port": secure, "certificate": "server.pem", "private-key": "server.key",
    }]
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    ech_config = ""
    if ech_keys is not None:
        ech_config, ech_key = ech_keys
        listeners[1]["ech-key"] = "server.ech"
        files["server.ech"] = ech_key.encode()
    if grpc_probe:
        listeners[0]["grpc-service-name"] = SERVICE
        listeners[1]["grpc-service-name"] = CUSTOM_PATH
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
    replacement = "Replacement" if grpc_probe else "WrongUUID"
    if grpc_probe:
        for proxy in proxies:
            selected_service = SERVICE if proxy["port"] == plain else CUSTOM_PATH + "?transport=grpc"
            proxy.update({"network": "grpc", "grpc-opts": {
                "grpc-service-name": selected_service, "max-connections": 1,
            }})
            if proxy["port"] == secure:
                proxy["servername"] = "localhost"
                if ech_config:
                    proxy["ech-opts"] = {"enable": True, "config": ech_config}
        proxies.append(proxies[-1] | {"name": replacement, "grpc-opts": {
            "grpc-service-name": RELOADED_SERVICE,
        }})
    group = [{"name": "Route", "type": "select", "proxies": [proxy["name"] for proxy in proxies]}]
    client = config(mixed, proxies=proxies, rules=["MATCH,Route"],
                    hosts={"udp-target.test": LOOPBACK}, **{"proxy-groups": group})
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (daemon(server_binary, server, server_ctl, server_mixed, files, env=env),
              daemon(client_binary, client, client_ctl, mixed, env=env)):
            if grpc_probe:
                check_http_grpc(grpc_probe, plain, secure, ech_config)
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
                    meta = inspect(server_ctl, "tcp", listener_name, user, tcp)
                    if grpc_probe and name in ("AES", "TLS"):
                        multiplexed_udp(server_ctl, mixed, listener_name, meta, primary)
                        wire.sendall(b"after UDP")
                        assert mux["read"](wire, 9) == b"after UDP"
                        assert request(server_ctl, "DELETE", "/connections")[0] == 204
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
                if grpc_probe:
                    listeners[0]["grpc-service-name"] = RELOADED_SERVICE
                rules.insert(0, "IN-USER,replacement,DIRECT")
                updated = config(server_mixed, listeners=listeners, rules=rules)
                assert request(server_ctl, "PUT", "/configs", {"payload": updated})[0] == 204
                wire.sendall(b"after reload")
                assert mux["read"](wire, 12) == b"after reload"
                if grpc_probe:
                    grpc_probe[0](grpc_probe[1], plain, SERVICE, False, "")
                else:
                    brutal["failed_tunnel"](mixed, tcp)
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": replacement})[0] == 204
                with mux["grpc"]["tunnel"](mixed, tcp, b"new user"):
                    entries = flows(server_ctl)
                    assert any(row["metadata"]["inboundUser"] == "replacement" for row in entries), entries
            print(f"{client_binary} -> {server_binary}: VMess inbound credential reload passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), (client_binary, server_binary)


def check_http_grpc(grpc_probe, plain, secure, ech_config):
    expect_not_found, executable = grpc_probe
    for port, service, tls, encrypted in (
        (plain, SERVICE, False, ""), (secure, CUSTOM_PATH, True, ech_config),
    ):
        expect_not_found(executable, port, "/wrong", tls, encrypted)
        expect_not_found(executable, port, service, tls, encrypted, method="GET")
        expect_not_found(executable, port, service, tls, encrypted, content="text/plain")
    with socket.create_connection((LOOPBACK, plain), timeout=4) as wire:
        wire.sendall(f"GET /{SERVICE}/Tun HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        mux["trojan"]["expect_closed"](wire)


def multiplexed_udp(controller, mixed, listener, tcp, port):
    target = udp["target"](LOOPBACK, port)
    with ExitStack() as stack:
        first, second = (udp["start_client"](stack, seconds=5) for _ in range(2))
        source = udp["exchange"](first, mixed, target, b"first Gun stream")
        assert udp["exchange"](second, mixed, target, b"second Gun stream") != source
        assert udp["exchange"](first, mixed, target, b"first still active") == source
        rows = [row["metadata"] for row in flows(controller)
                if row["metadata"]["network"] == "udp" and row["metadata"]["inboundName"] == listener]
        assert len(rows) == 2 and all(row["sourcePort"] == tcp["sourcePort"] for row in rows), (rows, tcp)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--legacy", action="store_true", help="also exercise legacy and AEAD on one listener")
    parser.add_argument("--grpc", action="store_true", help="carry VMess in multiplexed HTTP/2 streams")
    parser.add_argument("--ech", action="store_true", help="enable ECH for the TLS gRPC listener")
    args = parser.parse_args()
    if args.ech and not args.grpc:
        parser.error("--ech requires --grpc")
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        primary, alternate = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                              for _ in range(2)]
        certificate = mux["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        grpc_probe = None
        ech_keys = None
        if args.grpc:
            http = runpy.run_path(str(CASES / "trojan-grpc-inbound-parity.py"))
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vmess-grpc-")))
            executable = directory / "probe"
            subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES / "fixtures/trojan-grpc-probe.go"],
                           cwd=http["h2"]["REFERENCE"], check=True, timeout=60)
            grpc_probe = http["expect_not_found"], executable
            if args.ech:
                ech_keys = http["ech"]["ech_key"](args.original)
        options = {"legacy": args.legacy, "grpc_probe": grpc_probe, "ech_keys": ech_keys}
        exercise(original, original, tcp, primary, alternate, *identity, alias=True, **options)
        for binary in (args.build, args.front_door):
            if binary:
                native = str(Path(binary).resolve())
                exercise(original, native, tcp, primary, alternate, *identity, alias=True, **options)
                exercise(native, native, tcp, primary, alternate, *identity, alias=False, **options)


if __name__ == "__main__":
    main()
