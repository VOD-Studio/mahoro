#!/usr/bin/env python3
"""Compare named VMess listeners with live mihomo clients and relays."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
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
WS_CLEAR, WS_SECURE, WS_RELOADED = "/bridge/", "/secure", "/replacement/"
WS_STANDALONE = "/standalone/session/"


def inspect(control, network, name, user, origin, kind="Vmess"):
    entries = [row for row in flows(control)
               if row["metadata"]["inboundName"] == name and row["metadata"]["network"] == network
               and row["metadata"]["destinationPort"] == str(origin)]
    row, = entries
    meta = row["metadata"]
    assert (meta["type"], meta["inboundUser"], row["rule"], row["chains"]) == (
        kind, user, "InUser", ["DIRECT"],
    ), row
    return meta


def exercise(client_binary, server_binary, tcp, primary, alternate, cert, key, *, alias, legacy,
             grpc_probe=None, ech_keys=None, web_transport=None, websocket=None, mkcp=False):
    client_ctl, mixed, server_ctl, server_mixed, plain, secure, *extra_ports = free_ports(
        6 + bool(web_transport) + 2 * mkcp,
    )
    web_only = extra_ports[0] if web_transport else plain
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
    if web_transport:
        listeners[0]["ws-path"] = "GET " + WS_CLEAR
        listeners[1]["ws-path"] = WS_SECURE
        listeners.append(listener | {"name": "WebOnly", "port": web_only,
                                     "ws-path": "GET localhost/standalone/{name}/{$}"})
    if mkcp:
        listeners[0]["mkcp-config"] = {"enable": True, "header": "wechat-video", "mtu": 1200, "tti": 20,
                                       "uplink-capacity": 8, "downlink-capacity": 12, "congestion": True,
                                       "write-buffer": 65536, "read-buffer": 65536}
        listeners[1]["mkcp-config"] = {"enable": True, "header": "dtls", "seed": "local-wire-fixture"}
    listener_names = {entry["port"]: entry["name"] for entry in listeners}
    rules = ["IN-USER,main,DIRECT", "IN-USER,alias,DIRECT", "MATCH,REJECT"]
    server = config(server_mixed, listeners=listeners, rules=rules)
    cases = [
        ("AES", plain, "aes-128-gcm", {}),
        ("AESAuthenticated", web_only, "aes-128-gcm", {"authenticated-length": True, "global-padding": True}),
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
    if mkcp:
        cases.append(("SocksHop", plain, "aes-128-gcm", {"dialer-proxy": "Hop"}))
    excluded = "64239c67-c0b0-4a42-95b9-5f7484db583b"
    cases.append(("WrongUUID", plain, "aes-128-gcm", {"uuid": excluded, "alterId": int(legacy)}))
    proxies = [{"name": name, "type": "vmess", "server": LOOPBACK, "port": port, "udp": True,
                "cipher": cipher, "uuid": UUID, "alterId": 0, **extra} for name, port, cipher, extra in cases]
    hosts = {"udp-target.test": LOOPBACK}
    if mkcp:
        network_by_port = {plain: "mkcp", secure: "kcp"}
        opts_by_port = {entry["port"]: {key: value for key, value in entry["mkcp-config"].items() if key != "enable"}
                        for entry in listeners}
        for proxy in proxies:
            proxy.update({"network": network_by_port[proxy["port"]], "mkcp-opts": opts_by_port[proxy["port"]]})
            if ech_config and proxy["port"] == secure:
                proxy["servername"] = "localhost"
                proxy["ech-opts"] = {"enable": True, "config": ech_config}
        proxies[0]["server"] = "mkcp-peer.test"
        hosts["mkcp-peer.test"] = ["2001:db8::1", LOOPBACK]
        hop_ctl, hop_mixed = extra_ports
        proxies.append({"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop_mixed, "udp": True})
    replacement = "Replacement" if grpc_probe else "WrongUUID"
    if grpc_probe:
        web_paths = {plain: WS_CLEAR + "child?test=1", secure: WS_SECURE}
        if web_transport:
            web_paths[web_only] = WS_STANDALONE
        for proxy in proxies:
            if web_transport:
                path = web_paths[proxy["port"]]
                proxy.update({"network": "ws", "ws-opts": ws_options(path, web_transport)})
                if proxy["port"] == web_only:
                    proxy["ws-opts"]["headers"] = {"Host": "localhost"}
            else:
                selected_service = SERVICE if proxy["port"] == plain else CUSTOM_PATH + "?transport=grpc"
                proxy.update({"network": "grpc", "grpc-opts": {
                    "grpc-service-name": selected_service, "max-connections": 1,
                }})
            if proxy["port"] == secure:
                proxy["servername"] = "localhost"
                if ech_config:
                    proxy["ech-opts"] = {"enable": True, "config": ech_config}
        updated = {"ws-opts": ws_options(WS_RELOADED, web_transport)} if web_transport else {
            "grpc-opts": {"grpc-service-name": RELOADED_SERVICE},
        }
        proxies.append(proxies[-1] | updated | {"name": replacement})
        if web_transport:
            for source, name, service in (("AES", "GrpcPlain", SERVICE), ("TLS", "GrpcTLS", CUSTOM_PATH)):
                proxy = {key: value for key, value in next(node for node in proxies if node["name"] == source).items()
                         if key != "ws-opts"}
                proxies.append(proxy | {"name": name, "network": "grpc", "grpc-opts": {"grpc-service-name": service}})
    group = [{"name": "Route", "type": "select", "proxies": [proxy["name"] for proxy in proxies]}]
    client = config(mixed, proxies=proxies, rules=["MATCH,Route"], hosts=hosts, **{"proxy-groups": group})
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-inbound-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with (ExitStack() as hops,
              daemon(server_binary, server, server_ctl, server_mixed, files, env=env),
              daemon(client_binary, client, client_ctl, mixed, env=env)):
            if mkcp:
                hop_config = config(hop_mixed, rules=[f"DST-PORT,{plain},DIRECT", "MATCH,REJECT"])
                hops.enter_context(daemon(server_binary, hop_config, hop_ctl, hop_mixed, env=env))
                with socket.socket() as probe:
                    probe.settimeout(1)
                    assert probe.connect_ex((LOOPBACK, plain)) != 0, "mKCP listener unexpectedly accepted TCP"
            if grpc_probe:
                check_http_grpc(grpc_probe, plain, secure, ech_config, websocket=bool(web_transport))
            if web_transport:
                check_http_upgrade(websocket, plain, secure, web_only, cert)
                websocket["check_http2_routes"](grpc_probe[1], plain)
            for name, port, _, extra in cases:
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                if name == "WrongUUID":
                    brutal["failed_tunnel"](mixed, tcp)
                    assert not flows(server_ctl), flows(server_ctl)
                    print(f"{client_binary} -> {server_binary}: VMess rejected unknown UUID", flush=True)
                    continue
                user = "alias" if name == "Alias" else "main"
                listener_name = listener_names[port]
                with mux["grpc"]["tunnel"](mixed, tcp, b"VMess inbound") as wire:
                    packet = bytes(range(256)) * 191
                    wire.sendall(packet)
                    assert mux["read"](wire, len(packet)) == packet
                    meta = inspect(server_ctl, "tcp", listener_name, user, tcp)
                    if grpc_probe and name in ("AES", "TLS"):
                        if web_transport:
                            parallel = "GrpcTLS" if port == secure else "GrpcPlain"
                            assert request(client_ctl, "PUT", "/proxies/Route", {"name": parallel})[0] == 204
                            with mux["grpc"]["tunnel"](mixed, tcp, b"gRPC during WebSocket"):
                                wire.sendall(b"while gRPC is open")
                                assert mux["read"](wire, 18) == b"while gRPC is open"
                            assert request(client_ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                        else:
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
                    if name == "SocksHop":
                        entries = flows(hop_ctl)
                        assert any(row["metadata"]["type"] == "Socks5"
                                   and row["metadata"]["network"] == "udp"
                                   and row["metadata"]["destinationPort"] == str(plain)
                                   for row in entries), entries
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
                if web_transport:
                    listeners[0]["ws-path"] = WS_RELOADED
                rules.insert(0, "IN-USER,replacement,DIRECT")
                updated = config(server_mixed, listeners=listeners, rules=rules)
                assert request(server_ctl, "PUT", "/configs", {"payload": updated})[0] == 204
                if mkcp:
                    assert_mkcp_session_closed(wire)
                else:
                    wire.sendall(b"after reload")
                    assert mux["read"](wire, 12) == b"after reload"
                if grpc_probe:
                    grpc_probe[0](grpc_probe[1], plain, SERVICE, False, "")
                if not grpc_probe or web_transport:
                    brutal["failed_tunnel"](mixed, tcp)
                assert request(client_ctl, "PUT", "/proxies/Route", {"name": replacement})[0] == 204
                with mux["grpc"]["tunnel"](mixed, tcp, b"new user"):
                    entries = flows(server_ctl)
                    assert any(row["metadata"]["inboundUser"] == "replacement" for row in entries), entries
            print(f"{client_binary} -> {server_binary}: VMess inbound credential reload passed", flush=True)
        assert not fallback.exists() or not fallback.read_bytes(), (client_binary, server_binary)


def assert_mkcp_session_closed(wire):
    wire.settimeout(1)
    try:
        wire.sendall(b"after reload")
        assert wire.recv(12) == b""
    except (BrokenPipeError, ConnectionResetError, TimeoutError):
        pass


def ws_options(path, transport):
    options = {"path": path, "max-early-data": 8, "early-data-header-name": "Sec-WebSocket-Protocol"}
    if transport == "httpupgrade":
        options.update({"v2ray-http-upgrade": True, "v2ray-http-upgrade-fast-open": True})
    return options


def check_http_upgrade(websocket, plain, secure, web_only, cert):
    upgrade = websocket["upgrade"]
    connect = websocket["trojan"]["connect"]
    context = ssl.create_default_context(cafile=str(cert))
    context.set_alpn_protocols(["http/1.1"])
    with connect(plain) as wire:
        assert upgrade(wire, "/bridge", framed=True, status=307)["Location"] == WS_CLEAR
    with connect(plain) as wire:
        redirect = upgrade(wire, "/bridge//child?test=1", framed=True, status=307)
        assert redirect["Location"] == "/bridge/child?test=1"
    with connect(plain) as wire:
        upgrade(wire, "/other", framed=False, status=404)
    with connect(plain) as wire:
        upgrade(wire, WS_CLEAR, framed=False, protocol=None)
    with connect(secure, context) as wire:
        assert wire.selected_alpn_protocol() == "http/1.1"
        upgrade(wire, "/other", framed=True, status=404)
    with connect(web_only) as wire:
        assert upgrade(wire, WS_STANDALONE, framed=True, method="POST", status=405)["Allow"] == "GET, HEAD"
    with connect(web_only) as wire:
        upgrade(wire, WS_STANDALONE, framed=False, host="other.test", status=404)


def check_client_certificates(binary, websocket, cert, key, ca, authorized, foreign):
    control, mixed, port = free_ports(3)
    listener = {"type": "vmess", "name": "MutualTLS", "listen": LOOPBACK, "port": port,
                "ws-path": WS_SECURE, "certificate": "server.pem", "private-key": "server.key",
                "client-auth-cert": "client-ca.pem", "users": [{"username": "main", "uuid": UUID}]}
    files = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes(), "client-ca.pem": ca.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-mtls-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config(mixed, listeners=[listener]), control, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                for identity, expected in ((None, False), (foreign, False), (authorized, True)):
                    context = ssl.create_default_context(cafile=str(cert))
                    context.minimum_version = context.maximum_version = version
                    if identity:
                        context.load_cert_chain(*identity)
                    try:
                        with websocket["trojan"]["connect"](port, context) as wire:
                            websocket["upgrade"](wire, WS_SECURE, framed=True)
                        authorized_connection = True
                    except (ssl.SSLError, ConnectionError, EOFError):
                        authorized_connection = False
                    assert authorized_connection == expected, (binary, version, identity, authorized_connection)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: VMess client certificate inference on TLS 1.2 and TLS 1.3 passed 6/6", flush=True)


def check_http_grpc(grpc_probe, plain, secure, ech_config, *, websocket):
    expect_not_found, executable = grpc_probe
    for port, service, tls, encrypted in (
        (plain, SERVICE, False, ""), (secure, CUSTOM_PATH, True, ech_config),
    ):
        expect_not_found(executable, port, "/wrong", tls, encrypted)
        expect_not_found(executable, port, service, tls, encrypted, method="GET")
        expect_not_found(executable, port, service, tls, encrypted, content="text/plain")
    if not websocket:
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
    carriers = parser.add_mutually_exclusive_group()
    carriers.add_argument("--grpc", action="store_true", help="carry VMess in multiplexed HTTP/2 streams")
    carriers.add_argument("--mkcp", action="store_true", help="carry VMess over reliable UDP")
    carriers.add_argument("--web-transport", choices=("ws", "httpupgrade"),
                          help="carry VMess over HTTP upgrades with gRPC on the same ports")
    parser.add_argument("--ech", action="store_true", help="enable ECH for the TLS HTTP listener")
    args = parser.parse_args()
    if args.ech and not (args.grpc or args.web_transport or args.mkcp):
        parser.error("--ech requires --grpc, --web-transport or --mkcp")
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), framing["TcpEcho"])))
        primary, alternate = [stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
                              for _ in range(2)]
        certificate = mux["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        grpc_probe = None
        ech_keys = None
        websocket = None
        if args.web_transport:
            websocket = runpy.run_path(str(CASES / "trojan-websocket-inbound-parity.py"))
            mtls = runpy.run_path(str(CASES / "controller-mtls-parity.py"))
            client_home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vmess-client-")))
            client_certificates = mtls["credentials"](client_home)
            for binary in (original, args.build, args.front_door):
                if binary:
                    check_client_certificates(str(Path(binary).resolve()), websocket, *identity, *client_certificates)
        if args.grpc or args.web_transport or args.ech:
            http = runpy.run_path(str(CASES / "trojan-grpc-inbound-parity.py"))
        if args.grpc or args.web_transport:
            directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vmess-grpc-")))
            executable = directory / "probe"
            subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/trojan-grpc-probe.go"],
                           cwd=http["h2"]["REFERENCE"], check=True, timeout=60)
            grpc_probe = http["expect_not_found"], executable
        if args.ech:
            ech_keys = http["ech"]["ech_key"](args.original)
        options = {"legacy": args.legacy, "grpc_probe": grpc_probe, "ech_keys": ech_keys,
                   "web_transport": args.web_transport, "websocket": websocket, "mkcp": args.mkcp}
        exercise(original, original, tcp, primary, alternate, *identity, alias=True, **options)
        for binary in (args.build, args.front_door):
            if binary:
                native = str(Path(binary).resolve())
                exercise(original, native, tcp, primary, alternate, *identity, alias=True, **options)
                if args.mkcp:
                    exercise(native, original, tcp, primary, alternate, *identity, alias=False, **options)
                exercise(native, native, tcp, primary, alternate, *identity, alias=False, **options)


if __name__ == "__main__":
    main()
