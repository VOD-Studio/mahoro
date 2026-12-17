#!/usr/bin/env python3
"""Compare idle HTTP/2 shutdown for named VLESS, VMess, and Trojan Gun listeners."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import time

CASES = Path(__file__).resolve().parent
probe = runpy.run_path(str(CASES / "vless-xhttp-h2-idle-parity.py"))
shared = probe["shared"]
LOOPBACK, UUID, GRPC, daemon, free_ports, proxy_client, request, serving = (
    shared[name] for name in ("LOOPBACK", "UUID", "GRPC", "daemon", "free_ports", "proxy_client", "request", "serving")
)


def held_streams(client, probe_bin, listeners, destination):
    ctl, mixed = free_ports(2)
    nodes = []
    for listener in listeners:
        protocol = listener["type"]
        if protocol == "trojan" and "certificate" not in listener:
            clear_trojan = listener
            continue
        node = {"name": listener["name"], "type": listener["type"], "server": LOOPBACK,
                "port": listener["port"], "network": "grpc",
                "grpc-opts": {"grpc-service-name": listener["grpc-service-name"]}}
        user = listener["users"][0]
        if "password" in user:
            node["password"] = user["password"]
        else:
            node["uuid"] = user["uuid"]
        if protocol == "vmess":
            node.update({"alterId": 0, "cipher": "aes-128-gcm"})
        if "certificate" in listener:
            node["skip-cert-verify"] = True
            if protocol == "trojan":
                node["sni"] = "localhost"
            else:
                node.update({"tls": True, "servername": "localhost"})
        nodes.append(node)
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
              "proxy-groups": [{"name": "Gun", "type": "select", "proxies": [node["name"] for node in nodes]}],
              "rules": ["MATCH,Gun"]}

    def echo(stream, payload):
        stream.sendall(payload)
        assert probe["read"](stream, len(payload)) == payload

    with daemon(client, json.dumps(config), ctl, mixed), ExitStack() as stack:
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        active = []
        for node in nodes:
            assert request(ctl, "PUT", "/proxies/Gun", {"name": node["name"]})[0] == 204
            stream = stack.enter_context(proxy_client(mixed, destination, "socks5"))
            echo(stream, b"authenticated before HTTP/2 idle period")
            active.append(stream)
        # The pinned revision exposes cleartext Trojan Gun only at the listener.
        grpc = shared["ws"]["grpc"]
        trojan = shared["ws"]["trojan"]
        _, port = stack.enter_context(grpc["probe"](probe_bin, clear_trojan["port"], GRPC, False, ""))
        stream = stack.enter_context(trojan["connect"](port))
        trojan["handshake"](stream, clear_trojan["users"][0]["password"], trojan["target"](LOOPBACK, destination))
        echo(stream, b"authenticated before HTTP/2 idle period")
        active.append(stream)
        time.sleep(32)
        for stream in active:
            echo(stream, b"authenticated after HTTP/2 idle period")


def verify(listener, client, probe_bin, identity, destination):
    profiles = [(protocol, tls, websocket) for protocol in ("vless", "vmess", "trojan")
                for tls in (False, True) for websocket in (False, True)]
    control, mixed, *ports = free_ports(len(profiles) + 2)
    listeners = []
    for port, (protocol, tls, websocket) in zip(ports, profiles, strict=True):
        user = {"username": "loopback"}
        user.update({"password": "loopback-password"} if protocol == "trojan" else {"uuid": UUID})
        config = {"type": protocol, "name": f"{protocol}-{port}", "listen": LOOPBACK, "port": port,
                  "users": [user], "grpc-service-name": GRPC}
        if tls:
            config.update({"certificate": "server.pem", "private-key": "server.key"})
        elif protocol != "vmess":
            config["allow-insecure"] = True
        if websocket:
            config["ws-path"] = "GET /socket"
        listeners.append(config)
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
              "rules": ["MATCH,DIRECT"]}
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    with tempfile.TemporaryDirectory(prefix="mahoro-gun-h2-idle-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(listener, json.dumps(config), control, mixed, files,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(control, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            with ThreadPoolExecutor(len(ports) * 2 + 1) as pool:
                cases = {
                    pool.submit(probe["exercise"], port, identity if tls else None, use_request):
                    (protocol, tls, websocket, use_request)
                    for port, (protocol, tls, websocket) in zip(ports, profiles, strict=True)
                    for use_request in (False, True)
                }
                active = pool.submit(
                    held_streams, client, probe_bin,
                    [config for config, (_, _, websocket) in zip(listeners, profiles, strict=True) if not websocket],
                    destination,
                )
                for case, profile in cases.items():
                    try:
                        case.result()
                    except (OSError, AssertionError) as error:
                        raise AssertionError((listener, profile, error)) from error
                active.result()
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{listener}: 24 Gun idle GOAWAY and drain checks and six active streams passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [original, *[str(Path(value).resolve()) for value in (args.build, args.front_door) if value]]
    with ExitStack() as stack:
        certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        probe_bin = shared["xhttp"]["go_fixture"](stack, "trojan-grpc-probe")
        echo = shared["wire"]["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        destination = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo)))
        with ThreadPoolExecutor(len(binaries)) as pool:
            repeats = len(binaries)
            for _ in pool.map(
                verify, binaries, [original] * repeats, [probe_bin] * repeats, [identity] * repeats,
                [destination] * repeats,
            ):
                pass


if __name__ == "__main__":
    main()
