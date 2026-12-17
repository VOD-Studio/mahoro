#!/usr/bin/env python3
"""Exercise bare and encrypted VLESS Vision over pinned Restls carriers."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import socketserver
import ssl
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
http = runpy.run_path(str(CASES / "vless-restls-http-parity.py"))
xhttp = runpy.run_path(str(CASES / "vless-restls-xhttp-parity.py"))
encryption = runpy.run_path(str(CASES / "vless-encryption-parity.py"))
wire = xhttp["wire"]
LOOPBACK, UUID, daemon, free_ports, request, serving, proxy_client = (
    wire[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "request", "serving", "proxy_client")
)
FLOW = "xtls-rprx-vision"
SERVICE = "RestlsVision"
VISION_ERROR = 'failed to use vision, maybe "tls" is not enable and "encryption" is empty'
WRAPPERS = {
    "tcp": "*restls.Restls",
    "tcp-tls12": "*restls.Restls",
    "websocket": "*deadline.Conn",
    "httpupgrade": "*deadline.Conn",
    "upgrade-eager": "*net.BufferedConn",
    "upgrade-fast": "*net.earlyConn",
    "http": "*vmess.httpConn",
    "h2": "*vmess.h2Conn",
    "grpc": "*gun.Conn",
    "xhttp": "*xhttp.Conn",
    "xhttp-split": "*xhttp.Conn",
    "xhttp-download": "*xhttp.Conn",
}


def carrier_config(carrier, port, pin, download, key):
    source = {"tcp-tls12": "tcp", "upgrade-eager": "httpupgrade", "upgrade-fast": "httpupgrade",
              "grpc": "tcp", "xhttp": "tcp", "xhttp-split": "tcp", "xhttp-download": "tcp"}
    network = source.get(carrier, carrier)
    hint = "tls12" if carrier == "tcp-tls12" else "tls13"
    node = wire["config_node"](network, port, hint, "firefox", pin)
    prefix = "encrypted" if key else "bare"
    node.update({"name": f"{prefix}-{carrier}", "flow": FLOW, "packet-encoding": "xudp"})
    node["restls-opts"]["restls-script"] = wire["HTTP_SCRIPT"]
    if key:
        node["encryption"] = f"mlkem768x25519plus.native.1rtt.{key}"
    if carrier == "grpc":
        node.update({"network": "grpc", "grpc-opts": {"grpc-service-name": SERVICE}})
    elif carrier.startswith("xhttp"):
        mode = "stream-one" if carrier == "xhttp" else "stream-up"
        node.update({"network": "xhttp", "alpn": ["h2"], "xhttp-opts": {"path": xhttp["PATH"], "mode": mode}})
        if carrier == "xhttp-split":
            node["xhttp-opts"]["download-settings"] = {}
        elif carrier == "xhttp-download":
            node["tls"] = False
            node["xhttp-opts"]["download-settings"] = {
                "port": download, "tls": True, "restls-opts": node.pop("restls-opts"),
            }
    elif carrier in ("upgrade-eager", "upgrade-fast"):
        node["ws-opts"].pop("max-early-data")
        node["ws-opts"].pop("early-data-header-name")
        node["ws-opts"]["v2ray-http-upgrade-fast-open"] = carrier == "upgrade-fast"
    return node


def peer_nodes(stack, covers, binaries, pin, key):
    nodes, listeners = [], []
    h2_probe = None
    ports = iter(free_ports(16))
    for active in (False, True):
        users = [{"username": "verified-vless", "uuid": UUID, "flow": FLOW}]
        decryption = ({"decryption": f"mlkem768x25519plus.native.600s.{key['x_priv']}"} if active else {})
        raw, download = next(ports), next(ports)
        plain = {"type": "vless", "listen": LOOPBACK, "users": users, "allow-insecure": True} | decryption
        listeners.extend((
            plain | {"name": f"raw-{active}", "port": raw},
            plain | {"name": f"download-{active}", "port": download,
                     "xhttp-config": {"path": xhttp["PATH"], "mode": "auto"}},
        ))
        ports_by_carrier = {}
        for carrier in ("tcp", "tcp-tls12", "websocket", "httpupgrade", "grpc", "xhttp"):
            port = next(ports)
            cover = covers["tls12" if carrier == "tcp-tls12" else "h2" if carrier in ("grpc", "xhttp") else "http/1.1"]
            websocket = carrier if carrier in ("websocket", "httpupgrade") else "tcp"
            listener = wire["listener"](websocket, port, cover) | decryption
            listener.update({"name": f"{carrier}-{active}", "users": users})
            listener["res-tls"]["restls-script"] = wire["HTTP_SCRIPT"]
            if carrier == "grpc":
                listener["grpc-service-name"] = SERVICE
            elif carrier == "xhttp":
                listener["xhttp-config"] = {"path": xhttp["PATH"], "mode": "auto"}
            listeners.append(listener)
            ports_by_carrier[carrier] = port
        relay = http["http1"]["HttpRelay"](raw)
        ingress = stack.enter_context(serving(relay))
        restls_relay = binaries["vless-restls-relay"]
        ports_by_carrier["http"] = stack.enter_context(http["restls_peer"](restls_relay, covers["http/1.1"], ingress))
        probe, ingress = stack.enter_context(http["http2"]["relay"](binaries["proxy-http2-relay"], raw, False))
        ports_by_carrier["h2"] = stack.enter_context(http["restls_peer"](restls_relay, covers["h2"], ingress))
        if not active:
            h2_probe = probe
        download_restls = stack.enter_context(http["restls_peer"](restls_relay, covers["h2"], download))
        ports_by_carrier.update({
            "upgrade-eager": ports_by_carrier["httpupgrade"], "upgrade-fast": ports_by_carrier["httpupgrade"],
            "xhttp-split": ports_by_carrier["xhttp"], "xhttp-download": download,
        })
        nodes.extend(carrier_config(carrier, ports_by_carrier[carrier], pin, download_restls,
                                    key["x_pub"] if active else None) for carrier in WRAPPERS)
    return nodes, listeners, h2_probe


def verify_client(binary, nodes, target, echo, h2_probe):
    ctl, mixed = free_ports(2)
    names = [node["name"] for node in nodes]
    with tempfile.TemporaryDirectory(prefix="mahoro-restls-vision-client-") as directory:
        home = Path(directory)
        fallback = home / "fallback.log"
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "proxies": nodes, "rules": ["MATCH,Route"],
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": names}],
        }
        body = json.dumps(settings)
        config = home / "probe.yaml"
        config.write_text(body)
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        result = subprocess.run([binary, "-d", home, "-f", config, "-t"], capture_output=True,
                                text=True, timeout=10, env=os.environ | env)
        assert result.returncode == 0, (binary, result.stdout, result.stderr)
        with daemon(binary, body, ctl, mixed, home=home, env=env):
            assert request(ctl, "PUT", "/configs", {"payload": body})[0] == 204
            for name in names:
                assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
                log = home / "process.log"
                offset = len(log.read_text())
                if name.startswith("bare-"):
                    carrier = name.removeprefix("bare-")
                    with proxy_client(mixed, target, "socks5") as stream:
                        stream.settimeout(7)
                        stream.sendall(b"must close before the VLESS request")
                        wire["gun"]["require_closed"](stream)
                    output = log.read_text()[offset:].replace(r'\"', '"')
                    assert f"vision: not a valid supported TLS connection: {WRAPPERS[carrier]}" in output, (binary, name, output)
                    assert VISION_ERROR in output, (binary, name, output)
                    if carrier == "h2":
                        assert not select.select([h2_probe.stdout], [], [], 0.1)[0], (binary, "sent HTTP/2 PUT")
                    print(f"{binary}: {name} closed with pinned Vision diagnostic", flush=True)
                else:
                    payload = wire["MESSAGE"]
                    with proxy_client(mixed, target, "socks5") as stream:
                        stream.sendall(payload)
                        assert wire["tls"]["mux"]["read"](stream, len(payload)) == payload, (binary, name)
                    udp = wire["udp"]
                    with ExitStack() as association:
                        sock = udp["start_client"](association, seconds=5)
                        udp["exchange"](sock, mixed, udp["target"](LOOPBACK, echo), b"authenticated Restls Vision UDP")
                    print(f"{binary}: {name} authenticated TCP and UDP", flush=True)
            assert request(ctl, "PUT", "/proxies/Route", {"name": "bare-tcp"})[0] == 204
            udp = wire["udp"]
            with ExitStack() as association:
                sock = udp["start_client"](association, seconds=0.5)
                udp["no_reply"](sock, mixed, b"\0\0\0" + udp["target"](LOOPBACK, echo) + b"must not relay")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def verify(original, candidates):
    with ExitStack() as stack:
        binaries = http["fixtures"](stack)
        cert = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(cert("localhost"))
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(identity[0].read_text())).hexdigest()
        covers = {}
        for label, hint, alpn in (("http/1.1", "tls13", "http/1.1"), ("h2", "tls13", "h2"),
                                  ("tls12", "tls12", "http/1.1")):
            covers[label], _ = stack.enter_context(wire["tls_cover"](binaries["vless-restls-cover"], identity, hint, alpn))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), encryption["PlainEcho"])))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), wire["udp"]["Echo"])))
        key = encryption["generate_vless_keys"](original)
        nodes, listeners, h2_probe = peer_nodes(stack, covers, binaries, pin, key)
        ctl, mixed = free_ports(2)
        config = json.dumps({
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": listeners,
            "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
        })
        stack.enter_context(daemon(original, config, ctl, mixed))
        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        for binary in (original, *candidates):
            verify_client(binary, nodes, target, echo, h2_probe)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(path).resolve()) for path in (args.build, args.front_door) if path]
    verify(original, candidates)


if __name__ == "__main__":
    main()
