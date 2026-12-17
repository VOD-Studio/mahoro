#!/usr/bin/env python3
"""Compare Trojan-SS layers in both directions with reference mihomo."""

import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
grpc = runpy.run_path(str(CASES / "proxy-grpc-parity.py"))
h2 = grpc["h2"]
trojan = runpy.run_path(str(CASES / "trojan-inbound-parity.py"))
LOOPBACK, daemon, free_ports, read, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "serving", "target")
)
check_config = trojan["tunnel"]["check_config"]
request = trojan["request"]
METHODS = (
    ("default", "", "tls"),
    ("aes128", "AEAD_AES_128_GCM", "ws"),
    ("aes192", "aes-192-gcm", "grpc"),
    ("aes256", "AES-256-GCM", "httpupgrade"),
    ("ccm128", "AES-128-CCM", "ws"),
    ("ccm192", "AEAD_AES_192_CCM", "tls"),
    ("ccm256", "aes-256-ccm", "grpc"),
    ("chacha20", "chacha20-ietf-poly1305", "tls"),
    ("chacha8", "CHACHA8-IETF-POLY1305", "ws"),
    ("xchacha20", "AEAD_XCHACHA20_POLY1305", "grpc"),
    ("xchacha8", "xchacha8-ietf-poly1305", "tls"),
    ("dummy", "DUMMY", "tls"),
    ("disabled", "blocked", "tls"),
    ("rc4", "RC4-MD5", "tls"),
    ("ctr128", "AES-128-CTR", "ws"),
    ("ctr192", "aes-192-ctr", "grpc"),
    ("ctr256", "AES-256-CTR", "httpupgrade"),
    ("cfb128", "AES-128-CFB", "tls"),
    ("cfb192", "AES-192-CFB", "ws"),
    ("cfb256", "aes-256-cfb", "grpc"),
    ("chacha", "CHACHA20", "tls"),
    ("ietf", "CHACHA20-IETF", "grpc"),
    ("xchacha", "XCHACHA20", "ws"),
)
RAW_METHODS = ("AES-128-GCM", "AES-128-CFB")
FRAME = "fixture-frame"
PASSWORD = "fixture-trojan"
FIRST_PAYLOAD = b"GET /echo HTTP/1.1\r\nHost: trojan-ss.test\r\n\r\n"


@contextmanager
def raw_bridge(executable, port, method, password):
    with subprocess.Popen([executable, f"{LOOPBACK}:{port}", method, password],
                          stdout=subprocess.PIPE, bufsize=0) as process:
        try:
            ready = h2["read_event"](process)
            assert ready["event"] == "ready", ready
            yield ready["port"]
        finally:
            process.terminate()
            process.wait(timeout=5)


def ss(method, *, enabled=True, password=FRAME):
    return {"enabled": enabled, "password": password} | ({"method": method} if method else {})


def shapes(relay_ports):
    listeners, proxies = [], []
    for (name, method, transport), port in zip(METHODS, relay_ports, strict=True):
        options = ss(method, enabled=name != "disabled")
        listener = {"name": name, "type": "trojan", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "client", "password": PASSWORD}],
                    "ss-option": options, "certificate": "server.pem", "private-key": "server.key"}
        proxy = {"name": name, "type": "trojan", "server": LOOPBACK, "port": port, "password": PASSWORD,
                 "udp": True, "skip-cert-verify": True, "ss-opts": options}
        if transport in ("ws", "httpupgrade"):
            listener["ws-path"] = "/bridge"
            proxy["network"] = "ws"
            proxy["ws-opts"] = {"path": "/bridge?ed=1024", "v2ray-http-upgrade": transport == "httpupgrade"}
        elif transport == "grpc":
            listener["grpc-service-name"] = "Secure"
            proxy["network"] = "grpc"
            proxy["grpc-opts"] = {"grpc-service-name": "Secure"}
        listeners.append(listener)
        proxies.append(proxy)
    proxies.append(proxies[0] | {"name": "wrong-layer", "ss-opts": ss("", password="wrong")})
    proxies.append(proxies[0] | {"name": "wrong-user", "password": "wrong"})
    return listeners, proxies


def verify(client, server, executable, tcp, udp, identity):
    relay_ctl, relay_mixed, ctl, mixed, *ports = free_ports(4 + len(METHODS) + len(RAW_METHODS))
    listeners, proxies = shapes(ports[:len(METHODS)])
    raw_listeners = list(zip(RAW_METHODS, ports[len(METHODS):], strict=True))
    for method, port in raw_listeners:
        listeners.append({"name": f"Plain-{method}", "type": "trojan", "listen": LOOPBACK, "port": port,
                          "users": [{"username": "raw", "password": PASSWORD}], "ss-option": ss(method)})
    # Finish the reference tunnel's first read before it dials the local echo
    # socket. An interrupted encrypted read in its asynchronous peek loses bytes.
    backend = f"""mixed-port: {relay_mixed}
mode: direct
log-level: warning
listeners: {json.dumps(listeners)}
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [{tcp}]
"""
    front = f"""mixed-port: {mixed}
mode: rule
log-level: warning
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver: [127.0.0.1:9]
proxies: {json.dumps(proxies)}
proxy-groups: [{{name: Route, type: select, proxies: {json.dumps([node["name"] for node in proxies])}}}]
rules: ["MATCH,Route"]
"""
    server_cert, server_key = identity
    fixtures = {"server.pem": server_cert.read_bytes(), "server.key": server_key.read_bytes()}
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-ss-parity-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, backend, relay_ctl, relay_mixed, fixtures, env=env))
        home = stack.enter_context(daemon(client, front, ctl, mixed, env=env))
        for name, _, _ in METHODS:
            assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            try:
                with grpc["tunnel"](mixed, tcp, FIRST_PAYLOAD) as stream:
                    for size in (15, 33, 16_401, 97):
                        payload = (bytes(range(251)) * (size // 251 + 1))[:size]
                        stream.sendall(payload)
                        assert read(stream, size) == payload
                h2["shared"]["udp_roundtrip"](ctl, mixed, udp)
            except Exception as error:
                raise AssertionError((client, server, name)) from error
        for name in ("wrong-layer", "wrong-user"):
            assert request(ctl, "PUT", "/proxies/Route", {"name": name})[0] == 204
            h2["expect_rejected"](mixed, tcp)

        for method, port in raw_listeners:
            with raw_bridge(executable, port, method, FRAME) as raw, trojan["connect"](raw) as stream:
                trojan["handshake"](stream, PASSWORD, target(LOOPBACK, tcp))
                stream.sendall(FIRST_PAYLOAD)
                assert read(stream, len(FIRST_PAYLOAD)) == FIRST_PAYLOAD
        for options, error in ((ss("", password=""), "empty password"),
                               (ss("2022-blake3-aes-128-gcm"), "cipher not supported")):
            before = json.dumps(proxies)
            invalid = [proxies[0] | {"ss-opts": options}, *proxies[1:]]
            check_config(client, home, front.replace(before, json.dumps(invalid), 1), error, env=env)

        assert not fallback.exists() or not fallback.read_bytes(), (client, server)
    print(f"{client} → {server}: {len(METHODS)} Trojan-SS TCP/UDP cases, raw ingress and rejection passed",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-trojan-ss-")))
        executable = directory / "probe"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/trojan-ss-probe.go"],
                       cwd=h2["REFERENCE"], check=True, timeout=60)
        tls = trojan["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(tls("localhost"))
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), h2["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), h2["vmess"]["Echo"])))
        original = str(Path(args.original).resolve())
        verify(original, original, executable, tcp, udp, identity)
        for binary in (args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                verify(binary, original, executable, tcp, udp, identity)
                verify(original, binary, executable, tcp, udp, identity)


if __name__ == "__main__":
    main()
