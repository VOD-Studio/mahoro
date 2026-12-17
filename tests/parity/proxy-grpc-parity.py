#!/usr/bin/env python3
"""Exercise proxy gRPC streams against the reference Gun server over HTTP/2."""

import argparse
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
h2 = runpy.run_path(str(CASES / "proxy-http2-parity.py"))
trojan = runpy.run_path(str(CASES / "trojan-udp-parity.py"))
certificates = runpy.run_path(str(CASES / "controller-ech-parity.py"))
REFERENCE, LOOPBACK = h2["REFERENCE"], h2["LOOPBACK"]
vmess, vless = h2["vmess"], h2["vless"]
daemon, serving, socks = h2["daemon"], h2["serving"], h2["socks"]


@contextmanager
def relay(executable, port, secure, encrypted_backend, ping_log, stream_limit=None):
    arguments = [executable, f"{LOOPBACK}:{port}", "tls" if secure else "clear", "grpc"]
    if encrypted_backend:
        arguments.append("tls-backend")
    with ExitStack() as cleanup:
        env = os.environ.copy()
        if stream_limit is not None:
            env["MAHORO_PARITY_H2_STREAM_LIMIT"] = str(stream_limit)
        stderr = None
        if ping_log is not None:
            stderr = cleanup.enter_context(ping_log.open("wb"))
            env["GODEBUG"] = (env.get("GODEBUG", "") + ",http2debug=2").lstrip(",")
        process = cleanup.enter_context(subprocess.Popen(
            arguments, stdout=subprocess.PIPE, stderr=stderr, env=env, bufsize=0))
        try:
            ready = h2["read_event"](process)
            assert ready["event"] == "ready", ready
            yield process, ready["port"]
        finally:
            process.terminate()
            process.wait(timeout=5)


def request(process, authority, path, sni="", agent="grpc-go/1.36.0", query=""):
    event = h2["read_event"](process)
    expected = {
        "event": "request", "authority": authority, "http": "HTTP/2.0", "method": "POST",
        "contentType": "application/grpc", "acceptEncoding": "",
        "path": path, "query": query, "sni": sni, "userAgent": agent,
    }
    assert {key: event[key] for key in expected} == expected, event
    return event["connection"]


@contextmanager
def tunnel(mixed, port, payload, *, listen=LOOPBACK):
    with socket.create_connection((listen, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + socks["target"](LOOPBACK, port))
        reply = socks["read"](client, 4)
        assert reply[:3] == b"\x05\x00\x00", reply
        address_len = {1: 4, 4: 16}.get(reply[3])
        if address_len is None:
            assert reply[3] == 3, reply
            address_len = socks["read"](client, 1)[0]
        socks["read"](client, address_len + 2)
        client.sendall(payload)
        assert socks["read"](client, len(payload)) == payload
        yield client


def verify(binary, relays, hop, tcp, udp, ping_log, *, front_door=False):
    ctl, mixed = vmess["free_ports"](2)
    grpc = "    network: grpc\n"
    tls = "    tls: true\n    skip-cert-verify: true\n    servername: tunnel-sni.test\n"
    processes = {}
    nodes = f"  - {{name: hop, type: socks5, server: {LOOPBACK}, port: {hop}}}\n"
    for name, protocol, options in [
        ("vmess", "vmess", ""),
        ("vless", "vless", tls + "    dialer-proxy: hop\n"
         + "    grpc-opts: {grpc-service-name: '/bridge/tun?mode=test', grpc-user-agent: 'test/1'}\n"),
        ("trojan", "trojan", "    sni: tunnel-sni.test\n    grpc-opts: {grpc-service-name: Trojan}\n"),
        ("pool", "vmess", "    grpc-opts: {max-connections: '2', min-streams: 2, max-streams: 1}\n"),
        ("streams", "vmess", "    grpc-opts: {max-streams: 2}\n"),
        ("peer-limit", "vmess", "    grpc-opts: {max-connections: 1}\n"),
        ("peer-groups", "vmess", "    grpc-opts: {max-connections: 2, min-streams: 3}\n"),
        ("payload-length", "vmess", "    grpc-opts: {grpc-service-name: /gun-payload-length}\n"),
        ("ping", "vmess", "    grpc-opts: {ping-interval: 1}\n"),
        ("rejected", "vmess", "    grpc-opts: {grpc-service-name: /non-ok}\n"),
        ("grpc-error", "vmess", "    grpc-opts: {grpc-service-name: /grpc-error}\n"),
    ]:
        processes[name], port = relays[name]
        if protocol == "vmess":
            nodes += vmess["node"](name, port, "aes-128-gcm", grpc + options)
        elif protocol == "vless":
            nodes += vless["node"](name, port, grpc + options)
        else:
            nodes += trojan["node"](name, port, "tls") + grpc + options
    config = f"""mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
{nodes}proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(processes)}]}}
rules: ["MATCH,Choose"]
"""
    authorities = {
        "vmess": (f"{LOOPBACK}:{relays['vmess'][1]}", "/GunService/Tun"),
        "vless": ("tunnel-sni.test", "/bridge/tun", "tunnel-sni.test", "test/1", "mode=test"),
        "trojan": ("tunnel-sni.test", "/Trojan/Tun", "tunnel-sni.test"),
        "pool": (f"{LOOPBACK}:{relays['pool'][1]}", "/GunService/Tun"),
        "streams": (f"{LOOPBACK}:{relays['streams'][1]}", "/GunService/Tun"),
        "peer-limit": (f"{LOOPBACK}:{relays['peer-limit'][1]}", "/GunService/Tun"),
        "peer-groups": (f"{LOOPBACK}:{relays['peer-groups'][1]}", "/GunService/Tun"),
        "payload-length": (f"{LOOPBACK}:{relays['payload-length'][1]}", "/gun-payload-length"),
        "ping": (f"{LOOPBACK}:{relays['ping'][1]}", "/GunService/Tun"),
        "rejected": (f"{LOOPBACK}:{relays['rejected'][1]}", "/non-ok"),
        "grpc-error": (f"{LOOPBACK}:{relays['grpc-error'][1]}", "/grpc-error"),
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-proxy-grpc-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, env=env):
            def select(name):
                assert vmess["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204

            for name in ("vmess", "vless", "trojan", "payload-length"):
                select(name)
                h2["tcp_roundtrip"](mixed, tcp)
                first = request(processes[name], *authorities[name])
                h2["shared"]["udp_roundtrip"](ctl, mixed, udp)
                assert request(processes[name], *authorities[name]) == first

            for name, order in (("pool", [0, 0, 1, 1, 0]), ("streams", [0, 0, 1, 1, 2]),
                                ("peer-limit", [0, 1]), ("peer-groups", [0, 0, 1, 2, 2, 3, 1])):
                select(name)
                with ExitStack() as clients:
                    numbers = {}
                    connections = []
                    handles = []
                    for sequence in range(len(order)):
                        try:
                            handles.append(clients.enter_context(tunnel(mixed, tcp, bytes([sequence]) * 100)))
                        except (AssertionError, OSError) as error:
                            raise AssertionError(f"{binary}: {name} stream {sequence + 1} failed") from error
                        connection = request(processes[name], *authorities[name])
                        connections.append(numbers.setdefault(connection, len(numbers)))
                    assert connections == order, (name, connections)
                    handles[0].sendall(b"first carrier remains active")
                    assert socks["read"](handles[0], 28) == b"first carrier remains active"

            select("ping")
            with tunnel(mixed, tcp, b"before idle") as client:
                request(processes["ping"], *authorities["ping"])
                deadline = time.monotonic() + 5
                while True:
                    observed = ping_log.read_bytes()
                    if b"read PING len=8" in observed and b"wrote PING flags=ACK len=8" in observed:
                        break
                    assert time.monotonic() < deadline, observed[-4000:]
                    time.sleep(0.05)
                client.sendall(b"after idle")
                assert socks["read"](client, len(b"after idle")) == b"after idle"

            for name in ("rejected", "grpc-error"):
                select(name)
                h2["expect_rejected"](mixed, tcp)
                request(processes[name], *authorities[name])
        if front_door:
            assert fallback.read_bytes() == b"", binary
    print(f"{binary}: outbound gRPC TCP, UDP, payload framing, multiplexing, peer stream limits, PING and rejection passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-grpc-relay-")))
        executable = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/proxy-http2-relay.go"],
                       cwd=REFERENCE, check=True, timeout=60)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), h2["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), vmess["Echo"])))
        ctl, mixed, vm, vl, tr = vmess["free_ports"](5)
        cert, key = certificates["certificate"](directory, "proxy")
        backend = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        backend += vmess["listener"]("vmess", vm) + vless["listener"]("vless", vl) + trojan["listener"]("trojan", tr)
        stack.enter_context(daemon(original, backend, ctl, mixed,
                                   {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}))
        for binary in (original, args.build, args.front_door):
            if binary:
                with ExitStack() as probes:
                    ping_log = directory / "ping.log"
                    relays = {
                        name: probes.enter_context(relay(
                            executable, port, secure, name == "trojan", ping_log if name == "ping" else None,
                            stream_limit={"peer-limit": 1, "peer-groups": 2}.get(name),
                        ))
                        for name, port, secure in (("vmess", vm, False), ("vless", vl, True), ("trojan", tr, True),
                                                   ("pool", vm, False), ("streams", vm, False), ("ping", vm, False),
                                                   ("peer-limit", vm, False), ("peer-groups", vm, False),
                                                   ("payload-length", vm, False),
                                                   ("rejected", vm, False), ("grpc-error", vm, False))
                    }
                    verify(str(Path(binary).resolve()), relays, mixed, tcp, udp, ping_log,
                           front_door=binary == args.front_door)


if __name__ == "__main__":
    main()
