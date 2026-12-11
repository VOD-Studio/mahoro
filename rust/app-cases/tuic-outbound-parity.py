#!/usr/bin/env python3
"""Compare TUIC v4 and v5 daemon outbounds with the pinned Go client against the pinned Go server."""

import argparse
import base64
from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
hysteria = runpy.run_path(str(CASES / "hysteria-outbound-parity.py"))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
tcp, tcp_echo, udp_client, udp_echo = (
    hysteria[name] for name in ("tcp", "tcp_echo", "udp_client", "udp_echo")
)
LOOPBACK = "127.0.0.1"
UUID = "00112233-4455-6677-8899-aabbccddeeff"
PASSWORD = "fixture-password"
TOKEN = "fixture-token"


@contextmanager
def peer(binary, address, alpn):
    bind = f"[{address}]:0" if ":" in address else f"{address}:0"
    process = subprocess.Popen(
        [binary, bind], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "MAHORO_TUIC_ALPN": alpn}, text=True,
    )
    events = []
    try:
        actual = process.stdout.readline().strip()
        assert actual, process.stderr.read()
        cert = bytes.fromhex(process.stdout.readline().strip())

        def collect():
            for line in process.stdout:
                events.append(line.strip())

        reader = threading.Thread(target=collect, daemon=True)
        reader.start()
        yield int(actual.rsplit(":", 1)[1]), cert, events
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=5)
        finally:
            if process.poll() is None:
                process.kill()
        reader.join(timeout=5)
        stderr = process.stderr.read()
        assert not stderr, stderr


def wait_until(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


class ReadyReply(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"ready")


def wait_for_routed_tcp(mixed, ready_port):
    def routed():
        try:
            with controller["proxy_client"](mixed, ready_port, "socks5") as stream:
                stream.settimeout(0.2)
                return stream.recv(5, socket.MSG_WAITALL) == b"ready"
        except (AssertionError, OSError):
            return False

    assert wait_until(routed), "the daemon did not route the readiness connection"


def summary(events):
    def matching(prefix):
        return sorted(event.split(" ", 1)[1] for event in events if event.startswith(prefix + " "))

    return {
        "clients": len(matching("client")),
        "hello": matching("hello"),
        "tcp": matching("tcp"),
        "tcp-eof": matching("tcp-eof"),
        "uot-request": matching("uot-request"),
        "udp": matching("udp"),
    }


def exercise(binary, original, peer_binary, address, security, expected):
    ctl, mixed = free_ports(2)
    alpn = "h3"
    outbound = {"name": "Tu", "type": "tuic", "uuid": UUID, "password": PASSWORD}
    version4 = security.startswith("v4")
    fast_open = security in ("trusted", "v4-quic", "v4-uot")
    routed = security == "name"
    accepted = security not in ("wrong-pin", "wrong-auth", "v4-wrong-token")
    # v4 does not fragment, so native packets must fit one datagram.
    large = bytes(range(256)) * (4 if security == "v4" else 48)
    if security in ("trusted", "ech", "uot", "uot-v2") or version4:
        outbound["sni"] = "localhost"
    if fast_open:
        outbound["fast-open"] = True
    if version4:
        del outbound["uuid"], outbound["password"]
        outbound["token"] = "wrong fixture token" if security == "v4-wrong-token" else TOKEN
    if security == "v4-quic":
        outbound["udp-relay-mode"] = "quic"
    if security == "v4-uot":
        outbound.update({"udp-over-stream": True, "udp-over-stream-version": 2})
    if security == "skip":
        alpn = "tuic-interop"
        outbound.update({
            "skip-cert-verify": True, "alpn": [alpn], "udp-relay-mode": "quic",
            "max-open-streams": 2, "reduce-rtt": True,
        })
    if security == "name":
        outbound.update({
            "sni": "private.tuic.test", "name-cert-verify": "localhost",
            "congestion-controller": "bbr", "heartbeat-interval": 3000,
            "max-udp-relay-packet-size": 1400,
        })
    if security == "ech":
        generated = subprocess.check_output(
            [original, "generate", "ech-keypair", "public.tuic.test"], text=True,
        )
        config = generated.split("Key: ", 1)[0].removeprefix("Config: ").strip()
        outbound.update({"ech-opts": {"enable": True, "config": config},
                         "congestion-controller": "cubic"})
    if security == "uot":
        outbound["udp-over-stream"] = True
    if security == "uot-v2":
        outbound.update({"udp-over-stream": True, "udp-over-stream-version": 2})
    if security == "wrong-auth":
        outbound.update({"password": "wrong fixture password", "sni": "localhost"})

    readiness = (
        controller["serving"](socketserver.TCPServer((LOOPBACK, 0), ReadyReply))
        if security == "v4-wrong-token" else nullcontext()
    )
    with (
        tempfile.TemporaryDirectory(prefix="mahoro-tuic-case-") as directory,
        peer(peer_binary, address, alpn) as (port, cert, events),
        readiness as ready_port,
    ):
        outbound.update({"server": address, "port": port})
        if security == "pin":
            outbound.update({"fingerprint": hashlib.sha256(cert).hexdigest(),
                             "disable-sni": True, "sni": "localhost"})
        if security == "wrong-pin":
            outbound["fingerprint"] = "00" * 32
        fallback = Path(directory, "fallback.log")
        ca = ssl.DER_cert_to_PEM_cert(cert)
        config = {
            "mixed-port": mixed, "ipv6": True, "mode": "rule", "log-level": "debug",
            "tls": {"custom-certifactes": [ca]},
            "rules": ["MATCH,Tu"], "proxies": [outbound],
        }
        if ready_port is not None:
            config["rules"].insert(0, f"DST-PORT,{ready_port},DIRECT")
        environment = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}
        if binary == original:
            # The pinned outbound snapshots its root pool before the daemon installs inline CAs.
            ca_file = Path(directory, "ca.pem")
            ca_file.write_text(ca)
            environment["SSL_CERT_FILE"] = str(ca_file)
        if routed:
            hop_ctl, hop_mixed = free_ports(2)
            config["proxies"].append(
                {"type": "socks5", "name": "Hop", "server": LOOPBACK, "port": hop_mixed, "udp": True}
            )
            outbound["dialer-proxy"] = "Hop"
            hop = daemon(
                original, json.dumps({"mixed-port": hop_mixed, "mode": "direct", "ipv6": True}),
                hop_ctl, hop_mixed, env={"SKIP_SYSTEM_IPV6_CHECK": "true"},
            )
        else:
            hop = nullcontext()
        with hop, daemon(binary, json.dumps(config), ctl, mixed, env=environment):
            status, _, info = request(ctl, "GET", "/proxies/Tu")
            assert (status, info["type"], info["udp"], info["tfo"]) == (200, "Tuic", True, fast_open), info
            if ready_port is not None:
                # SOCKS can acknowledge a request before the Go tunnel handles external traffic.
                wait_for_routed_tcp(mixed, ready_port)
            if accepted:
                with (
                    tcp(mixed, "echo.example") as first, tcp(mixed, "echo.example") as second,
                    udp_client() as datagrams,
                ):
                    tcp_echo(first, bytes(range(256)) * 512)
                    tcp_echo(second, b"second TUIC stream")
                    udp_echo(datagrams, mixed, address, b"short UDP")
                    udp_echo(datagrams, mixed, address, large)
                assert wait_until(lambda: summary(events)["tcp-eof"].count("echo.example:8080") == 2)
            else:
                # Allow the five-second tunnel budget to expire before the observer times out.
                timeout = 8 if ready_port is not None else 5
                expect_eof = security == "v4-wrong-token"
                for _ in range(2):
                    # The SOCKS handshake completes before TUIC checks the token.
                    with tcp(mixed, "echo.example", accepted=expect_eof, timeout=timeout) as stream:
                        if expect_eof:
                            stream.sendall(b"must not forward")
                            assert stream.recv(1) == b"", "TUIC v4 token rejection must close with EOF"
                    time.sleep(0.5)
            # Keep the connection open long enough for late events to arrive.
            time.sleep(0.3)
            result = summary(events)
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    if binary == original:
        expected[security, address] = result
    else:
        assert result == expected[security, address], (result, expected[security, address])
    print(f"{Path(binary).name} {address} {security}: {json.dumps(result, sort_keys=True)}")
    return result


def exercise_subscription(binary, original, peer_binary, expected):
    ctl, mixed = free_ports(2)
    alpn = "tuic-sub"
    with (
        tempfile.TemporaryDirectory(prefix="mahoro-tuic-sub-") as directory,
        peer(peer_binary, LOOPBACK, alpn) as (port4, cert4, events4),
        peer(peer_binary, "::1", alpn) as (port6, cert6, events6),
    ):
        # Plain + Base64 TUIC v5 (native, sni, alpn, congestion_control) and v4 (IPv6, quic, disable_sni=1).
        links = "\n".join([
            f"tuic://{UUID}:{PASSWORD}@{LOOPBACK}:{port4}"
            f"?congestion_control=bbr&alpn={alpn}&sni=localhost&udp_relay_mode=native#Sub%20v5",
            f"tuic://{TOKEN}@[::1]:{port6}"
            f"?congestion_control=cubic&alpn={alpn}&disable_sni=1&udp_relay_mode=quic#Sub%20v5",
        ])
        sub_file = Path(directory, "tuic-sub.txt")
        sub_file.write_bytes(base64.b64encode(links.encode()))
        fallback = Path(directory, "fallback.log")
        ca = ssl.DER_cert_to_PEM_cert(cert4) + ssl.DER_cert_to_PEM_cert(cert6)
        config = {
            "mixed-port": mixed, "ipv6": True, "mode": "rule", "log-level": "debug",
            "tls": {"custom-certifactes": [ca]},
            "proxy-providers": {
                "TuicSub": {
                    "type": "file", "path": "tuic-sub.txt",
                    "override": {"skip-cert-verify": True},
                },
            },
            "proxy-groups": [{"name": "Pick", "type": "select", "use": ["TuicSub"]}],
            "rules": ["MATCH,Pick"],
        }
        environment = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}
        if binary == original:
            ca_file = Path(directory, "ca.pem")
            ca_file.write_text(ca)
            environment["SSL_CERT_FILE"] = str(ca_file)
        with daemon(binary, json.dumps(config), ctl, mixed, home=directory, env=environment):
            status, _, provider = request(ctl, "GET", "/providers/proxies/TuicSub")
            assert status == 200, provider
            names = [proxy["name"] for proxy in provider["proxies"]]
            assert names == ["Sub v5", "Sub v5-01"], names
            for name, host, payload_len in [("Sub v5", LOOPBACK, 3000), ("Sub v5-01", "::1", 2048)]:
                assert request(ctl, "PUT", "/proxies/Pick", {"name": name})[0] == 204
                with tcp(mixed, "echo.example") as stream, udp_client() as datagrams:
                    tcp_echo(stream, bytes(range(256)) * 64)
                    udp_echo(datagrams, mixed, host, bytes(range(256)) * (payload_len // 256))
            assert wait_until(lambda: len(summary(events4)["tcp-eof"]) == 1 and len(summary(events6)["tcp-eof"]) == 1)
            time.sleep(0.2)
            result = {"v5": summary(events4), "v4": summary(events6)}
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    if binary == original:
        expected["subscription"] = result
    else:
        assert result == expected["subscription"], (result, expected["subscription"])
    print(f"{Path(binary).name} subscription: {json.dumps(result, sort_keys=True)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", required=True)
    parser.add_argument("--original", required=True)
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    expected = {}
    cases = [
        (LOOPBACK, "trusted"), ("::1", "skip"), (LOOPBACK, "pin"), (LOOPBACK, "name"),
        (LOOPBACK, "ech"), (LOOPBACK, "uot"), (LOOPBACK, "uot-v2"), (LOOPBACK, "wrong-pin"),
        (LOOPBACK, "wrong-auth"), (LOOPBACK, "v4"), ("::1", "v4-quic"), (LOOPBACK, "v4-uot"),
        (LOOPBACK, "v4-wrong-token"),
    ]
    for binary in [args.original, *args.binaries]:
        for address, security in cases:
            exercise(binary, args.original, args.peer, address, security, expected)
        exercise_subscription(binary, args.original, args.peer, expected)


if __name__ == "__main__":
    main()
