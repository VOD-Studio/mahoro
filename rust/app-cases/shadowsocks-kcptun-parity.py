#!/usr/bin/env python3
"""Compare native Shadowsocks TCP and forced UoT over a pinned Go Kcptun peer."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile
import time

CASES = Path(__file__).resolve().parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
controller = socks["controller"]
LOOPBACK = socks["LOOPBACK"]
daemon, free_ports, proxy_client, request, serving = (
    controller[name] for name in ("daemon", "free_ports", "proxy_client", "request", "serving")
)
PASSWORD = "local kcptun Shadowsocks fixture"
TCP_PAYLOAD = bytes(range(256)) * 519
LEAN_OPTIONS = {
    "key": "local alternate KCP fixture 密钥",
    "crypt": "aes",
    "mode": "fast3",
    "datashard": -1,
    "parityshard": -1,
    "framesize": 2048,
    "smuxbuf": 1025,
    "streambuf": 257,
    "keepalive": 1,
    "nocomp": True,
    "acknodelay": True,
}
V2_OPTIONS = {"smuxver": 2, "streambuf": 8192}
INVALID_SMUX = (
    ({"smuxver": -1}, "unsupported protocol version"),
    ({"keepalive": 1 << 55}, "keep-alive interval must be positive"),
    ({"keepalive": 4294967296}, "keep-alive timeout must be larger than keep-alive interval"),
    ({"framesize": -1}, "max frame size must be positive"),
    ({"framesize": 65536}, "max frame size must not be larger than 65535"),
    ({"smuxbuf": -1}, "max receive buffer must be positive"),
    ({"smuxbuf": 2147483648}, "max receive buffer cannot be larger than 2147483647"),
    ({"smuxbuf": 1024}, "max stream buffer must not be larger than max receive buffer"),
    ({"streambuf": -1}, "max stream buffer must be positive"),
)
RATE_LIMIT = 192_000
LARGE_SEND_WINDOW = {"sndwnd": 65536}
AES_CFB_MODES = ("aes-128", "aes-192")
AES_GCM_MODE = "aes-128-gcm"
PACKET_CIPHER_PROFILES = (
    ("salsa20", {"crypt": "salsa20"}, 2),
    ("salsa20-no-fec", {"crypt": "salsa20", "datashard": -1, "parityshard": -1,
                        "nocomp": True}, 1),
    ("twofish", {"crypt": "twofish"}, 2),
    ("twofish-no-fec", {"crypt": "twofish", "datashard": -1, "parityshard": -1,
                        "nocomp": True}, 1),
    ("3des", {"crypt": "3des"}, 2),
    ("3des-no-fec", {"crypt": "3des", "datashard": -1, "parityshard": -1,
                    "nocomp": True}, 1),
    ("cast5", {"crypt": "cast5"}, 2),
    ("cast5-no-fec", {"crypt": "cast5", "datashard": -1, "parityshard": -1,
                     "nocomp": True}, 1),
    ("blowfish", {"crypt": "blowfish"}, 2),
    ("blowfish-no-fec", {"crypt": "blowfish", "datashard": -1, "parityshard": -1,
                        "nocomp": True}, 1),
    ("xtea", {"crypt": "xtea"}, 2),
    ("xtea-no-fec", {"crypt": "xtea", "datashard": -1, "parityshard": -1,
                     "nocomp": True}, 1),
    ("tea", {"crypt": "tea"}, 2),
    ("tea-no-fec", {"crypt": "tea", "datashard": -1, "parityshard": -1,
                   "nocomp": True}, 1),
    ("xor", {"crypt": "xor"}, 2),
    ("xor-no-fec", {"crypt": "xor", "datashard": -1, "parityshard": -1,
                   "nocomp": True}, 1),
)


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def ready(mixed, echo):
    # Pinned Go binds its listeners during ApplyConfig, then enables forwarding.
    deadline = time.monotonic() + 5
    while True:
        try:
            with proxy_client(mixed, echo, "socks5") as socket:
                socket.settimeout(0.2)
                socket.sendall(b"ready")
                assert socks["read"](socket, 5) == b"ready"
                return
        except (AssertionError, OSError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def assert_pacing(started, length, rate):
    elapsed = time.monotonic() - started
    minimum = max(0, length - 96_000) / rate
    assert elapsed + 0.04 >= minimum, (rate, length, elapsed, minimum)


@contextmanager
def kcp_peer(executable, listener, options, log):
    command = [executable, "-forward", f"{LOOPBACK}:{listener}"]
    for field, value in options.items():
        value = str(value).lower() if isinstance(value, bool) else value
        command.append(f"-{field}={value}")
    with log.open("w+") as output:
        child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            for _ in range(200):
                lines = log.read_text().splitlines()
                if lines and lines[0].startswith(f"{LOOPBACK}:"):
                    yield int(lines[0].rsplit(":", 1)[1])
                    return
                if child.poll() is not None:
                    break
                time.sleep(0.025)
            raise AssertionError(log.read_text())
        except Exception:
            print(log.read_text())
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)


def verify(binary, original, fixture, work, endpoints, label, routed, expires=False, *,
           options=None, uot_version=None):
    ctl, mixed, relay_ctl, relay_mixed, listener, hop_ctl, hop_port = free_ports(7)
    tcp, udp, health = endpoints
    carriers = 2 if routed or expires else 1
    if options is None:
        options = LEAN_OPTIONS if routed else {}
    rate = options.get("ratelimit", 0)
    peer_options = {key: value for key, value in options.items() if key not in {"ratelimit", "sndwnd"}}
    relay = {
        "mixed-port": relay_mixed, "mode": "direct", "log-level": "warning",
        "listeners": [{"type": "shadowsocks", "name": "backend", "listen": LOOPBACK,
                       "port": listener, "cipher": "aes-128-gcm", "password": PASSWORD,
                       "udp": True}],
    }
    peer_log = work / f"{label}-peer.log"
    fallback = work / f"{label}-fallback.log"
    with ExitStack() as stack:
        stack.enter_context(daemon(original, json.dumps(relay), relay_ctl, relay_mixed))
        ready(relay_mixed, health)
        relay_port = stack.enter_context(kcp_peer(fixture, listener, peer_options, peer_log))
        proxies = [{"type": "ss", "name": "kcptun", "server": LOOPBACK, "port": relay_port,
                    "cipher": "aes-128-gcm", "password": PASSWORD, "udp": True,
                    "plugin": "kcptun", "udp-over-tcp": False}]
        if options:
            proxies[0]["plugin-opts"] = options
        if uot_version is not None:
            proxies[0]["udp-over-tcp-version"] = uot_version
        if expires:
            proxies[0]["plugin-opts"] = {"autoexpire": 1, "scavengettl": 1}
        if routed:
            proxies[0].update({"dialer-proxy": "hop", "udp-over-tcp-version": 2,
                               "plugin-opts": options | {"conn": carriers}})
            proxies.append({"type": "socks5", "name": "hop", "server": LOOPBACK,
                            "port": hop_port, "udp": True})
            stack.enter_context(daemon(original, json.dumps({"mixed-port": hop_port, "mode": "direct"}),
                                       hop_ctl, hop_port))
            ready(hop_port, health)
        client_config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                         "proxies": proxies, "rules": [f"DST-PORT,{health},DIRECT", "MATCH,kcptun"]}
        stack.enter_context(daemon(binary, json.dumps(client_config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        ready(mixed, health)

        if expires:
            with proxy_client(mixed, tcp, "socks5") as previous:
                previous.sendall(b"before expiry")
                assert socks["read"](previous, 13) == b"before expiry"
                # Its expiry plus TTL must fall after the first five-second sweep.
                time.sleep(3.35)
                with proxy_client(mixed, tcp, "socks5") as replacement:
                    replacement.sendall(b"replacement")
                    assert socks["read"](replacement, 11) == b"replacement"
                    previous.sendall(b"draining")
                    assert socks["read"](previous, 8) == b"draining"
                    previous.settimeout(7)
                    assert previous.recv(1) == b""
                    replacement.sendall(b"still open")
                    assert socks["read"](replacement, 10) == b"still open"
            observed = [line for line in peer_log.read_text().splitlines() if line.startswith("OPEN ")]
            assert len(observed) == 2 and len(set(observed)) == carriers, observed
            assert not fallback.exists() or not fallback.read_text().strip(), fallback.read_text()
            print(f"{binary}: {label} replaced and scavenged only the expired Kcptun carrier", flush=True)
            return

        def exchange_tcp(marker):
            payload = bytes([marker]) + TCP_PAYLOAD
            with proxy_client(mixed, tcp, "socks5") as stream:
                started = time.monotonic()
                stream.sendall(payload)
                assert socks["read"](stream, len(payload)) == payload
                if rate:
                    assert_pacing(started, len(payload), rate)

        tcp_streams = 1 if rate else 4
        with ThreadPoolExecutor(max_workers=tcp_streams) as workers:
            list(workers.map(exchange_tcp, range(tcp_streams)))

        client = socks["start_client"](stack, seconds=6)
        dst = socks["target"](LOOPBACK, udp)
        source_one = socks["exchange"](client, mixed, dst, b"first datagram through UoT")
        source_two = socks["exchange"](client, mixed, dst, bytes(range(256)) * 4)
        assert source_one == source_two, (source_one, source_two)

        lines = peer_log.read_text().splitlines()
        observed = [line.split()[1] for line in lines if line.startswith("OPEN ")]
        assert len(observed) == tcp_streams + 1 and len(set(observed)) == carriers, observed
        if routed:
            status, _, data = request(hop_ctl, "GET", "/connections")
            assert status == 200
            assert any(entry["metadata"]["network"] == "udp" and
                       entry["metadata"]["destinationPort"] == str(relay_port)
                       for entry in (data["connections"] or [])), data
        assert not fallback.exists() or not fallback.read_text().strip(), fallback.read_text()
    print(f"{binary}: {label} authenticated TCP, UoT and {carriers} Kcptun carrier(s)", flush=True)


def config_dispatch(binary, work, flavor):
    cases = [({}, ""), ({"smuxbuf": 8388608}, ""),
             ({"smuxbuf": 1025, "streambuf": 257}, ""),
             (V2_OPTIONS, ""), ({"smuxver": 3}, ""),
             *((options, "") for options, _ in INVALID_SMUX),
             ({"keepalive": -1}, ""),
             *(({"crypt": crypt}, "") for crypt in AES_CFB_MODES),
             ({"crypt": AES_GCM_MODE.upper()}, ""),
             ({"crypt": AES_GCM_MODE, "mtu": 85}, ""),
             ({"crypt": AES_GCM_MODE, "mtu": 86}, ""),
             ({"crypt": AES_GCM_MODE, "mtu": 77, "datashard": -1, "parityshard": -1}, ""),
             ({"crypt": AES_GCM_MODE, "mtu": 78, "datashard": -1, "parityshard": -1}, ""),
             ({"crypt": "salsa20"}, ""),
             ({"crypt": "twofish"}, ""),
             ({"crypt": "3des"}, ""),
             ({"crypt": "cast5"}, ""),
             ({"crypt": "blowfish"}, ""),
             ({"crypt": "xtea"}, ""),
             ({"crypt": "tea"}, ""),
             ({"crypt": "xor"}, ""),
             ({"ratelimit": RATE_LIMIT}, ""), (LARGE_SEND_WINDOW, ""),
             ({"rcvwnd": 65536}, ""), ({"rcvwnd": 65537}, ""),
             ({"rcvwnd": 65538}, ""), ({"rcvwnd": 4294967295}, ""),
             ({"rcvwnd": 4294967296}, "Shadowsocks kcptun receive window is unavailable")]
    for index, (options, diagnostic) in enumerate(cases):
        proxy = {"type": "ss", "name": "kcptun", "server": LOOPBACK, "port": 9,
                 "cipher": "aes-128-gcm", "password": PASSWORD, "plugin": "kcptun",
                 "plugin-opts": options}
        config = work / f"{flavor}-{index}.json"
        fallback = config.with_suffix(".fallback")
        config.write_text(json.dumps({"proxies": [proxy], "rules": ["MATCH,kcptun"]}))
        result = subprocess.run([binary, "-d", work, "-f", config, "-t"], capture_output=True,
                                text=True, timeout=5,
                                env=os.environ | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})
        error = diagnostic if flavor == "rust" else ""
        assert result.returncode == bool(error) and error in result.stdout + result.stderr, result
        delegated = fallback.exists() and bool(fallback.read_text().strip())
        assert delegated == (flavor == "front" and bool(diagnostic)), (flavor, diagnostic)
    print(f"{binary}: {len(cases)} Kcptun configuration dispatch checks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path, default=Path("target/debug/mahoro"))
    parser.add_argument("--front", type=Path)
    parser.add_argument("--peer", type=Path)
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = args.original.resolve()
    binaries = [("go", original)]
    if not args.reference_only:
        binaries.append(("rust", args.build.resolve()))
    if args.front:
        binaries.append(("front", args.front.resolve()))
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kcptun-parity-")))
        fixture = args.peer.resolve() if args.peer else work / "kcptun-peer"
        if not args.peer:
            subprocess.run(["go", "build", "-o", fixture, CASES / "fixtures/shadowsocks-kcptun-peer.go"],
                           cwd=CASES.parent.parent / "reference/mihomo", check=True)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        health = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        for name, binary in binaries:
            config_dispatch(binary, work, name)
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-default", False)
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-lean-routed", True)
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-v2", False,
                   options=V2_OPTIONS)
            for crypt in AES_CFB_MODES:
                verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-{crypt}", False,
                       options={"crypt": crypt})
            for version in (1, 2):
                verify(binary, original, fixture, work, (tcp, udp, health),
                       f"{name}-{AES_GCM_MODE}-uot{version}", False,
                       options={"crypt": AES_GCM_MODE}, uot_version=version)
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-uppercase", False,
                   options={"crypt": AES_GCM_MODE.upper()})
            for label, options, version in PACKET_CIPHER_PROFILES:
                verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-{label}", False,
                       options=options, uot_version=version)
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-paced", False,
                   options={"ratelimit": RATE_LIMIT})
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-large-send-window",
                   False, options=LARGE_SEND_WINDOW, uot_version=2)
            verify(binary, original, fixture, work, (tcp, udp, health), f"{name}-expiry", False, expires=True)


if __name__ == "__main__":
    main()
