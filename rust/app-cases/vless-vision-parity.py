#!/usr/bin/env python3
"""Compare VLESS Vision (xtls-rprx-vision) outbound and named inbound across mihomo, mahoro, and Front Door."""

import argparse
import base64
from contextlib import ExitStack, contextmanager, suppress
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
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
read, target, start_udp_client, udp_exchange = (
    socks["read"], socks["target"], socks["start_client"], socks["exchange"],
)
LOOPBACK = "127.0.0.1"
UUID1 = "4a07b40a-4d43-4136-a19a-e45d2271641a"
UUID2 = "9c3178d4-2c2b-4d0a-92a1-7e7b8e1102bc"
ALIAS = "vision-mapped-credential"
ECH_PUBLIC_NAME = "public.vision.test"


def wait_for_vision(control_port, mixed_port, echo_port):
    deadline = time.monotonic() + 5
    last_error = None
    while time.monotonic() < deadline:
        status, _, provider = request(control_port, "GET", "/providers/proxies/vision-sub")
        if status == 200 and any(proxy["name"] == "SubVision" for proxy in provider["proxies"] or []):
            # The reference publishes the provider before the tunnel begins forwarding.
            try:
                probe = b"Vision readiness"
                with socks_tcp(mixed_port, "v-std.test", echo_port) as connection:
                    connection.sendall(probe)
                    assert read(connection, len(probe)) == probe
                return
            except (OSError, AssertionError) as error:
                last_error = error
        time.sleep(0.025)
    raise AssertionError("Vision did not route a readiness probe") from last_error


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ThreadedUDPServer(socketserver.ThreadingMixIn, socketserver.UDPServer):
    allow_reuse_address = True
    daemon_threads = True


class PlainEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(16384):
            self.request.sendall(data)


class BannerEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"SSH-2.0-VISION-TEST\r\n")
        while data := self.request.recv(4096):
            self.request.sendall(b"OK:" + data)


class EofEcho(socketserver.BaseRequestHandler):
    def handle(self):
        chunks = []
        while data := self.request.recv(4096):
            chunks.append(data)
        self.request.sendall(b"".join(chunks))


def tls_echo_handler(cert_path, key_path, version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))
    ctx.minimum_version = version
    ctx.maximum_version = version

    class TlsEcho(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with ctx.wrap_socket(self.request, server_side=True) as tls:
                    while data := tls.recv(16384):
                        tls.sendall(data)
            except OSError:
                pass

    return TlsEcho


@contextmanager
def serving(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def make_cert(directory, prefix, *, cn="localhost", san="DNS:localhost"):
    cert = Path(directory, f"{prefix}.pem")
    key = Path(directory, f"{prefix}.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName={san}",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth",
            "-out", cert, "-keyout", key,
        ],
        check=True, capture_output=True,
    )
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    return cert, key, hashlib.sha256(der).hexdigest()


def generate_ech_keypair(binary, public_name):
    result = subprocess.run(
        [str(binary), "generate", "ech-keypair", public_name],
        check=True, capture_output=True, text=True,
    )
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    config_b64 = ""
    key_lines = []
    in_pem = False
    for line in lines:
        if line.startswith("Config:"):
            config_b64 = line.split(":", 1)[1].strip()
        elif line.startswith("Key:"):
            pem_first = line.split(":", 1)[1].strip()
            if pem_first.startswith("-----BEGIN "):
                in_pem = True
                key_lines.append(pem_first)
        elif line.startswith("-----BEGIN "):
            in_pem = True
            key_lines.append(line)
        elif in_pem:
            key_lines.append(line)
            if line.startswith("-----END "):
                in_pem = False
    assert config_b64 and key_lines, result.stdout
    return config_b64, "\n".join(key_lines) + "\n"


@contextmanager
def socks_tcp(mixed_port, host, dst_port, *, accepted=True):
    with socket.create_connection((LOOPBACK, mixed_port), timeout=10) as client:
        client.settimeout(10)
        client.sendall(b"\x05\x01\x00")
        assert read(client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + target(host, dst_port))
        try:
            reply = client.recv(2)
        except (ConnectionResetError, TimeoutError):
            reply = b""
        if len(reply) == 1:
            reply += client.recv(1)
        if accepted:
            assert reply == b"\x05\x00", (host, dst_port, reply)
        if reply == b"\x05\x00":
            header = read(client, 2)
            read(client, {1: 4, 4: 16}[header[1]] + 2)
            if not accepted:
                with suppress(ConnectionResetError, BrokenPipeError, TimeoutError):
                    client.sendall(b"must-reject")
                    data = client.recv(16)
                    assert not data, f"expected rejection, got {data!r}"
        yield client


def tls_roundtrip(mixed_port, host, dst_port, ca_path, version, size):
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.minimum_version = version
    ctx.maximum_version = version
    payload = bytes((i * 31 + 7) % 251 for i in range(size))
    with socks_tcp(mixed_port, host, dst_port) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.version() == ("TLSv1.3" if version == ssl.TLSVersion.TLSv1_3 else "TLSv1.2")
            # Send and receive in parallel to avoid TCP deadlock on large payloads.
            received = bytearray()
            error = []

            def writer():
                try:
                    tls.sendall(payload)
                except Exception as exc:
                    error.append(exc)

            t = threading.Thread(target=writer, daemon=True)
            t.start()
            while len(received) < size:
                chunk = tls.recv(16384)
                assert chunk, f"short TLS echo: {len(received)}/{size}"
                received.extend(chunk)
            t.join(timeout=10)
            assert not error, error
            assert bytes(received) == payload


def plain_roundtrip(mixed_port, host, dst_port):
    with socks_tcp(mixed_port, host, dst_port) as sock:
        # 10 small packets trigger Vision `commandPaddingEnd` after 8 packets.
        for i in range(10):
            msg = f"pkt-{i:02d}".encode()
            sock.sendall(msg)
            assert read(sock, len(msg)) == msg
        # 24 KiB write exercises `ReshapeBuffer` (>8171 bytes).
        big = bytes((i * 17 + 3) % 251 for i in range(24000))
        received = bytearray()
        error = []

        def writer():
            try:
                sock.sendall(big)
            except Exception as exc:
                error.append(exc)

        t = threading.Thread(target=writer, daemon=True)
        t.start()
        while len(received) < len(big):
            chunk = sock.recv(16384)
            assert chunk, f"short plain echo: {len(received)}/{len(big)}"
            received.extend(chunk)
        t.join(timeout=10)
        assert not error, error
        assert bytes(received) == big


def banner_roundtrip(mixed_port, host, dst_port):
    with socks_tcp(mixed_port, host, dst_port) as sock:
        banner = read(sock, len(b"SSH-2.0-VISION-TEST\r\n"))
        assert banner == b"SSH-2.0-VISION-TEST\r\n", banner
        sock.sendall(b"client-hello-plain")
        assert read(sock, len(b"OK:client-hello-plain")) == b"OK:client-hello-plain"


def half_close_roundtrip(mixed_port, host, dst_port):
    with socks_tcp(mixed_port, host, dst_port) as sock:
        sock.sendall(b"reply-after-eof")
        sock.shutdown(socket.SHUT_WR)
        assert read(sock, len(b"reply-after-eof")) == b"reply-after-eof"


def xudp_roundtrip(mixed_port, host, udp_port, payload):
    with ExitStack() as stack:
        ch = start_udp_client(stack, seconds=5)
        udp_exchange(
            ch,
            mixed_port,
            target(host, udp_port),
            payload,
            origin=target(LOOPBACK, udp_port),
        )


def xudp_rejected(mixed_port, host, udp_port):
    with ExitStack() as stack:
        ch = start_udp_client(stack, seconds=1.5)
        try:
            udp_exchange(
                ch,
                mixed_port,
                target(host, udp_port),
                b"must-fail-udp",
                origin=target(LOOPBACK, udp_port),
            )
        except (TimeoutError, OSError, AssertionError):
            return
        raise AssertionError("expected PacketAddr UDP over Vision to be rejected")


def check_fallback_empty(path, label):
    if path.exists():
        text = path.read_text().strip()
        assert not text, f"{label} unexpectedly fell back to Go:\n{text}"


def exercise_pair(
    client_bin,
    server_bin,
    *,
    label,
    ports_map,
    outer_cert,
    outer_key,
    outer_fp,
    inner_cert,
    ech_pair=None,
):
    (
        srv_ctl,
        srv_mixed,
        vision_tls_port,
        vision_plain_port,
        cli_ctl,
        cli_mixed,
    ) = free_ports(6)

    listener_tls = {
        "name": "VisionTLS",
        "type": "vless",
        "listen": LOOPBACK,
        "port": vision_tls_port,
        "certificate": "server.pem",
        "private-key": "server.key",
        "users": [
            {"username": "alice", "uuid": UUID1, "flow": "xtls-rprx-vision"},
            {"username": "bob", "uuid": UUID2},
            {"username": "alias", "uuid": ALIAS, "flow": "xtls-rprx-vision"},
        ],
    }
    if ech_pair is not None:
        listener_tls["ech-key"] = ech_pair[1]

    srv_config = {
        "mixed-port": srv_mixed,
        "mode": "rule",
        "find-process-mode": "off",
        "log-level": "warning",
        "listeners": [
            listener_tls,
            {
                "name": "VisionPlain",
                "type": "vless",
                "listen": LOOPBACK,
                "port": vision_plain_port,
                "allow-insecure": True,
                "users": [{"username": "alice", "uuid": UUID1, "flow": "xtls-rprx-vision"}],
            },
        ],
        "rules": [
            "IN-USER,alice,DIRECT",
            "IN-USER,bob,DIRECT",
            "IN-USER,alias,DIRECT",
            "MATCH,REJECT",
        ],
    }

    ech_opts = {"enable": True, "config": ech_pair[0]} if ech_pair is not None else None

    def make_proxy(name, **extra):
        base = {
            "name": name,
            "type": "vless",
            "server": LOOPBACK,
            "port": vision_tls_port,
            "uuid": UUID1,
            "tls": True,
            "servername": "localhost",
            "skip-cert-verify": True,
            "udp": True,
        }
        if ech_opts is not None and extra.get("tls", True):
            base["ech-opts"] = ech_opts
        base.update(extra)
        return base

    sub_uri = (
        f"vless://{UUID1}@{LOOPBACK}:{vision_tls_port}"
        f"?security=tls&sni=localhost&flow=xtls-rprx-vision&fp=chrome&type=tcp#SubVision\n"
    )
    sub_b64 = base64.b64encode(sub_uri.encode()).decode()

    cli_config = {
        "mixed-port": cli_mixed,
        "mode": "rule",
        "find-process-mode": "off",
        "log-level": "warning",
        "tls": {"custom-certifactes": [outer_cert.read_text()]},
        "hosts": {
            "v-std.test": LOOPBACK,
            "v-udp443.test": LOOPBACK,
            "v-plain-user.test": LOOPBACK,
            "v-mismatch.test": LOOPBACK,
            "v-packetaddr.test": LOOPBACK,
            "v-nontls.test": LOOPBACK,
            "v-tls12.test": LOOPBACK,
            "v-sub.test": LOOPBACK,
        },
        "proxies": [
            make_proxy("v-std", flow="xtls-rprx-vision", **{"skip-cert-verify": False}),
            make_proxy(
                "v-udp443",
                uuid=ALIAS,
                flow="xtls-rprx-vision-udp443",
                **{
                    "client-fingerprint": "chrome",
                    "fingerprint": outer_fp,
                    "name-cert-verify": "localhost",
                    "skip-cert-verify": False,
                },
            ),
            make_proxy("v-plain-user"),
            make_proxy("v-mismatch", uuid=UUID2, flow="xtls-rprx-vision"),
            make_proxy("v-packetaddr", flow="xtls-rprx-vision", **{"packet-encoding": "packetaddr"}),
            {
                "name": "v-nontls",
                "type": "vless",
                "server": LOOPBACK,
                "port": vision_plain_port,
                "uuid": UUID1,
                "tls": False,
                "flow": "xtls-rprx-vision",
            },
            {
                "name": "v-tls12",
                "type": "vless",
                "server": LOOPBACK,
                "port": ports_map["tls12_outer"],
                "uuid": UUID1,
                "tls": True,
                "servername": "localhost",
                "skip-cert-verify": True,
                "flow": "xtls-rprx-vision",
            },
        ],
        "proxy-providers": {
            "vision-sub": {
                "type": "file",
                "path": "vision.sub",
            }
        },
        "proxy-groups": [
            {"name": "SubGroup", "type": "select", "use": ["vision-sub"]},
        ],
        "rules": [
            "DOMAIN,v-std.test,v-std",
            "DOMAIN,v-udp443.test,v-udp443",
            "DOMAIN,v-plain-user.test,v-plain-user",
            "DOMAIN,v-mismatch.test,v-mismatch",
            "DOMAIN,v-packetaddr.test,v-packetaddr",
            "DOMAIN,v-nontls.test,v-nontls",
            "DOMAIN,v-tls12.test,v-tls12",
            "DOMAIN,v-sub.test,SubGroup",
            "MATCH,REJECT",
        ],
    }

    srv_files = {"server.pem": outer_cert.read_bytes(), "server.key": outer_key.read_bytes()}
    cli_files = {"vision.sub": sub_b64.encode()}

    with tempfile.TemporaryDirectory(prefix="mahoro-vision-") as tmp:
        srv_fb = Path(tmp, "srv-fallback.log")
        cli_fb = Path(tmp, "cli-fallback.log")
        with (
            daemon(
                server_bin,
                json.dumps(srv_config),
                srv_ctl,
                srv_mixed,
                srv_files,
                env={"RUST_ANYTHING_FALLBACK_LOG": str(srv_fb)},
            ),
            daemon(
                client_bin,
                json.dumps(cli_config),
                cli_ctl,
                cli_mixed,
                cli_files,
                env={"RUST_ANYTHING_FALLBACK_LOG": str(cli_fb)},
            ),
        ):
            wait_for_vision(cli_ctl, cli_mixed, ports_map["plain"])
            # 1. Inner TLS 1.3 (128 KiB bidirectional) -> triggers commandPaddingDirect on both sides!
            tls_roundtrip(cli_mixed, "v-std.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 131072)
            # 2. Inner TLS 1.2 (32 KiB bidirectional) -> triggers commandPaddingEnd without direct copy!
            tls_roundtrip(cli_mixed, "v-std.test", ports_map["tls12"], inner_cert, ssl.TLSVersion.TLSv1_2, 32768)
            # 3. Plaintext 10 packets + 24 KiB ReshapeBuffer!
            plain_roundtrip(cli_mixed, "v-std.test", ports_map["plain"])
            # 4. Server-speaks-first banner (empty handshake write with long padding)!
            banner_roundtrip(cli_mixed, "v-std.test", ports_map["banner"])
            # 5. TCP half-close!
            half_close_roundtrip(cli_mixed, "v-std.test", ports_map["eof"])
            # 6. XUDP over Vision!
            xudp_roundtrip(cli_mixed, "v-std.test", ports_map["udp"], b"vision-xudp-1")
            xudp_roundtrip(cli_mixed, "v-std.test", ports_map["udp"], b"vision-xudp-" + b"Z" * 1200)

            # 7. Truncated flow `xtls-rprx-vision-udp443` + browser fingerprint + mapped UUID + cert pin!
            tls_roundtrip(cli_mixed, "v-udp443.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 65536)
            xudp_roundtrip(cli_mixed, "v-udp443.test", ports_map["udp"], b"vision-udp443-xudp")

            # 8. Empty client flow connecting to Vision user -> allowed!
            plain_roundtrip(cli_mixed, "v-plain-user.test", ports_map["plain"])

            # 9. vless:// subscription import (when not ECH, since URI doesn't carry ECH config)
            if ech_pair is None:
                tls_roundtrip(cli_mixed, "v-sub.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 32768)

            # 10. Negative cases: flow mismatch, PacketAddr UDP, non-TLS outer, TLS 1.2 outer!
            with socks_tcp(cli_mixed, "v-mismatch.test", ports_map["plain"], accepted=False):
                pass
            xudp_rejected(cli_mixed, "v-packetaddr.test", ports_map["udp"])
            with socks_tcp(cli_mixed, "v-nontls.test", ports_map["plain"], accepted=False):
                pass
            with socks_tcp(cli_mixed, "v-tls12.test", ports_map["plain"], accepted=False):
                pass

        check_fallback_empty(srv_fb, f"{label} server ({server_bin})")
        check_fallback_empty(cli_fb, f"{label} client ({client_bin})")
        print(f"PASS {label}", flush=True)


def exercise_config_validation(binaries):
    cases = [
        ("valid-vision", "xtls-rprx-vision", True),
        ("valid-udp443", "xtls-rprx-vision-udp443", True),
        ("ignored-short", "none", True),
        ("invalid-direct", "xtls-rprx-direct", False),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-vision-cfg-") as tmp:
        for name, flow, expect_ok in cases:
            cfg = {
                "mixed-port": 0,
                "mode": "rule",
                "proxies": [
                    {
                        "name": "p",
                        "type": "vless",
                        "server": "127.0.0.1",
                        "port": 443,
                        "uuid": UUID1,
                        "tls": True,
                        "flow": flow,
                    }
                ],
                "rules": ["MATCH,p"],
            }
            cfg_path = Path(tmp, f"{name}.yaml")
            cfg_path.write_text(json.dumps(cfg))
            for binary in binaries:
                fb = Path(tmp, f"{name}-{Path(binary).name}.fb")
                env = os.environ.copy()
                env["RUST_ANYTHING_FALLBACK_LOG"] = str(fb)
                res = subprocess.run(
                    [str(binary), "-d", tmp, "-f", str(cfg_path), "-t"],
                    capture_output=True, text=True, env=env,
                )
                if expect_ok:
                    assert res.returncode == 0, (binary, name, res.stdout, res.stderr)
                    check_fallback_empty(fb, f"-t {name} ({binary})")
                else:
                    assert res.returncode != 0, (binary, name, res.stdout, res.stderr)
                    combined = res.stdout + res.stderr
                    assert "unsupported xtls flow type: xtls-rprx-direct" in combined, (binary, combined)
        print(f"PASS config validation ({len(cases)}x{len(binaries)})", flush=True)


def bin_label(path, original):
    if path == original:
        return "mihomo(ref)"
    if path.stem == "mihomo" and "rust/app/" in path.as_posix():
        return "front-door"
    return path.name


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", required=True, help="Pinned reference mihomo binary")
    parser.add_argument("--ech", action="store_true", help="Exercise VLESS Vision over ECH (controller-ech build)")
    parser.add_argument("binaries", nargs="+", help="Mahoro / Front Door binaries to test")
    args = parser.parse_args()

    original = Path(args.original).resolve()
    targets = [Path(b).resolve() for b in args.binaries]
    all_bins = [original, *targets]

    with tempfile.TemporaryDirectory(prefix="mahoro-vision-fixtures-") as tmp:
        outer_cert, outer_key, outer_fp = make_cert(tmp, "outer")
        inner_cert, inner_key, _ = make_cert(tmp, "inner")

        with ExitStack() as stack:
            ports_map = {
                "plain": stack.enter_context(serving(ThreadedTCPServer((LOOPBACK, 0), PlainEcho))),
                "banner": stack.enter_context(serving(ThreadedTCPServer((LOOPBACK, 0), BannerEcho))),
                "eof": stack.enter_context(serving(ThreadedTCPServer((LOOPBACK, 0), EofEcho))),
                "tls13": stack.enter_context(
                    serving(ThreadedTCPServer((LOOPBACK, 0), tls_echo_handler(inner_cert, inner_key, ssl.TLSVersion.TLSv1_3)))
                ),
                "tls12": stack.enter_context(
                    serving(ThreadedTCPServer((LOOPBACK, 0), tls_echo_handler(inner_cert, inner_key, ssl.TLSVersion.TLSv1_2)))
                ),
                "tls12_outer": stack.enter_context(
                    serving(ThreadedTCPServer((LOOPBACK, 0), tls_echo_handler(outer_cert, outer_key, ssl.TLSVersion.TLSv1_2)))
                ),
                "udp": stack.enter_context(serving(ThreadedUDPServer((LOOPBACK, 0), socks["Echo"]))),
            }

            if args.ech:
                ech_pair = generate_ech_keypair(targets[0], ECH_PUBLIC_NAME)
                pairs = [
                    ("mihomo(ref)->mihomo(ref) [ECH]", original, original),
                    *[(f"{bin_label(b, original)}->mihomo(ref) [ECH]", b, original) for b in targets],
                    *[(f"mihomo(ref)->{bin_label(b, original)} [ECH]", original, b) for b in targets],
                    *[(f"{bin_label(b, original)}->{bin_label(b, original)} [ECH]", b, b) for b in targets],
                ]
                for label, cli, srv in pairs:
                    exercise_pair(
                        cli,
                        srv,
                        label=label,
                        ports_map=ports_map,
                        outer_cert=outer_cert,
                        outer_key=outer_key,
                        outer_fp=outer_fp,
                        inner_cert=inner_cert,
                        ech_pair=ech_pair,
                    )
            else:
                exercise_config_validation(all_bins)
                pairs = [
                    ("mihomo(ref)->mihomo(ref)", original, original),
                    *[(f"{bin_label(b, original)}->mihomo(ref)", b, original) for b in targets],
                    *[(f"mihomo(ref)->{bin_label(b, original)}", original, b) for b in targets],
                    *[(f"{bin_label(b, original)}->{bin_label(b, original)}", b, b) for b in targets],
                ]
                for label, cli, srv in pairs:
                    exercise_pair(
                        cli,
                        srv,
                        label=label,
                        ports_map=ports_map,
                        outer_cert=outer_cert,
                        outer_key=outer_key,
                        outer_fp=outer_fp,
                        inner_cert=inner_cert,
                    )


if __name__ == "__main__":
    main()
