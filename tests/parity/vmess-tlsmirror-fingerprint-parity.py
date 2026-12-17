#!/usr/bin/env python3
"""Compare browser ClientHello profiles on live TLSMirror carriers."""

import argparse
from contextlib import ExitStack, suppress
import errno
from pathlib import Path
import queue
import runpy
import select
import socket
import socketserver
import struct
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
fixture = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
LOOPBACK, UUID, daemon, serving, free_ports, config, inspect = (
    fixture[name] for name in ("LOOPBACK", "UUID", "daemon", "serving", "free_ports", "config", "inspect")
)
mux, udp, vmess = fixture["mux"], fixture["udp"], fixture["vmess"]
PSK_PRESETS = ("chrome_psk", "chrome_padding_psk_shuffle", "chrome_pq_psk")
FINGERPRINTS = (
    "safari16", "chrome120", "firefox120", "android", "chrome", "firefox",
    "safari", "ios", "edge", "qq", "360", "chrome_psk_shuffle", "chrome_pq",
    *PSK_PRESETS, "randomized",
)
CHROME_FINGERPRINTS = ("chrome", "chrome120", "chrome_psk_shuffle", "chrome_pq")
FIREFOX_FINGERPRINTS = ("firefox", "firefox120")
CBC_COVERS = (
    "tls12-cbc-ecdsa128", "tls12-cbc-ecdsa256", "tls12-cbc-rsa128", "tls12-cbc-rsa256",
    "tls12-cbc-ecdsa128-sha256", "tls12-cbc-rsa128-sha256",
)
LEGACY_COVERS = {
    "android": ("ecdhe-rsa", "ecdhe-rsa256"),
    "ios": ("ecdhe-ecdsa", "ecdhe-ecdsa256-p384", "ecdhe-ecdsa-p521"),
    "360": ("rsa", "rsa256"),
}
TDES_COVERS = {"360": "3des-rsa", "ios": "3des-ecdhe-rsa"}
RANDOM_FINGERPRINTS = {
    (0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B): "chrome",
    (0x0A0A, 0x1302, 0x1303, 0x1301, 0xC02C): "safari",
    (0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02C): "ios",
    (0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F): "firefox",
}


def grease(value):
    if value >> 8 == value & 0xFF and value & 0x0F == 0x0A:
        return 0x0A0A
    return value


def vector16(body):
    return tuple(grease(value) for value, in struct.iter_unpack("!H", body))


def extensions(wire, fingerprint, real_ech=False):
    entries = []
    while wire:
        kind, size = struct.unpack("!HH", wire[:4])
        assert len(wire) >= size + 4
        data, wire = wire[4:size + 4], wire[size + 4:]
        if kind in (10, 43):
            prefix = 2 if kind == 10 else 1
            assert int.from_bytes(data[:prefix]) == len(data) - prefix
            data = vector16(data[prefix:])
        elif kind == 51:
            assert int.from_bytes(data[:2]) == len(data) - 2
            groups = []
            hybrid_x25519 = None
            data = data[2:]
            while data:
                group, size = struct.unpack("!HH", data[:4])
                assert len(data) >= size + 4
                if group == 0x11EC:
                    assert size == 1216, size
                    hybrid_x25519 = data[4 + 1184:4 + size]
                if group == 0x6399:
                    assert size == 1216, size
                    hybrid_x25519 = data[4:4 + 32]
                if group == 29 and hybrid_x25519 is not None:
                    assert (data[4:4 + size] == hybrid_x25519) == (fingerprint == "firefox")
                groups.append((grease(group), size, data[4:size + 4].hex() if grease(group) == 0x0A0A else ""))
                data = data[size + 4:]
            data = tuple(groups)
        elif kind == 0xFE0D:
            assert data[:3] == bytes.fromhex("000001"), data.hex()
            aead = int.from_bytes(data[3:5])
            key_size = int.from_bytes(data[6:8])
            assert key_size == 32 and any(data[8:8 + key_size]), data.hex()
            payload = data[8 + key_size:]
            payload_size = int.from_bytes(payload[:2])
            assert len(payload) == payload_size + 2 and any(payload[2:]), data.hex()
            if real_ech:
                data = (data[:6].hex(), key_size, payload_size)
            elif fingerprint in FIREFOX_FINGERPRINTS:
                assert aead in (1, 3) and payload_size == 239, data.hex()
                data = (data[:3].hex(), key_size, payload_size)
            else:
                assert aead == 1 and payload_size in (144, 176, 208, 240), data.hex()
                data = (data[:5].hex(), key_size)
        elif kind == 21:
            assert data and not any(data), data.hex()
            data = len(data)
        else:
            data = data.hex()
        entries.append((grease(kind), data))
    return tuple(entries)


def client_hello(header, message, fingerprint, real_ech=False, standard_order=False):
    assert header[0] == 22 and message[0] == 1
    assert int.from_bytes(message[1:4]) == len(message) - 4
    offset = 39 + message[38]
    size = int.from_bytes(message[offset:offset + 2])
    cipher_suites = vector16(message[offset + 2:offset + 2 + size])
    if fingerprint == "random":
        fingerprint = RANDOM_FINGERPRINTS[cipher_suites[:5]]
    offset += 2 + size
    size = message[offset]
    compression = message[offset + 1:offset + 1 + size]
    offset += 1 + size
    assert int.from_bytes(message[offset:offset + 2]) == len(message) - offset - 2
    entries = extensions(message[offset + 2:], fingerprint, real_ech)
    order = tuple(kind for kind, _ in entries)
    if not standard_order and fingerprint == "android":
        assert order == (0, 23, 65281, 10, 11, 5, 13), entries
        assert message[38] == 32, message[38]
    elif not standard_order and fingerprint in CHROME_FINGERPRINTS:
        assert entries[0] == (0x0A0A, ""), entries
        padding = entries[-1][1] if entries[-1][0] == 21 else 0
        tail = -2 if padding else -1
        assert entries[tail] == (0x0A0A, "00"), entries
        unpadded = len(message) - padding - 4 if padding else len(message)
        # The pinned Chrome 133 preset omits the padding extension. Its
        # ClientHello can fall below 512 bytes when ShadowTLS v2 removes MLKEM.
        expected_padding = max(1, 512 - unpadded - 4) if fingerprint != "chrome" and 255 < unpadded < 512 else 0
        assert padding == expected_padding, (len(message), padding, expected_padding)
        entries = tuple(sorted(entries[1:tail]))
        if real_ech and padding:
            entries += ((21, padding),)
        order = tuple(kind for kind in order if kind not in (0x0A0A, 21))
    return (header[1:3].hex(), message[4:6].hex(), message[38], cipher_suites,
            compression.hex(), entries), order


def capture_client_hello(stack, port, fingerprint):
    capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), Capture)
    capture.daemon_threads = True
    capture.upstream = (LOOPBACK, port)
    capture.fingerprint = fingerprint
    capture.hellos, capture.alerts = queue.Queue(), None
    return capture, stack.enter_context(serving(capture))


class Capture(socketserver.BaseRequestHandler):
    def handle(self):
        reader = mux["read"]
        self.request.settimeout(5)
        if self.server.fingerprint in PSK_PRESETS or getattr(self.server, "reject_before_hello", False):
            data = self.request.recv(1)
            if data:
                self.server.hellos.put(data)
            return
        header = reader(self.request, 5)
        hello = reader(self.request, int.from_bytes(header[3:]))
        self.server.hellos.put(client_hello(
            header, hello, self.server.fingerprint, real_ech=getattr(self.server, "real_ech", False),
            standard_order=getattr(self.server, "standard_order", False),
        ))
        with socket.create_connection(self.server.upstream, timeout=5) as cover:
            cover.sendall(header + hello)
            # Propagate half-closes and keep the other direction available for replies.
            routes = {self.request: cover, cover: self.request}
            records = bytearray()
            retries = getattr(self.server, "retry_hellos", None)
            while routes:
                readable, _, _ = select.select(routes, (), (), 5)
                if not readable:
                    return
                for source in readable:
                    try:
                        data = source.recv(65536)
                    except ConnectionResetError:
                        return
                    if data:
                        if (self.server.alerts is not None or retries is not None) and source is self.request:
                            records.extend(data)
                            self.read_client_records(records, hello, retries)
                        try:
                            routes[source].sendall(data)
                        except (BrokenPipeError, ConnectionResetError):
                            return
                    else:
                        try:
                            routes.pop(source).shutdown(socket.SHUT_WR)
                        except OSError as error:
                            if error.errno != errno.ENOTCONN:
                                raise

    def read_client_records(self, records, initial, retries):
        while len(records) >= 5:
            end = 5 + int.from_bytes(records[3:5])
            if len(records) < end:
                return
            if records[0] == 21 and self.server.alerts is not None:
                self.server.alerts.put(bytes(records[5:end]))
            if retries is not None and records[0] == 22 and end > 5 and records[5] == 1:
                message = bytes(records[5:end])
                hello, _ = client_hello(records[:5], message, self.server.fingerprint)
                same_random = message[6:38] == initial[6:38]
                changed_session_id = message[39:39 + message[38]] != initial[39:39 + initial[38]]
                retries.put((hello, same_random, changed_session_id))
            del records[:end]


def exercise(client, server, peer, tcp, target, profile, fingerprint, *, cover_factory=fixture["cover"],
             client_identity=None, reject_client=False, certificate_options=None, gun=False):
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-fingerprint-") as home, ExitStack() as stack:
        address, pin = cover_factory(stack, peer, profile)
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), Capture)
        capture.daemon_threads = True
        host, port = address.rsplit(":", 1)
        capture.upstream = host, int(port)
        capture.hellos = queue.Queue()
        capture.fingerprint = fingerprint
        capture.alerts = queue.Queue() if profile == "p256" else None
        capture_port = stack.enter_context(serving(capture))
        ctl, mixed, remote_ctl, remote_mixed, port = free_ports(5)
        options = {"primary-key": fixture["KEY"], "transport-layer-padding": {"enabled": True},
                   "sequence-watermarking-enabled": True}
        suite = {"tls12": 0xC02B, "tls12-static-rsa-gcm128": 0x009C,
                 "tls12-static-rsa-gcm256": 0x009D}.get(profile)
        if profile.startswith("tls12-ecdsa-sha512-"):
            suite = 0xC02B
        if suite is not None:
            options["explicit-nonce-ciphersuites"] = [suite]
        node = fixture["node"]("Mirror", port) | {
            "client-fingerprint": fingerprint, "tlsmirror-opts": options, "fingerprint": pin,
            "name-cert-verify": "localhost", "alpn": ["http/1.1"],
        }
        if certificate_options:
            node.update(certificate_options)
        if client_identity:
            certificate, key = client_identity
            node.update(certificate=certificate.read_text(), **{"private-key": key.read_text()})
        if profile in (
            "traffic-h1-tls12-chacha", "traffic-h1-tls12-randomized", "tls12-static-rsa-gcm128-http",
        ) or profile.startswith(("tls10-", "tls11-", "tls12-cbc-", "tls12-static-rsa-cbc", "tls12-rc4-", "tls12-3des-")):
            # A carrier without an explicit nonce needs application
            # records in both directions before TLSMirror can carry data.
            node["tlsmirror-opts"] = options | {"embedded-traffic-generator": {"steps": [{
                "method": "GET", "host": "localhost", "path": "/", "connection-ready": True,
                "wait-time": {"base-nanoseconds": 80_000_000},
                "next-step": [{"weight": 1, "goto-location": 0}],
            }]}}
        listener = {"type": "vmess", "name": "Mirror", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "inside", "uuid": UUID}],
                    "tlsmirror-config": options | {"dest": f"{LOOPBACK}:{capture_port}", "proxy": "DIRECT"}}
        if gun:
            node.update({"network": "grpc", "grpc-opts": {"grpc-service-name": "Mirror"}})
            listener["grpc-service-name"] = "Mirror"
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, config(remote_mixed, listeners=[listener],
                                                  rules=["IN-USER,inside,DIRECT", "MATCH,REJECT"]),
                                   remote_ctl, remote_mixed, env=env))
        if fingerprint in ("random", "randomized"):
            alternate = node | {"name": "Alternate"}
            group = {"name": "Route", "type": "select", "proxies": ["Mirror", "Alternate"]}
            client_config = config(mixed, proxies=[node, alternate], rules=["MATCH,Route"],
                                   **{"proxy-groups": [group]})
        else:
            client_config = config(mixed, proxies=[node], rules=["MATCH,Mirror"])
        stack.enter_context(daemon(client, client_config, ctl, mixed, env=env))
        if reject_client:
            vmess["brutal"]["failed_tunnel"](mixed, tcp)
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            return capture.hellos.get(timeout=5)[0]
        if fingerprint in PSK_PRESETS:
            vmess["brutal"]["failed_tunnel"](mixed, tcp)
            sock = udp["start_client"](stack, seconds=0.5)
            try:
                udp["exchange"](sock, mixed, udp["target"](LOOPBACK, target), b"empty PSK")
            except TimeoutError:
                pass
            else:
                raise AssertionError("TLSMirror forwarded UDP with an empty PSK")
            assert capture.hellos.empty(), "TLSMirror sent bytes to the cover with an empty PSK"
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            return
        if capture.alerts is not None:
            with socket.create_connection((LOOPBACK, mixed), timeout=5) as conn:
                conn.sendall(b"\x05\x01\x00")
                assert mux["read"](conn, 2) == b"\x05\x00"
                conn.sendall(b"\x05\x01\x00" + udp["target"](LOOPBACK, tcp))
                assert mux["read"](conn, 10).startswith(b"\x05\x00")
                conn.sendall(b"TLSMirror P-256")
                assert capture.alerts.get(timeout=5) == b"\x02\x2f"
                with suppress(ConnectionResetError):
                    assert not conn.recv(1)
            assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
            return capture.hellos.get(timeout=5)[0]
        with mux["grpc"]["tunnel"](mixed, tcp, b"TLSMirror TCP") as conn, ExitStack() as association:
            tcp_hello, tcp_order = capture.hellos.get(timeout=5)
            payload = bytes(range(256)) * 512
            conn.sendall(payload)
            assert mux["read"](conn, len(payload)) == payload
            inspect(remote_ctl, "tcp", "Mirror", "inside", tcp)
            if fingerprint in ("random", "randomized"):
                fixture["select"](ctl, "Alternate")
            sock = udp["start_client"](association, seconds=5)
            udp["exchange"](sock, mixed, udp["target"](LOOPBACK, target), b"TLSMirror UDP")
            inspect(remote_ctl, "udp", "Mirror", "inside", target)
            if gun and fingerprint not in ("random", "randomized"):
                assert capture.hellos.empty(), "Gun did not reuse the TLSMirror carrier"
            else:
                udp_hello, udp_order = capture.hellos.get(timeout=5)
                assert tcp_hello == udp_hello, (tcp_hello, udp_hello)
                if fingerprint in CHROME_FINGERPRINTS:
                    # With 16 independently shuffled extensions, repeating an entire
                    # order is vanishingly unlikely across two fresh TLS connections.
                    assert tcp_order != udp_order, tcp_order
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        return tcp_hello


def compare_random(original, binaries, peer, tcp, target):
    for profile in ("tls12", "ca"):
        expected = {
            exercise(original, original, peer, tcp, target, profile, name): name
            for name in RANDOM_FINGERPRINTS.values()
        }
        for binary in (original, *binaries):
            actual = exercise(binary, original, peer, tcp, target, profile, "random")
            assert actual in expected, (binary, profile, actual)
            print(f"{binary}: random kept {expected[actual]} across proxy selections and TCP/UDP ({profile})",
                  flush=True)


def legacy_client_auth(original, binaries, peer, tcp, target, home):
    identities = {}
    for name, key_type in (("rsa", "rsa:2048"), ("p256", "P-256"), ("p384", "P-384"), ("p521", "P-521")):
        cert, key = Path(home, f"{name}.crt"), Path(home, f"{name}.key")
        key_args = ["-newkey", key_type] if name == "rsa" else ["-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{key_type}"]
        subprocess.run(["openssl", "req", "-x509", "-new", "-noenc", *key_args,
                        "-subj", f"/CN=TLSMirror {name} client", "-days", "1", "-addext", "extendedKeyUsage=clientAuth",
                        "-out", cert, "-keyout", key], check=True, capture_output=True)
        identities[name] = cert, key

    legacy_cases = (*identities, "optional-empty", "required-empty", "untrusted")
    for version, profile, cases in (
        ("tls10", "tls10-ecdhe-ecdsa", legacy_cases),
        ("tls11", "tls11-ecdhe-ecdsa", legacy_cases),
        ("tls12", "tls12", ("p521",)),
        ("tls13", "x25519", ("p521",)),
    ):
        for name in cases:
            optional = name == "optional-empty"
            mode = "verify-client-cert-if-given" if optional else "require-client-cert"
            identity = identities.get(name)
            authority = identities.get(name, identities["rsa"])[0]
            if name == "untrusted":
                identity = identities["p256"]

            def cover_with_auth(stack, peer_binary, cover_profile):
                return fixture["cover"](stack, peer_binary, cover_profile, mode, authority)

            expected = None
            for binary in (original, *binaries):
                actual = exercise(binary, original, peer, tcp, target, profile, "ios",
                                  cover_factory=cover_with_auth, client_identity=identity,
                                  reject_client=name in ("required-empty", "untrusted"))
                if expected is None:
                    expected = actual
                assert actual == expected, (binary, version, name, actual, expected)
                print(f"{binary}: {version} client authentication passed ({name})", flush=True)


def verify_certificate_alerts(original, binaries, peer, tcp, target):
    wrong_pin = {"fingerprint": "00" * 32}
    cases = (
        ("tls10-rsa", "360", "wrong pin", wrong_pin),
        ("tls11-ecdhe-rsa", "android", "wrong pin", wrong_pin),
        ("tls12-static-rsa-gcm128", "ios", "wrong pin", wrong_pin),
        ("x25519", "ios", "wrong pin", wrong_pin),
        ("ca", "ios", "wrong pinned-chain name", {"name-cert-verify": "mismatch.test"}),
        ("x25519", "ios", "untrusted CA with name override", {"fingerprint": ""}),
        ("x25519", "ios", "untrusted CA", {"fingerprint": "", "name-cert-verify": ""}),
    )
    for profile, fingerprint, case, options in cases:
        expected = None
        for binary in (original, *binaries):
            with ExitStack() as stack:
                cover, address, pin = fixture["start_cover"](stack, peer, profile, command="cover-alert")

                def reporting_cover(_stack, _peer, _profile):
                    return address, pin

                # Observe each implementation through its own relay, since the reference
                # relay can also drop an alert from a native client on close.
                hello = exercise(binary, binary, peer, tcp, target, profile, fingerprint,
                                 cover_factory=reporting_cover, reject_client=True,
                                 certificate_options=options)
                cover.stdin.close()
                assert cover.wait(timeout=5) == 0, (binary, profile, case)
                alerts = set(cover.stdout.read().decode().splitlines())
                bad_certificate = "remote error: tls: bad certificate"
                allowed = {bad_certificate}
                if binary == original:
                    # The reference relay can close before flushing a queued alert.
                    allowed.add("EOF")
                assert bad_certificate in alerts and alerts <= allowed, (binary, profile, case, alerts)
                if expected is None:
                    expected = hello
                assert hello == expected, (binary, profile, case, hello, expected)
                print(f"{binary}: bad_certificate passed ({profile}, {case})", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--client-fingerprint", choices=(*FINGERPRINTS, "random"))
    covers = parser.add_mutually_exclusive_group()
    covers.add_argument("--tls12-cbc", action="store_true", help="compare a fixed fingerprint against TLS 1.2 CBC covers")
    covers.add_argument("--legacy-tls", action="store_true", help="compare TLS 1.0 and 1.1 AES-CBC handshakes")
    covers.add_argument("--legacy-mtls", action="store_true", help="compare TLS 1.0 and 1.1 client authentication")
    covers.add_argument("--rc4", action="store_true", help="compare the 360 fingerprint on RC4/HMAC-SHA1 covers")
    covers.add_argument("--3des", dest="triple_des", action="store_true", help="compare 3DES-CBC/HMAC-SHA1 carriers")
    covers.add_argument("--certificate-alerts", action="store_true", help="compare certificate verification alerts")
    covers.add_argument("--grpc", action="store_true", help="compare the fingerprint on the Gun transport")
    args = parser.parse_args()
    if args.tls12_cbc and args.client_fingerprint == "random":
        parser.error("--tls12-cbc requires a fixed fingerprint")
    if args.legacy_tls and args.client_fingerprint and args.client_fingerprint not in LEGACY_COVERS:
        parser.error("--legacy-tls supports android, ios, and 360")
    if args.legacy_mtls and args.client_fingerprint not in (None, "ios"):
        parser.error("--legacy-mtls uses the ios fingerprint")
    if args.rc4 and args.client_fingerprint not in (None, "360"):
        parser.error("--rc4 uses the 360 fingerprint")
    if args.triple_des and args.client_fingerprint and args.client_fingerprint not in TDES_COVERS:
        parser.error("--3des uses the ios and 360 fingerprints")
    if args.certificate_alerts and args.client_fingerprint:
        parser.error("--certificate-alerts uses fixed fingerprints for each cover")
    original = str(Path(args.original).resolve())
    binaries = [str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]
    with tempfile.TemporaryDirectory(prefix="mahoro-fingerprint-peer-") as home, ExitStack() as stack:
        peer = str(Path(home, "peer"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                        str(CASES.parent / "fixtures/tlsmirror-stream-probe.go")],
                       cwd=fixture["ROOT"] / "reference/mihomo", check=True)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        target = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        if args.grpc:
            for fingerprint in (args.client_fingerprint,) if args.client_fingerprint else ("chrome", "firefox"):
                expected = exercise(original, original, peer, tcp, target, "x25519", fingerprint, gun=True)
                print(f"{original}: {fingerprint} TLSMirror Gun TCP/UDP passed", flush=True)
                for binary in binaries:
                    actual = exercise(binary, original, peer, tcp, target, "x25519", fingerprint, gun=True)
                    assert actual == expected, (fingerprint, actual, expected)
                    print(f"{binary}: {fingerprint} TLSMirror Gun ClientHello and TCP/UDP passed", flush=True)
            return
        if args.certificate_alerts:
            verify_certificate_alerts(original, binaries, peer, tcp, target)
            return
        if args.legacy_mtls:
            legacy_client_auth(original, binaries, peer, tcp, target, home)
            return
        if args.client_fingerprint == "random":
            compare_random(original, binaries, peer, tcp, target)
            return
        if args.client_fingerprint:
            fingerprints = (args.client_fingerprint,)
        elif args.tls12_cbc:
            fingerprints = ("ios",)
        elif args.legacy_tls:
            fingerprints = tuple(LEGACY_COVERS)
        elif args.rc4:
            fingerprints = ("360",)
        elif args.triple_des:
            fingerprints = tuple(TDES_COVERS)
        else:
            fingerprints = FINGERPRINTS
        for fingerprint in fingerprints:
            if fingerprint == "randomized":
                for binary in (original, *binaries):
                    for profile in ("x25519", "p384", "traffic-h1-tls12-randomized"):
                        exercise(binary, original, peer, tcp, target, profile, fingerprint)
                        print(f"{binary}: randomized reused ClientHello shape across proxy selections and TCP/UDP ({profile})",
                              flush=True)
                continue
            if fingerprint in PSK_PRESETS:
                for binary in (original, *binaries):
                    exercise(binary, original, peer, tcp, target, "x25519", fingerprint)
                    print(f"{binary}: {fingerprint} empty PSK rejected before ClientHello", flush=True)
                continue
            profiles = {
                "android": ("tls12", "traffic-h1-tls12-chacha"),
                "chrome": ("tls12", "mlkem", "x25519"),
                "firefox": ("tls12", "mlkem", "x25519", "p256", "p384"),
                "safari": ("tls12", "mlkem", "x25519", "p384"),
                "ios": (
                    "tls12", "traffic-h1-tls12-chacha", "ca", "p384", "p521", "tls12-cbc-ecdsa128-p521",
                    "tls12-static-rsa-gcm128", "tls12-static-rsa-gcm256", "tls12-static-rsa-gcm128-http",
                    "tls12-static-rsa-cbc128",
                    "tls12-static-rsa-cbc256", "tls12-static-rsa-cbc128-sha256",
                ),
                "edge": ("tls12", "traffic-h1-tls12-chacha", "ca", "p384"),
                "qq": ("tls12", "traffic-h1-tls12-chacha", "ca", "p384"),
                "360": (
                    "tls12-cbc-ecdsa128-p256", "tls12-cbc-ecdsa128-p384", "tls12-cbc-ecdsa128-p521",
                    "tls12-static-rsa-cbc128-sha256",
                ),
                "chrome_psk_shuffle": ("tls12", "tls12-cbc-rsa128", "x25519", "p384"),
                "chrome_pq": ("tls12", "tls12-cbc-rsa128", "x25519", "p384"),
                "firefox120": (
                    "tls12", "ca", "p256",
                    "tls12-ecdsa-sha512-p256", "tls12-ecdsa-sha512-p384", "tls12-ecdsa-sha512-p521",
                ),
            }.get(fingerprint, ("tls12", "ca"))
            if args.tls12_cbc:
                profiles = CBC_COVERS
            elif args.rc4:
                profiles = tuple(f"{version}-rc4-{key_exchange}" for version in ("tls10", "tls11", "tls12")
                                 for key_exchange in ("rsa", "ecdhe-rsa", "ecdhe-ecdsa"))
            elif args.triple_des:
                profiles = tuple(f"{version}-{TDES_COVERS[fingerprint]}" for version in ("tls10", "tls11", "tls12"))
            else:
                legacy = tuple(f"{version}-{cover}" for version in ("tls10", "tls11")
                               for cover in LEGACY_COVERS.get(fingerprint, ()))
                profiles = legacy if args.legacy_tls else profiles + legacy
            for profile in profiles:
                expectation = "P-256 rejection" if profile == "p256" else "TCP and UDP"
                expected = exercise(original, original, peer, tcp, target, profile, fingerprint)
                print(f"{original}: {fingerprint} {expectation} passed ({profile})", flush=True)
                for binary in binaries:
                    actual = exercise(binary, original, peer, tcp, target, profile, fingerprint)
                    assert actual == expected, (fingerprint, profile, actual, expected)
                    print(f"{binary}: {fingerprint} ClientHello, {expectation} passed ({profile})", flush=True)


if __name__ == "__main__":
    main()
