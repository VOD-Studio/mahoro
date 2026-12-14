#!/usr/bin/env python3
"""Compare named type: tuic and top-level tuic-server listeners across mihomo, mahoro, and Front Door."""

import argparse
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
hysteria2 = runpy.run_path(str(CASES / "hysteria2-outbound-parity.py"))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
read, target, start_udp_client, udp_exchange = (
    socks["read"], socks["target"], socks["start_client"], socks["exchange"],
)
LOOPBACK = "127.0.0.1"
UUID1 = "00112233-4455-6677-8899-aabbccddeeff"
UUID2 = "11223344-5566-7788-99aa-bbccddeeff00"
PASS1 = "tuic-pass-1"
PASS2 = "tuic-pass-2"
TOKEN1 = "tuic-token-1"
TOKEN2 = "tuic-token-2"
ECH_PUBLIC_NAME = hysteria2["ECH_PUBLIC_NAME"]


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(16384):
            self.request.sendall(data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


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


def make_cert(directory, prefix, *, cn="localhost", san="DNS:localhost", eku="serverAuth"):
    cert = Path(directory, f"{prefix}.pem")
    key = Path(directory, f"{prefix}.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1", "-subj", f"/CN={cn}",
            "-addext", f"subjectAltName={san}",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", f"extendedKeyUsage={eku}",
            "-out", cert, "-keyout", key,
        ],
        check=True, capture_output=True,
    )
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    return cert, key, hashlib.sha256(der).hexdigest()


@contextmanager
def socks_tcp(mixed_port, host, dst_port, *, accepted=True):
    with socket.create_connection((LOOPBACK, mixed_port), timeout=5) as client:
        client.settimeout(5)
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
                    assert client.recv(1) == b"", "expected rejected TUIC connection"
        elif accepted:
            raise AssertionError((host, dst_port, reply))
        yield client


def tcp_echo(stream, payload):
    stream.sendall(payload)
    assert read(stream, len(payload)) == payload


def connections(ctl):
    status, _, body = request(ctl, "GET", "/connections")
    assert status == 200, body
    return body.get("connections") or []


def wait_until(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while not predicate():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.05)
    return True


def assert_no_fallback(fallback):
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def exercise_named(binary, original, tcp_port, udp_port):
    ctl, mixed, client_ctl, client_mixed, p_dual, p_v6, p_ephem, p_mtls, p_rot = free_ports(9)
    with tempfile.TemporaryDirectory(prefix="mahoro-tuic-named-") as directory:
        server_cert, server_key, server_fp = make_cert(directory, "server")
        rot_a_cert, rot_a_key, rot_a_fp = make_cert(directory, "rot-a")
        rot_b_cert, rot_b_key, rot_b_fp = make_cert(directory, "rot-b")
        live_cert = Path(directory, "live.pem")
        live_key = Path(directory, "live.key")
        live_cert.write_bytes(rot_a_cert.read_bytes())
        live_key.write_bytes(rot_a_key.read_bytes())
        cli_cert, cli_key, _ = make_cert(
            directory, "client", cn="tuic-client", san="DNS:tuic-client", eku="clientAuth",
        )
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}

        def make_server_cfg(dual_users, dual_tokens):
            return json.dumps({
                "mixed-port": mixed,
                "ipv6": True,
                "mode": "rule",
                "log-level": "debug",
                "rules": [
                    f"IN-USER,{UUID1},DIRECT",
                    f"IN-USER,{UUID2},DIRECT",
                    "IN-TYPE,TUIC,DIRECT",
                    "MATCH,REJECT",
                ],
                "listeners": [
                    {
                        "name": "tuic-dual",
                        "type": "tuic",
                        "listen": LOOPBACK,
                        "port": p_dual,
                        "certificate": server_cert.read_text(),
                        "private-key": server_key.read_text(),
                        "users": dual_users,
                        "token": dual_tokens,
                        "congestion-controller": "bbr",
                        "cwnd": 32,
                        "max-idle-time": 15000,
                        "authentication-timeout": 1000,
                        "max-udp-relay-packet-size": 1500,
                        "mux-option": {"padding": True},
                    },
                    {
                        "name": "tuic-v6",
                        "type": "tuic",
                        "listen": "::1",
                        "port": p_v6,
                        "certificate": server_cert.read_text(),
                        "private-key": server_key.read_text(),
                        "users": {UUID1: PASS1},
                        "alpn": ["tuic-custom"],
                        "congestion-controller": "cubic",
                        "max-udp-relay-packet-size": 1000,
                        "proxy": "DIRECT",
                    },
                    {
                        "name": "tuic-ephem",
                        "type": "tuic",
                        "listen": LOOPBACK,
                        "port": p_ephem,
                        "certificate": "",
                        "private-key": "",
                        "users": {UUID1: PASS1},
                        "congestion-controller": "new_reno",
                    },
                    {
                        "name": "tuic-mtls",
                        "type": "tuic",
                        "listen": LOOPBACK,
                        "port": p_mtls,
                        "certificate": server_cert.read_text(),
                        "private-key": server_key.read_text(),
                        "client-auth-type": "require-and-verify",
                        "client-auth-cert": cli_cert.read_text(),
                        "users": {UUID1: PASS1},
                    },
                    {
                        "name": "tuic-rot",
                        "type": "tuic",
                        "listen": LOOPBACK,
                        "port": p_rot,
                        "certificate": "live.pem",
                        "private-key": "live.key",
                        "users": {UUID1: PASS1},
                    },
                ],
            })

        proxies = [
            {
                "name": "v5-native", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "udp-relay-mode": "native", "udp": True,
            },
            {
                "name": "v5-quic", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "udp-relay-mode": "quic", "udp": True,
            },
            {
                "name": "v5-uot", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "udp-over-stream": True, "udp-over-stream-version": 2, "udp": True,
            },
            {
                "name": "v5-mux", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "smux": {"enabled": True, "protocol": "smux", "padding": True}, "udp": True,
            },
            {
                "name": "v5-bad", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "uuid": UUID1, "password": "wrong", "sni": "localhost", "fingerprint": server_fp,
                "udp": True,
            },
            {
                "name": "v5-new", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "uuid": UUID2, "password": PASS2, "sni": "localhost", "fingerprint": server_fp,
                "udp": True,
            },
            {
                "name": "v4-native", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "token": TOKEN1, "sni": "localhost", "fingerprint": server_fp,
                "udp-relay-mode": "native", "udp": True,
            },
            {
                "name": "v4-quic-fo", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "token": TOKEN1, "sni": "localhost", "fingerprint": server_fp,
                "udp-relay-mode": "quic", "fast-open": True, "udp": True,
            },
            {
                "name": "v4-bad", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "token": "wrong-token", "sni": "localhost", "fingerprint": server_fp,
                "udp": True,
            },
            {
                "name": "v4-new", "type": "tuic", "server": LOOPBACK, "port": p_dual,
                "token": TOKEN2, "sni": "localhost", "fingerprint": server_fp,
                "udp": True,
            },
            {
                "name": "v6-alpn", "type": "tuic", "server": "::1", "port": p_v6,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "alpn": ["tuic-custom"], "udp": True,
            },
            {
                "name": "ephem", "type": "tuic", "server": LOOPBACK, "port": p_ephem,
                "uuid": UUID1, "password": PASS1, "skip-cert-verify": True, "udp": True,
            },
            {
                "name": "mtls-ok", "type": "tuic", "server": LOOPBACK, "port": p_mtls,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "certificate": cli_cert.read_text(), "private-key": cli_key.read_text(),
                "udp": True,
            },
            {
                "name": "mtls-no-cert", "type": "tuic", "server": LOOPBACK, "port": p_mtls,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": server_fp,
                "udp": True,
            },
            {
                "name": "rot-a", "type": "tuic", "server": LOOPBACK, "port": p_rot,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": rot_a_fp,
                "udp": True,
            },
            {
                "name": "rot-b", "type": "tuic", "server": LOOPBACK, "port": p_rot,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": rot_b_fp,
                "udp": True,
            },
        ]
        client_cfg = json.dumps({
            "mixed-port": client_mixed,
            "ipv6": True,
            "mode": "rule",
            "proxies": proxies,
            "proxy-groups": [{"name": "Pick", "type": "select", "proxies": [p["name"] for p in proxies]}],
            "rules": ["MATCH,Pick"],
        })

        def pick(name):
            assert request(client_ctl, "PUT", "/proxies/Pick", {"name": name})[0] == 204

        def check_traffic(name, expected_in_name, expected_user, expected_rule, *, udp_len=64, tcp_len=65536):
            pick(name)
            assert request(ctl, "DELETE", "/connections")[0] == 204
            with socks_tcp(client_mixed, LOOPBACK, tcp_port) as stream, ExitStack() as stack:
                tcp_echo(stream, bytes(range(256)) * (tcp_len // 256))
                ch = start_udp_client(stack, seconds=5)
                payload = bytes((i * 19) & 0xff for i in range(udp_len))
                udp_exchange(ch, client_mixed, target(LOOPBACK, udp_port), payload)
                rows = [r for r in connections(ctl) if r["metadata"]["inboundName"] == expected_in_name]
                nets = sorted({r["metadata"]["network"] for r in rows})
                assert "tcp" in nets and "udp" in nets, (name, rows)
                for row in rows:
                    meta = row["metadata"]
                    assert meta["type"] == "Tuic", row
                    assert meta["inboundUser"] == expected_user, row
                    if expected_rule is not None:
                        assert row["rule"] == expected_rule, row

        # Negative -t check: missing certificate/private-key
        bad_cfg = Path(directory, "bad.yaml")
        bad_cfg.write_text(json.dumps({
            "listeners": [{"name": "bad-tuic", "type": "tuic", "listen": LOOPBACK, "port": p_dual}]
        }))
        proc = subprocess.run(
            [binary, "-d", directory, "-f", str(bad_cfg), "-t"],
            capture_output=True, text=True, env={**os.environ, **env},
        )
        assert proc.returncode != 0, (binary, proc.stdout, proc.stderr)

        with (
            daemon(binary, make_server_cfg({UUID1: PASS1}, [TOKEN1]), ctl, mixed, home=directory, env=env),
            daemon(original, client_cfg, client_ctl, client_mixed, env={"SKIP_SYSTEM_IPV6_CHECK": "true"}),
        ):
            # Dual v5 + v4 cases (including fragmented UDP, QUIC UDP, UoT v2, sing-mux)
            check_traffic("v5-native", "tuic-dual", UUID1, "InUser", udp_len=5000, tcp_len=131072)
            check_traffic("v5-quic", "tuic-dual", UUID1, "InUser", udp_len=3000)
            check_traffic("v5-uot", "tuic-dual", UUID1, "InUser", udp_len=512)
            check_traffic("v5-mux", "tuic-dual", UUID1, "InUser", udp_len=512)
            check_traffic("v4-native", "tuic-dual", "", "InType", udp_len=600, tcp_len=65536)
            check_traffic("v4-quic-fo", "tuic-dual", "", "InType", udp_len=2500)

            # Wrong credentials rejected
            pick("v5-bad")
            with socks_tcp(client_mixed, LOOPBACK, tcp_port, accepted=False):
                pass
            pick("v4-bad")
            with socks_tcp(client_mixed, LOOPBACK, tcp_port, accepted=False):
                pass

            # IPv6 + custom ALPN + proxy override
            check_traffic("v6-alpn", "tuic-v6", UUID1, None, udp_len=2400)
            # Ephemeral cert
            check_traffic("ephem", "tuic-ephem", UUID1, "InUser", udp_len=200)
            # mTLS
            check_traffic("mtls-ok", "tuic-mtls", UUID1, "InUser", udp_len=200)
            pick("mtls-no-cert")
            with socks_tcp(client_mixed, LOOPBACK, tcp_port, accepted=False):
                pass

            # Certificate file rotation without rebinding
            pick("rot-a")
            with socks_tcp(client_mixed, LOOPBACK, tcp_port) as kept:
                tcp_echo(kept, b"before-cert-rotation")
                tmp_cert = Path(directory, "live.pem.next")
                tmp_key = Path(directory, "live.key.next")
                tmp_cert.write_bytes(rot_b_cert.read_bytes())
                tmp_key.write_bytes(rot_b_key.read_bytes())
                tmp_cert.replace(live_cert)
                tmp_key.replace(live_key)

                def rotated():
                    pick("rot-b")
                    try:
                        with socks_tcp(client_mixed, LOOPBACK, tcp_port) as probe:
                            tcp_echo(probe, b"after-cert-rotation")
                        return True
                    except AssertionError:
                        return False

                assert wait_until(rotated, seconds=5), "certificate rotation did not activate"
                # Existing stream stays alive across rotation
                tcp_echo(kept, b"still-open-after-rotation")

            # Credential hot reload on same port
            assert request(
                ctl, "PUT", "/configs",
                {"payload": make_server_cfg({UUID2: PASS2}, [TOKEN2])},
            )[0] == 204
            check_traffic("v5-new", "tuic-dual", UUID2, "InUser", udp_len=256)
            check_traffic("v4-new", "tuic-dual", "", "InType", udp_len=256)
            pick("v5-native")
            with socks_tcp(client_mixed, LOOPBACK, tcp_port, accepted=False):
                pass
            pick("v4-native")
            with socks_tcp(client_mixed, LOOPBACK, tcp_port, accepted=False):
                pass

        assert_no_fallback(fallback)
    print(f"{Path(binary).name}: named TUIC parity passed (16 cases)", flush=True)


def exercise_global(binary, original, tcp_port, udp_port, ports, cert_pem, key_pem, fp):
    ctl, mixed, client_ctl, client_mixed, p1, p2, p3 = ports
    with tempfile.TemporaryDirectory(prefix="mahoro-tuic-global-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}

        def make_cfg(tuic_section):
            return json.dumps({
                "mixed-port": mixed,
                "ipv6": True,
                "mode": "rule",
                "rules": [
                    f"IN-USER,{UUID1},DIRECT",
                    f"IN-USER,{UUID2},DIRECT",
                    "IN-TYPE,TUIC,DIRECT",
                    "MATCH,REJECT",
                ],
                "tuic-server": tuic_section,
            })

        initial_tuic = {
            "enable": True,
            "listen": f"{LOOPBACK}:{p1},[::1]:{p2}",
            "token": [TOKEN1],
            "users": {UUID1: PASS1},
            "certificate": cert_pem,
            "private-key": key_pem,
            "congestion-controller": "bbr",
            "max-idle-time": 15000,
            "authentication-timeout": 1000,
            "alpn": ["h3"],
            "max-udp-relay-packet-size": 1500,
        }
        replaced_tuic = {
            "enable": True,
            "listen": f"{LOOPBACK}:{p3}",
            "token": [TOKEN2],
            "users": {UUID2: PASS2},
            "certificate": cert_pem,
            "private-key": key_pem,
            "congestion-controller": "cubic",
            "max-udp-relay-packet-size": 1000,
            "cwnd": 48,
        }

        proxies = [
            {
                "name": "g1-v5", "type": "tuic", "server": LOOPBACK, "port": p1,
                "uuid": UUID1, "password": PASS1, "sni": "localhost", "fingerprint": fp, "udp": True,
            },
            {
                "name": "g2-v4", "type": "tuic", "server": "::1", "port": p2,
                "token": TOKEN1, "sni": "localhost", "fingerprint": fp, "udp": True,
            },
            {
                "name": "g3-v5", "type": "tuic", "server": LOOPBACK, "port": p3,
                "uuid": UUID2, "password": PASS2, "sni": "localhost", "fingerprint": fp, "udp": True,
            },
            {
                "name": "g3-v4", "type": "tuic", "server": LOOPBACK, "port": p3,
                "token": TOKEN2, "sni": "localhost", "fingerprint": fp, "udp": True,
            },
            {
                "name": "g3-v5-after", "type": "tuic", "server": LOOPBACK, "port": p3,
                "uuid": UUID2, "password": PASS2, "sni": "localhost", "fingerprint": fp, "udp": True,
            },
            {
                "name": "g3-v4-after", "type": "tuic", "server": LOOPBACK, "port": p3,
                "token": TOKEN2, "sni": "localhost", "fingerprint": fp, "udp": True,
            },
        ]
        client_cfg = json.dumps({
            "mixed-port": client_mixed,
            "ipv6": True,
            "mode": "rule",
            "proxies": proxies,
            "proxy-groups": [{"name": "Pick", "type": "select", "proxies": [p["name"] for p in proxies]}],
            "rules": ["MATCH,Pick"],
        })

        snapshots = []

        def snapshot():
            status, _, body = request(ctl, "GET", "/configs")
            assert status == 200, body
            snapshots.append(body["tuic-server"])
            return body["tuic-server"]

        def pick(name):
            assert request(client_ctl, "PUT", "/proxies/Pick", {"name": name})[0] == 204

        def verify_flow(name, expected_user, expected_rule):
            pick(name)
            assert request(ctl, "DELETE", "/connections")[0] == 204
            with socks_tcp(client_mixed, LOOPBACK, tcp_port) as stream, ExitStack() as stack:
                tcp_echo(stream, b"global-tuic-tcp" * 1024)
                ch = start_udp_client(stack, seconds=5)
                udp_exchange(ch, client_mixed, target(LOOPBACK, udp_port), b"global-tuic-udp")
                rows = [r for r in connections(ctl) if r["metadata"]["inboundName"] == "DEFAULT-TUIC"]
                nets = sorted({r["metadata"]["network"] for r in rows})
                assert nets == ["tcp", "udp"], rows
                for row in rows:
                    assert (row["metadata"]["type"], row["metadata"]["inboundUser"], row["rule"]) == (
                        "Tuic", expected_user, expected_rule,
                    ), row

        with (
            daemon(binary, make_cfg(initial_tuic), ctl, mixed, home=directory, env=env),
            daemon(original, client_cfg, client_ctl, client_mixed, env={"SKIP_SYSTEM_IPV6_CHECK": "true"}),
        ):
            s0 = snapshot()
            assert s0["enable"] is True and s0["cwnd"] == 32 and s0["max-udp-relay-packet-size"] == 1373, s0
            verify_flow("g1-v5", UUID1, "InUser")
            verify_flow("g2-v4", "", "InType")

            # Non-forced reload preserves tuic-server
            assert request(ctl, "PUT", "/configs", {"payload": make_cfg(replaced_tuic)})[0] == 204
            assert snapshot() == s0
            verify_flow("g1-v5", UUID1, "InUser")

            # Forced reload replaces tuic-server
            assert request(ctl, "PUT", "/configs?force=true", {"payload": make_cfg(replaced_tuic)})[0] == 204
            s1 = snapshot()
            assert s1["enable"] is True and s1["cwnd"] == 48 and s1["max-udp-relay-packet-size"] == 1000, s1
            verify_flow("g3-v5", UUID2, "InUser")
            verify_flow("g3-v4", "", "InType")

            # Unrelated PATCH preserves running tuic-server
            assert request(ctl, "PATCH", "/configs", {"mode": "rule"})[0] == 204
            assert snapshot() == s1
            verify_flow("g3-v5", UUID2, "InUser")

            # Invalid PATCH body rejected with 400
            status, _, _ = request(ctl, "PATCH", "/configs", {"tuic-server": "bad"})
            assert status == 400, status

            # PATCH disable stops server; GET /configs reports disabled shape
            assert request(ctl, "PATCH", "/configs", {"tuic-server": {"enable": False}})[0] == 204
            s_off = snapshot()
            assert s_off == {
                "enable": False,
                "listen": "",
                "certificate": "",
                "private-key": "",
                "ech-key": "",
                "mux-option": {"brutal": {"enabled": False}},
            }, s_off

            # Partial PATCH re-enable reuses LastTuicConf
            assert request(ctl, "PATCH", "/configs", {"tuic-server": {"enable": True}})[0] == 204
            assert snapshot() == s1
            verify_flow("g3-v5-after", UUID2, "InUser")
            verify_flow("g3-v4-after", "", "InType")

        assert_no_fallback(fallback)
    print(f"{Path(binary).name}: global tuic-server parity passed (8 snapshots)", flush=True)
    return snapshots


def exercise_ech(binary, original, client_probe, tcp_port, udp_port):
    ctl, mixed, port = free_ports(3)
    with tempfile.TemporaryDirectory(prefix="mahoro-tuic-ech-") as directory:
        cert, key, _ = make_cert(
            directory, "ech", san=f"DNS:localhost,DNS:{ECH_PUBLIC_NAME}",
        )
        ech_config, ech_key = hysteria2["ech_material"](original)
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback), "SKIP_SYSTEM_IPV6_CHECK": "true"}
        cfg = json.dumps({
            "mixed-port": mixed,
            "ipv6": True,
            "mode": "direct",
            "listeners": [{
                "name": "tuic-ech",
                "type": "tuic",
                "listen": LOOPBACK,
                "port": port,
                "certificate": cert.read_text(),
                "private-key": key.read_text(),
                "ech-key": ech_key,
                "users": {UUID1: "fixture-password"},
                "token": ["fixture-token"],
            }],
        })
        cert_hex = ssl.PEM_cert_to_DER_cert(cert.read_text()).hex()
        with daemon(binary, cfg, ctl, mixed, home=directory, env=env):
            probe_env = {
                **os.environ,
                "MAHORO_TUIC_ECH_CONFIG": ech_config,
                "MAHORO_TUIC_TCP_TARGET": f"{LOOPBACK}:{tcp_port}",
                "MAHORO_TUIC_UDP_TARGET": f"{LOOPBACK}:{udp_port}",
                "MAHORO_TUIC_SKIP_REFUSED": "1",
            }
            proc = subprocess.run(
                [client_probe, f"{LOOPBACK}:{port}", cert_hex],
                capture_output=True, text=True, env=probe_env, timeout=20,
            )
            assert proc.returncode == 0, (binary, proc.stdout, proc.stderr)
        assert_no_fallback(fallback)

        reload = runpy.run_path(str(CASES / "controller-ech-parity.py"))
        next_config, next_key = hysteria2["ech_material"](original)
        keys = Path(directory, "ech.pem")
        keys.write_text(ech_key)
        ctl, mixed, port = free_ports(3)
        config = json.loads(cfg)
        config["mixed-port"] = mixed
        config["listeners"][0].update({"port": port, "ech-key": keys.name})

        def handshake(offer):
            result = subprocess.run(
                [client_probe, f"{LOOPBACK}:{port}", cert_hex],
                env={**probe_env, "MAHORO_TUIC_ECH_ONLY": "1", "MAHORO_TUIC_ECH_CONFIG": offer},
                capture_output=True, text=True, timeout=6,
            )
            assert result.returncode == 0, (binary, result.stdout, result.stderr)
            return result.stdout.strip()

        accepted, rejected = "accepted true h3", "rejected 0"
        with daemon(binary, json.dumps(config), ctl, mixed, home=directory, env=env):
            assert handshake(ech_config) == accepted
            assert handshake(next_config) == rejected
            reload["install_atomically"](keys, reload["join_keys"](ech_key, next_key).encode())
            reload["await_reply"](lambda: handshake(next_config), accepted)
            assert handshake(ech_config) == accepted
            reload["install_atomically"](keys, b"invalid")
            time.sleep(0.3)
            assert handshake(next_config) == accepted
            assert handshake(ech_config) == accepted
            reload["install_atomically"](keys, next_key.encode())
            reload["await_reply"](lambda: handshake(ech_config), rejected)
            assert handshake(next_config) == accepted
        assert_no_fallback(fallback)
    print(f"{Path(binary).name}: TUIC QUIC ECH (v4 + v5), rejection and key rotation passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--ech", action="store_true")
    parser.add_argument("--client-probe", default="")
    parser.add_argument("binaries", nargs="*")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    targets = [original, *(str(Path(b).resolve()) for b in args.binaries)]
    with ExitStack() as stack:
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        if args.ech:
            assert args.client_probe, "--ech requires --client-probe"
            udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), UdpEcho)))
            for binary in targets:
                exercise_ech(binary, original, args.client_probe, tcp_port, udp_port)
            return
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        shared_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-tuic-shared-"))
        cert, key, fp = make_cert(shared_dir, "global")
        cert_pem, key_pem = cert.read_text(), key.read_text()
        global_ports = free_ports(7)
        expected_global = None
        for binary in targets:
            exercise_named(binary, original, tcp_port, udp_port)
            snapshots = exercise_global(
                binary, original, tcp_port, udp_port, global_ports, cert_pem, key_pem, fp,
            )
            if expected_global is None:
                expected_global = snapshots
            else:
                assert snapshots == expected_global, list(zip(snapshots, expected_global))


if __name__ == "__main__":
    main()
