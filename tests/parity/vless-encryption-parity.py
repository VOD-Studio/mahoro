#!/usr/bin/env python3
"""Compare VLESS Encryption (mlkem768x25519plus) outbound and named inbound across mihomo, mahoro, and Front Door."""

import argparse
import base64
from contextlib import ExitStack, contextmanager, suppress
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
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))

daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
read, target, start_udp_client, udp_exchange = (
    socks["read"], socks["target"], socks["start_client"], socks["exchange"],
)
ThreadedTCPServer = vision["ThreadedTCPServer"]
ThreadedUDPServer = vision["ThreadedUDPServer"]
PlainEcho = vision["PlainEcho"]
BannerEcho = vision["BannerEcho"]
EofEcho = vision["EofEcho"]
tls_echo_handler = vision["tls_echo_handler"]
serving = vision["serving"]
make_cert = vision["make_cert"]
generate_ech_keypair = vision["generate_ech_keypair"]
socks_tcp = vision["socks_tcp"]
tls_roundtrip = vision["tls_roundtrip"]
plain_roundtrip = vision["plain_roundtrip"]
banner_roundtrip = vision["banner_roundtrip"]
half_close_roundtrip = vision["half_close_roundtrip"]
xudp_roundtrip = vision["xudp_roundtrip"]
check_fallback_empty = vision["check_fallback_empty"]
bin_label = vision["bin_label"]

LOOPBACK = "127.0.0.1"
UUID1 = "4a07b40a-4d43-4136-a19a-e45d2271641a"
UUID2 = "9c3178d4-2c2b-4d0a-92a1-7e7b8e1102bc"
JLS_USER = "enc-jls-user"
JLS_PASS = "enc-jls-pass"
ECH_PUBLIC_NAME = "public.vlessenc.test"


def generate_vless_keys(binary):
    def parse_kv(output):
        vals = {}
        for line in output.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                vals[k.strip()] = v.strip()
        return vals

    x_out = subprocess.run(
        [str(binary), "generate", "vless-x25519"],
        check=True, capture_output=True, text=True,
    ).stdout
    ml_out = subprocess.run(
        [str(binary), "generate", "vless-mlkem768"],
        check=True, capture_output=True, text=True,
    ).stdout
    x_kv = parse_kv(x_out)
    ml_kv = parse_kv(ml_out)
    assert "PrivateKey" in x_kv and "Password" in x_kv, x_out
    assert "Seed" in ml_kv and "Client" in ml_kv, ml_out
    return {
        "x_priv": x_kv["PrivateKey"],
        "x_pub": x_kv["Password"],
        "ml_seed": ml_kv["Seed"],
        "ml_pub": ml_kv["Client"],
    }


def small_tcp_roundtrip(mixed_port, host, dst_port, payload=b"hello-vless-enc"):
    with socks_tcp(mixed_port, host, dst_port) as sock:
        sock.sendall(payload)
        assert read(sock, len(payload)) == payload


def wait_port_ready(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"port {port} did not become ready")


def exercise_pair(
    client_bin,
    server_bin,
    *,
    label,
    ports_map,
    outer_cert,
    outer_key,
    inner_cert,
    keys1,
    keys2,
    ech_pair=None,
):
    (
        srv_ctl,
        srv_mixed,
        p_native,
        p_xorpub,
        p_random_vis,
        p_rev_relay,
        p_ws_vis,
        p_hup,
        p_grpc_vis,
        p_tls_vis,
        p_jls,
        p_bad_dec,
        cli_ctl,
        cli_mixed,
    ) = free_ports(14)

    x1_priv, x1_pub = keys1["x_priv"], keys1["x_pub"]
    m1_seed, m1_pub = keys1["ml_seed"], keys1["ml_pub"]
    x2_priv, x2_pub = keys2["x_priv"], keys2["x_pub"]

    dec_native = f"mlkem768x25519plus.native.600s.{x1_priv}"
    enc_native = f"mlkem768x25519plus.native.0rtt.{x1_pub}"

    dec_xorpub_0s = f"mlkem768x25519plus.xorpub.0s.100-100-1000.{m1_seed}"
    enc_xorpub_1rtt = f"mlkem768x25519plus.xorpub.1rtt.100-100-1000.{m1_pub}"
    enc_xorpub_0rtt_vs_0s = f"mlkem768x25519plus.xorpub.0rtt.100-100-1000.{m1_pub}"

    custom_pad = "100-120-240.50-0-15.50-0-300.50-0-15."
    dec_random_multi = f"mlkem768x25519plus.random.100-600s.{custom_pad}{x1_priv}.{m1_seed}"
    enc_random_multi = f"mlkem768x25519plus.random.0rtt.{custom_pad}{x1_pub}.{m1_pub}"

    dec_rev_multi = f"mlkem768x25519plus.xorpub.600s.{m1_seed}.{x1_priv}"
    enc_rev_multi = f"mlkem768x25519plus.xorpub.0rtt.{m1_pub}.{x1_pub}"

    dec_rotated = f"mlkem768x25519plus.native.600s.{x2_priv}"
    enc_rotated = f"mlkem768x25519plus.native.0rtt.{x2_pub}"

    enc_wrong_key = f"mlkem768x25519plus.native.0rtt.{x2_pub}"
    enc_wrong_mode = f"mlkem768x25519plus.native.0rtt.{x1_pub}.{m1_pub}"

    users_vis = [
        {"username": "alice", "uuid": UUID1, "flow": "xtls-rprx-vision"},
        {"username": "bob", "uuid": UUID2},
    ]
    users_plain = [{"username": "alice", "uuid": UUID1}]

    tls_listener = {
        "name": "EncTlsVis",
        "type": "vless",
        "listen": LOOPBACK,
        "port": p_tls_vis,
        "certificate": "server.pem",
        "private-key": "server.key",
        "decryption": dec_native,
        "users": users_vis,
    }
    if ech_pair is not None:
        tls_listener["ech-key"] = ech_pair[1]

    def make_srv_config(native_decryption):
        return {
            "mixed-port": srv_mixed,
            "mode": "rule",
            "find-process-mode": "off",
            "log-level": "warning",
            "listeners": [
                {
                    "name": "EncNative",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_native,
                    "decryption": native_decryption,
                    "users": users_plain,
                },
                {
                    "name": "EncXorpub0s",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_xorpub,
                    "decryption": dec_xorpub_0s,
                    "users": users_plain,
                },
                {
                    "name": "EncRandomVis",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_random_vis,
                    "decryption": dec_random_multi,
                    "users": users_vis,
                },
                {
                    "name": "EncRevRelay",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_rev_relay,
                    "decryption": dec_rev_multi,
                    "users": users_plain,
                },
                {
                    "name": "EncWsVis",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_ws_vis,
                    "ws-path": "/enc-ws",
                    "decryption": dec_native,
                    "users": users_vis,
                },
                {
                    "name": "EncHup",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_hup,
                    "ws-path": "/enc-hup",
                    "decryption": dec_rev_multi,
                    "users": users_plain,
                },
                {
                    "name": "EncGrpcVis",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_grpc_vis,
                    "grpc-service-name": "EncGun",
                    "decryption": dec_random_multi,
                    "users": users_vis,
                },
                tls_listener,
                {
                    "name": "EncJls",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_jls,
                    "decryption": dec_rev_multi,
                    "jls-config": {
                        "enable": True,
                        "dest": f"{LOOPBACK}:{ports_map['tls13']}",
                        "sni": "localhost",
                        "users": [{"username": JLS_USER, "password": JLS_PASS}],
                    },
                    "users": users_plain,
                },
                {
                    "name": "EncBadDec",
                    "type": "vless",
                    "listen": LOOPBACK,
                    "port": p_bad_dec,
                    "decryption": "not-valid-decryption",
                    "users": users_plain,
                },
            ],
            "rules": [
                "IN-USER,alice,DIRECT",
                "IN-USER,bob,DIRECT",
                "MATCH,REJECT",
            ],
        }

    ech_opts = {"enable": True, "config": ech_pair[0]} if ech_pair is not None else None

    sub_uri = (
        f"vless://{UUID1}@{LOOPBACK}:{p_native}"
        f"?security=none&encryption={enc_native}&type=tcp#SubEncNative\n"
    )
    sub_b64 = base64.b64encode(sub_uri.encode()).decode()

    tls_vis_proxy = {
        "name": "p-tls-vis",
        "type": "vless",
        "server": LOOPBACK,
        "port": p_tls_vis,
        "uuid": UUID1,
        "tls": True,
        "servername": "localhost",
        "skip-cert-verify": False,
        "encryption": enc_native,
        "flow": "xtls-rprx-vision",
        "udp": True,
    }
    if ech_opts is not None:
        tls_vis_proxy["ech-opts"] = ech_opts

    cli_config = {
        "mixed-port": cli_mixed,
        "mode": "rule",
        "find-process-mode": "off",
        "log-level": "warning",
        "tls": {"custom-certifactes": [outer_cert.read_text()]},
        "hosts": {
            "native.test": LOOPBACK,
            "native-pa.test": LOOPBACK,
            "xorpub.test": LOOPBACK,
            "xorpub-0rtt.test": LOOPBACK,
            "random-vis.test": LOOPBACK,
            "rev-relay.test": LOOPBACK,
            "ws-vis.test": LOOPBACK,
            "hup.test": LOOPBACK,
            "grpc-vis.test": LOOPBACK,
            "tls-vis.test": LOOPBACK,
            "jls.test": LOOPBACK,
            "sub.test": LOOPBACK,
            "rotated.test": LOOPBACK,
            "wrong-key.test": LOOPBACK,
            "wrong-mode.test": LOOPBACK,
        },
        "proxies": [
            {
                "name": "p-native",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_native,
                "uuid": UUID1,
                "encryption": enc_native,
                "udp": True,
            },
            {
                "name": "p-native-pa",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_native,
                "uuid": UUID1,
                "encryption": enc_native,
                "packet-encoding": "packetaddr",
                "udp": True,
            },
            {
                "name": "p-xorpub",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_xorpub,
                "uuid": UUID1,
                "encryption": enc_xorpub_1rtt,
                "udp": True,
            },
            {
                "name": "p-xorpub-0rtt",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_xorpub,
                "uuid": UUID1,
                "encryption": enc_xorpub_0rtt_vs_0s,
                "udp": True,
            },
            {
                "name": "p-random-vis",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_random_vis,
                "uuid": UUID1,
                "encryption": enc_random_multi,
                "flow": "xtls-rprx-vision",
                "udp": True,
            },
            {
                "name": "p-rev-relay",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_rev_relay,
                "uuid": UUID1,
                "encryption": enc_rev_multi,
                "udp": True,
            },
            {
                "name": "p-ws-vis",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_ws_vis,
                "uuid": UUID1,
                "network": "ws",
                "ws-opts": {"path": "/enc-ws"},
                "encryption": enc_native,
                "flow": "xtls-rprx-vision",
                "udp": True,
            },
            {
                "name": "p-hup",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_hup,
                "uuid": UUID1,
                "network": "ws",
                "ws-opts": {
                    "path": "/enc-hup",
                    "v2ray-http-upgrade": True,
                    "v2ray-http-upgrade-fast-open": True,
                },
                "encryption": enc_rev_multi,
                "udp": True,
            },
            {
                "name": "p-grpc-vis",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_grpc_vis,
                "uuid": UUID1,
                "network": "grpc",
                "grpc-opts": {"grpc-service-name": "EncGun"},
                "encryption": enc_random_multi,
                "flow": "xtls-rprx-vision",
                "udp": True,
            },
            tls_vis_proxy,
            {
                "name": "p-jls",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_jls,
                "uuid": UUID1,
                "tls": True,
                "servername": "localhost",
                "jls-opts": {"username": JLS_USER, "password": JLS_PASS},
                "encryption": enc_rev_multi,
                "udp": True,
            },
            {
                "name": "p-rotated",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_native,
                "uuid": UUID1,
                "encryption": enc_rotated,
                "udp": True,
            },
            {
                "name": "p-wrong-key",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_native,
                "uuid": UUID1,
                "encryption": enc_wrong_key,
                "udp": True,
            },
            {
                "name": "p-wrong-mode",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_random_vis,
                "uuid": UUID2,
                "encryption": enc_wrong_mode,
                "udp": True,
            },
        ],
        "proxy-providers": {
            "enc-sub": {
                "type": "file",
                "path": "enc.sub",
            }
        },
        "proxy-groups": [
            {"name": "SubGroup", "type": "select", "use": ["enc-sub"]},
        ],
        "rules": [
            "DOMAIN,native.test,p-native",
            "DOMAIN,native-pa.test,p-native-pa",
            "DOMAIN,xorpub.test,p-xorpub",
            "DOMAIN,xorpub-0rtt.test,p-xorpub-0rtt",
            "DOMAIN,random-vis.test,p-random-vis",
            "DOMAIN,rev-relay.test,p-rev-relay",
            "DOMAIN,ws-vis.test,p-ws-vis",
            "DOMAIN,hup.test,p-hup",
            "DOMAIN,grpc-vis.test,p-grpc-vis",
            "DOMAIN,tls-vis.test,p-tls-vis",
            "DOMAIN,jls.test,p-jls",
            "DOMAIN,sub.test,SubGroup",
            "DOMAIN,rotated.test,p-rotated",
            "DOMAIN,wrong-key.test,p-wrong-key",
            "DOMAIN,wrong-mode.test,p-wrong-mode",
            "MATCH,REJECT",
        ],
    }

    srv_files = {"server.pem": outer_cert.read_bytes(), "server.key": outer_key.read_bytes()}
    cli_files = {"enc.sub": sub_b64.encode()}

    with tempfile.TemporaryDirectory(prefix="mahoro-vless-enc-") as tmp:
        srv_fb = Path(tmp, "srv-fallback.log")
        cli_fb = Path(tmp, "cli-fallback.log")
        initial_srv = make_srv_config(dec_native)
        with (
            daemon(
                server_bin,
                json.dumps(initial_srv),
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
            if ech_pair is not None:
                # ECH focus: TLS + ECH + VLESS Encryption + Vision (1-RTT then 0-RTT)
                tls_roundtrip(cli_mixed, "tls-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 131072)
                tls_roundtrip(cli_mixed, "tls-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 65536)
                xudp_roundtrip(cli_mixed, "tls-vis.test", ports_map["udp"], b"ech-enc-vis-xudp")
            else:
                # 1. Native + X25519 + 0-RTT (1st = 1-RTT, 2nd = 0-RTT), XUDP & PacketAddr
                small_tcp_roundtrip(cli_mixed, "native.test", ports_map["plain"], b"native-1rtt")
                small_tcp_roundtrip(cli_mixed, "native.test", ports_map["plain"], b"native-0rtt")
                plain_roundtrip(cli_mixed, "native.test", ports_map["plain"])
                xudp_roundtrip(cli_mixed, "native.test", ports_map["udp"], b"native-xudp-1")
                xudp_roundtrip(cli_mixed, "native-pa.test", ports_map["udp"], b"native-packetaddr-1")

                # 2. XorPub + ML-KEM-768 + old padding + 1-RTT (and 0-RTT client against 0s server)
                small_tcp_roundtrip(cli_mixed, "xorpub.test", ports_map["plain"], b"xorpub-1rtt")
                xudp_roundtrip(cli_mixed, "xorpub.test", ports_map["udp"], b"xorpub-xudp")
                small_tcp_roundtrip(cli_mixed, "xorpub-0rtt.test", ports_map["plain"], b"0rtt-vs-0s-first")
                small_tcp_roundtrip(cli_mixed, "xorpub-0rtt.test", ports_map["plain"], b"0rtt-vs-0s-second")

                # 3. Random + multi-relay (X25519 + ML-KEM-768) + custom padding + Vision (NO TLS!)
                # 1st = 1-RTT, subsequent = 0-RTT!
                tls_roundtrip(cli_mixed, "random-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 131072)
                tls_roundtrip(cli_mixed, "random-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 65536)
                tls_roundtrip(cli_mixed, "random-vis.test", ports_map["tls12"], inner_cert, ssl.TLSVersion.TLSv1_2, 32768)
                plain_roundtrip(cli_mixed, "random-vis.test", ports_map["plain"])
                banner_roundtrip(cli_mixed, "random-vis.test", ports_map["banner"])
                if client_bin != server_bin or "mihomo(ref)" not in label:
                    if "mihomo(ref)" not in label:
                        half_close_roundtrip(cli_mixed, "random-vis.test", ports_map["eof"])
                xudp_roundtrip(cli_mixed, "random-vis.test", ports_map["udp"], b"random-vis-xudp")

                # 4. Reversed multi-relay (ML-KEM-768 + X25519) + XorPub + 0-RTT
                small_tcp_roundtrip(cli_mixed, "rev-relay.test", ports_map["plain"], b"rev-1rtt")
                small_tcp_roundtrip(cli_mixed, "rev-relay.test", ports_map["plain"], b"rev-0rtt")
                xudp_roundtrip(cli_mixed, "rev-relay.test", ports_map["udp"], b"rev-xudp")

                # 5. WebSocket (plain, no TLS) + VLESS Encryption + Vision
                tls_roundtrip(cli_mixed, "ws-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 65536)
                tls_roundtrip(cli_mixed, "ws-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 32768)
                xudp_roundtrip(cli_mixed, "ws-vis.test", ports_map["udp"], b"ws-vis-xudp")

                # 6. HTTPUpgrade Fast Open (plain, no TLS) + VLESS Encryption
                small_tcp_roundtrip(cli_mixed, "hup.test", ports_map["plain"], b"hup-1rtt")
                small_tcp_roundtrip(cli_mixed, "hup.test", ports_map["plain"], b"hup-0rtt")
                xudp_roundtrip(cli_mixed, "hup.test", ports_map["udp"], b"hup-xudp")

                # 7. gRPC (plain h2c, no TLS) + VLESS Encryption + Vision
                tls_roundtrip(cli_mixed, "grpc-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 65536)
                tls_roundtrip(cli_mixed, "grpc-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 32768)
                xudp_roundtrip(cli_mixed, "grpc-vis.test", ports_map["udp"], b"grpc-vis-xudp")

                # 8. TLS + VLESS Encryption + Vision
                tls_roundtrip(cli_mixed, "tls-vis.test", ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 65536)
                xudp_roundtrip(cli_mixed, "tls-vis.test", ports_map["udp"], b"tls-vis-xudp")

                # 9. JLS + VLESS Encryption
                small_tcp_roundtrip(cli_mixed, "jls.test", ports_map["plain"], b"jls-enc-1rtt")
                small_tcp_roundtrip(cli_mixed, "jls.test", ports_map["plain"], b"jls-enc-0rtt")
                xudp_roundtrip(cli_mixed, "jls.test", ports_map["udp"], b"jls-enc-xudp")

                # 10. vless:// URI subscription with encryption=...
                small_tcp_roundtrip(cli_mixed, "sub.test", ports_map["plain"], b"sub-enc-1rtt")
                small_tcp_roundtrip(cli_mixed, "sub.test", ports_map["plain"], b"sub-enc-0rtt")
                xudp_roundtrip(cli_mixed, "sub.test", ports_map["udp"], b"sub-enc-xudp")

                # 11. Negative cases: wrong key, mismatched XOR mode, invalid decryption listener not bound
                with socks_tcp(cli_mixed, "wrong-key.test", ports_map["plain"], accepted=False):
                    pass
                with socks_tcp(cli_mixed, "wrong-mode.test", ports_map["plain"], accepted=False):
                    pass
                try:
                    with socket.create_connection((LOOPBACK, p_bad_dec), timeout=0.5):
                        raise AssertionError("invalid decryption listener unexpectedly bound")
                except OSError:
                    pass

                # 12. Same-port key rotation via PUT /configs?force=true:
                #     First reload with rotated key -> old-key client rejected, new-key client succeeds.
                reloaded_srv = make_srv_config(dec_rotated)
                status, _, body = request(
                    srv_ctl,
                    "PUT",
                    "/configs?force=true",
                    {"payload": json.dumps(reloaded_srv)},
                )
                assert status == 204, (status, body)
                wait_port_ready(p_native)
                small_tcp_roundtrip(cli_mixed, "rotated.test", ports_map["plain"], b"rotated-1rtt")
                small_tcp_roundtrip(cli_mixed, "rotated.test", ports_map["plain"], b"rotated-0rtt")

                # 13. Reload back to dec_native (fresh server session store!) ->
                #     p-native still holds stale 0-RTT ticket from step 1:
                #     first attempt hits expired-ticket noise and invalidates client cache,
                #     second attempt automatically recovers via 1-RTT!
                status, _, body = request(
                    srv_ctl,
                    "PUT",
                    "/configs?force=true",
                    {"payload": json.dumps(initial_srv)},
                )
                assert status == 204, (status, body)
                wait_port_ready(p_native)
                with socks_tcp(cli_mixed, "native.test", ports_map["plain"], accepted=False):
                    pass
                small_tcp_roundtrip(cli_mixed, "native.test", ports_map["plain"], b"recovered-1rtt")
                small_tcp_roundtrip(cli_mixed, "native.test", ports_map["plain"], b"recovered-0rtt")

        check_fallback_empty(srv_fb, f"{label} server ({server_bin})")
        check_fallback_empty(cli_fb, f"{label} client ({client_bin})")
        print(f"PASS {label}", flush=True)


def exercise_config_validation(binaries, keys):
    x_pub = keys["x_pub"]
    ml_pub = keys["ml_pub"]
    cases = [
        ("empty", {"encryption": ""}, True, ""),
        ("none", {"encryption": "none"}, True, ""),
        ("valid-x25519", {"encryption": f"mlkem768x25519plus.native.0rtt.{x_pub}"}, True, ""),
        ("valid-multi", {"encryption": f"mlkem768x25519plus.random.1rtt.100-100-1000.{x_pub}.{ml_pub}"}, True, ""),
        ("invalid-prefix", {"encryption": "bogus"}, False, "invaild vless encryption value: bogus"),
        ("invalid-mode", {"encryption": f"mlkem768x25519plus.bad.0rtt.{x_pub}"}, False, "invaild vless encryption value:"),
        ("invalid-rtt", {"encryption": f"mlkem768x25519plus.native.2rtt.{x_pub}"}, False, "invaild vless encryption value:"),
        ("empty-keys", {"encryption": "mlkem768x25519plus.native.0rtt.100-35-40"}, False, "failed to use encryption: empty nfsPKeysBytes"),
        ("short-pad", {"encryption": f"mlkem768x25519plus.native.0rtt.100-10-20.{x_pub}"}, False, "first padding length must not be smaller than 35"),
        ("huge-pad", {"encryption": f"mlkem768x25519plus.native.0rtt.100-65554-65554.{x_pub}"}, False, "total padding length must not be larger than 65553"),
        ("bad-pad-syntax", {"encryption": f"mlkem768x25519plus.native.0rtt.100-50.{x_pub}"}, False, "invalid padding lenth/gap parameter: 100-50"),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-enc-cfg-") as tmp:
        for name, extra, expect_ok, expected_substr in cases:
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
                        **extra,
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
                else:
                    assert res.returncode != 0, (binary, name, res.stdout, res.stderr)
                    combined = res.stdout + res.stderr
                    assert expected_substr in combined, (binary, name, expected_substr, combined)
                check_fallback_empty(fb, f"-t {name} ({binary})")

        # Listener with invalid decryption succeeds `-t` (rejected at Listen time, matching reference).
        listener_cfg = {
            "mixed-port": 0,
            "mode": "rule",
            "listeners": [
                {
                    "name": "bad-dec",
                    "type": "vless",
                    "listen": "127.0.0.1",
                    "port": 12345,
                    "decryption": "bogus",
                    "users": [{"username": "a", "uuid": UUID1}],
                }
            ],
        }
        lpath = Path(tmp, "listener-bad-dec.yaml")
        lpath.write_text(json.dumps(listener_cfg))
        for binary in binaries:
            fb = Path(tmp, f"listener-bad-dec-{Path(binary).name}.fb")
            env = os.environ.copy()
            env["RUST_ANYTHING_FALLBACK_LOG"] = str(fb)
            res = subprocess.run(
                [str(binary), "-d", tmp, "-f", str(lpath), "-t"],
                capture_output=True, text=True, env=env,
            )
            assert res.returncode == 0, (binary, res.stdout, res.stderr)
            check_fallback_empty(fb, f"-t listener-bad-dec ({binary})")

        print(f"PASS config validation ({len(cases) + 1}x{len(binaries)})", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", required=True, help="Pinned reference mihomo binary")
    parser.add_argument("--ech", action="store_true", help="Exercise VLESS Encryption + Vision over ECH")
    parser.add_argument("binaries", nargs="+", help="Mahoro / Front Door binaries to test")
    args = parser.parse_args()

    original = Path(args.original).resolve()
    targets = [Path(b).resolve() for b in args.binaries]
    all_bins = [original, *targets]

    keys1 = generate_vless_keys(targets[0])
    keys2 = generate_vless_keys(original)

    with tempfile.TemporaryDirectory(prefix="mahoro-vless-enc-fixtures-") as tmp:
        outer_cert, outer_key, _ = make_cert(tmp, "outer")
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
                        inner_cert=inner_cert,
                        keys1=keys1,
                        keys2=keys2,
                        ech_pair=ech_pair,
                    )
            else:
                exercise_config_validation(all_bins, keys1)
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
                        inner_cert=inner_cert,
                        keys1=keys1,
                        keys2=keys2,
                    )


if __name__ == "__main__":
    main()
