#!/usr/bin/env python3
"""Compare REALITY client and server across mihomo, mahoro, and Front Door."""

import argparse
import base64
from contextlib import ExitStack, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
REPO = CASES.parent.parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))

daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
read, start_udp_client, udp_exchange = (
    socks["read"], socks["start_client"], socks["exchange"],
)
ThreadedTCPServer = vision["ThreadedTCPServer"]
ThreadedUDPServer = vision["ThreadedUDPServer"]
PlainEcho = vision["PlainEcho"]
BannerEcho = vision["BannerEcho"]
tls_echo_handler = vision["tls_echo_handler"]
serving = vision["serving"]
make_cert = vision["make_cert"]
socks_tcp = vision["socks_tcp"]
tls_roundtrip = vision["tls_roundtrip"]
plain_roundtrip = vision["plain_roundtrip"]
banner_roundtrip = vision["banner_roundtrip"]
xudp_roundtrip = vision["xudp_roundtrip"]
check_fallback_empty = vision["check_fallback_empty"]
bin_label = vision["bin_label"]

LOOPBACK = "127.0.0.1"
COVER_SNI = "cover.reality.test"
UUID1 = "4a07b40a-4d43-4136-a19a-e45d2271641a"
TROJAN_PASS = "reality-trojan-secret"
SID1 = "10f897e26c4b9478"
SID2 = "aabbccdd"
COVER_SMALL = b"REALITY-COVER-SENTINEL-2026"
COVER_LARGE = b"R" * (84 * 1024)


def make_sni_cert(directory, stem, dns_name):
    directory.mkdir(parents=True, exist_ok=True)
    cert = directory / f"{stem}.pem"
    key = directory / f"{stem}.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "1",
            "-subj", f"/CN={dns_name}",
            "-addext", f"subjectAltName=DNS:{dns_name}",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "extendedKeyUsage=serverAuth",
            "-out", str(cert),
            "-keyout", str(key),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def generate_reality_keypair(binary):
    out = subprocess.run(
        [str(binary), "generate", "reality-keypair"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    vals = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            vals[k.strip()] = v.strip()
    assert "PrivateKey" in vals and "PublicKey" in vals, out
    return vals["PrivateKey"], vals["PublicKey"]


def make_cover_http_handler(cert_path, key_path, *, enable_mlkem=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert_path), str(key_path))
    ctx.set_alpn_protocols(["http/1.1"])
    if not enable_mlkem and hasattr(ctx, "set_ecdh_curve"):
        with suppress(Exception):
            ctx.set_ecdh_curve("X25519")

    class CoverHandler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5.0)
            try:
                with ctx.wrap_socket(self.request, server_side=True) as tls:
                    tls.settimeout(5.0)
                    req = b""
                    while b"\r\n\r\n" not in req and len(req) < 8192:
                        chunk = tls.recv(4096)
                        if not chunk:
                            return
                        req += chunk
                    body = COVER_LARGE if req.startswith(b"GET /large") else COVER_SMALL
                    resp = (
                        b"HTTP/1.1 200 OK\r\n"
                        + f"Content-Length: {len(body)}\r\n".encode()
                        + b"Connection: close\r\n\r\n"
                        + body
                    )
                    tls.sendall(resp)
            except OSError:
                pass

    return CoverHandler


def start_subscription_server(body_bytes):
    class SubHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body_bytes)))
            self.end_headers()
            self.wfile.write(body_bytes)

        def log_message(self, format, *args):
            pass

    srv = ThreadingHTTPServer((LOOPBACK, 0), SubHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    return srv, port


def wait_port_ready(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"port {port} did not become ready")


def small_tcp_roundtrip(mixed_port, host, dst_port, payload=b"hello-reality"):
    with socks_tcp(mixed_port, host, dst_port) as sock:
        sock.sendall(payload)
        assert read(sock, len(payload)) == payload


def udp_roundtrip(mixed_port, dst_port, payload=b"udp-reality-ping"):
    xudp_roundtrip(mixed_port, LOOPBACK, dst_port, payload)


def expect_proxy_failure(mixed_port, dst_port):
    try:
        with socks_tcp(mixed_port, LOOPBACK, dst_port) as sock:
            sock.settimeout(3.0)
            sock.sendall(b"probe")
            data = sock.recv(16)
            if data == b"probe":
                raise AssertionError("proxy unexpectedly succeeded")
    except OSError:
        return


def ordinary_tls_cover_get(port, ca_cert, path="/"):
    ctx = ssl.create_default_context(cafile=str(ca_cert))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((LOOPBACK, port), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=COVER_SNI) as tls:
            tls.settimeout(10.0)
            tls.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {COVER_SNI}\r\nConnection: close\r\n\r\n".encode()
            )
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = tls.recv(4096)
                if not chunk:
                    return buf
                buf += chunk
            head, body = buf.split(b"\r\n\r\n", 1)
            content_len = None
            for line in head.decode("latin1").split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    content_len = int(line.split(":", 1)[1].strip())
                    break
            if content_len is None:
                while True:
                    chunk = tls.recv(8192)
                    if not chunk:
                        break
                    body += chunk
            else:
                while len(body) < content_len:
                    chunk = tls.recv(min(8192, content_len - len(body)))
                    if not chunk:
                        break
                    body += chunk
            return head + b"\r\n\r\n" + body


def build_go_reality_proxy_probe(tmp_dir):
    """Build a small Go probe using pinned mihomo/component/tls.GetRealityConn to test HTTP/SOCKS/Mixed REALITY listeners."""
    probe_dir = REPO / "reference/mihomo/cmd_reality_probe_tmp"
    bin_path = Path(tmp_dir) / "reality-proxy-probe"
    src = r'''package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	tlsC "github.com/metacubex/mihomo/component/tls"
	"crypto/ecdh"
)

func main() {
	mode := flag.String("mode", "http", "http|socks5")
	addr := flag.String("addr", "", "listener host:port")
	sni := flag.String("sni", "", "server name")
	pbk := flag.String("pbk", "", "base64 rawurl public key")
	sid := flag.String("sid", "", "hex short id")
	target := flag.String("target", "", "target host:port")
	flag.Parse()

	pubRaw, err := base64.RawURLEncoding.DecodeString(*pbk)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	pubKey, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var shortID [8]byte
	if *sid != "" {
		b, err := hex.DecodeString(*sid)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		copy(shortID[:], b)
	}
	fp, ok := tlsC.GetFingerprint("chrome")
	if !ok {
		os.Exit(2)
	}
	raw, err := net.DialTimeout("tcp", *addr, 5*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	defer raw.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tlsC.GetRealityConn(ctx, raw, fp, *sni, &tlsC.RealityConfig{
		PublicKey: pubKey,
		ShortID:   shortID,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(4)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	switch *mode {
	case "http":
		req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", *target, *target)
		if _, err := io.WriteString(conn, req); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(5)
		}
		br := bufio.NewReader(conn)
		status, err := br.ReadString('\n')
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(5)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		if len(status) < 12 || status[9:12] != "200" {
			fmt.Fprintf(os.Stderr, "unexpected HTTP status: %q\n", status)
			os.Exit(5)
		}
		msg := []byte("http-reality-connect-ok")
		if _, err := conn.Write(msg); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(6)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(br, got); err != nil || string(got) != string(msg) {
			fmt.Fprintf(os.Stderr, "echo mismatch: %q err=%v\n", got, err)
			os.Exit(6)
		}
	case "socks5":
		host, portStr, _ := net.SplitHostPort(*target)
		var port uint16
		fmt.Sscanf(portStr, "%d", &port)
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			os.Exit(5)
		}
		rep := make([]byte, 2)
		if _, err := io.ReadFull(conn, rep); err != nil || rep[0] != 5 || rep[1] != 0 {
			fmt.Fprintf(os.Stderr, "bad socks5 greeting: %v %v\n", rep, err)
			os.Exit(5)
		}
		ip := net.ParseIP(host).To4()
		req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0}
		binary.BigEndian.PutUint16(req[8:10], port)
		if _, err := conn.Write(req); err != nil {
			os.Exit(5)
		}
		hdr := make([]byte, 10)
		if _, err := io.ReadFull(conn, hdr); err != nil || hdr[1] != 0 {
			fmt.Fprintf(os.Stderr, "bad socks5 reply: %v %v\n", hdr, err)
			os.Exit(5)
		}
		msg := []byte("socks5-reality-connect-ok")
		if _, err := conn.Write(msg); err != nil {
			os.Exit(6)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(msg) {
			fmt.Fprintf(os.Stderr, "echo mismatch: %q err=%v\n", got, err)
			os.Exit(6)
		}
	default:
		os.Exit(2)
	}
}
'''
    try:
        probe_dir.mkdir(exist_ok=True)
        (probe_dir / "main.go").write_text(src)
        subprocess.run(
            ["go", "build", "-o", str(bin_path), "./cmd_reality_probe_tmp"],
            cwd=REPO / "reference/mihomo",
            check=True,
            capture_output=True,
            text=True,
        )
    finally:
        with suppress(FileNotFoundError):
            (probe_dir / "main.go").unlink()
        with suppress(OSError):
            probe_dir.rmdir()
    return bin_path


def run_go_probe(probe_bin, mode, port, pbk, sid, target_port):
    res = subprocess.run(
        [
            str(probe_bin),
            "-mode", mode,
            "-addr", f"{LOOPBACK}:{port}",
            "-sni", COVER_SNI,
            "-pbk", pbk,
            "-sid", sid,
            "-target", f"{LOOPBACK}:{target_port}",
        ],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, f"probe {mode} port={port} failed rc={res.returncode}: {res.stderr}"


def exercise_pair(
    client_bin,
    server_bin,
    *,
    label,
    ports_map,
    cover_port,
    cover_cert,
    inner_cert,
    priv1,
    pub1,
    priv2,
    pub2,
    go_probe_bin,
):
    (
        srv_ctl,
        srv_mixed,
        p_vless,
        p_vless_grpc,
        p_trojan,
        p_trojan_grpc,
        p_vmess,
        p_vmess_grpc,
        p_limited,
        p_strict_time,
        p_http_rel,
        p_socks_rel,
        p_mixed_rel,
        cli_ctl,
        cli_mixed,
    ) = free_ports(15)

    def reality_cfg(priv, sids, *, max_diff=0, limit_dl=None):
        cfg = {
            "dest": f"{LOOPBACK}:{cover_port}",
            "private-key": priv,
            "short-id": sids,
            "server-names": [COVER_SNI],
            "max-time-difference": max_diff,
        }
        if limit_dl:
            cfg["limit-fallback-download"] = limit_dl
        return cfg

    def build_server_cfg(vless_sids):
        return {
            "mixed-port": srv_mixed,
            "allow-lan": False,
            "mode": "direct",
            "log-level": "warning",
            "external-controller": f"{LOOPBACK}:{srv_ctl}",
            "listeners": [
                {
                    "name": "vless-reality",
                    "type": "vless",
                    "port": p_vless,
                    "listen": LOOPBACK,
                    "users": [{"username": "u1", "uuid": UUID1, "flow": "xtls-rprx-vision"}],
                    "reality-config": reality_cfg(priv1, vless_sids),
                },
                {
                    "name": "vless-grpc-reality",
                    "type": "vless",
                    "port": p_vless_grpc,
                    "listen": LOOPBACK,
                    "users": [{"username": "u1", "uuid": UUID1}],
                    "grpc-service-name": "reality-vless-grpc",
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "trojan-reality",
                    "type": "trojan",
                    "port": p_trojan,
                    "listen": LOOPBACK,
                    "users": [{"username": "t1", "password": TROJAN_PASS}],
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "trojan-grpc-reality",
                    "type": "trojan",
                    "port": p_trojan_grpc,
                    "listen": LOOPBACK,
                    "users": [{"username": "t1", "password": TROJAN_PASS}],
                    "grpc-service-name": "reality-trojan-grpc",
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "vmess-reality",
                    "type": "vmess",
                    "port": p_vmess,
                    "listen": LOOPBACK,
                    "users": [{"username": "m1", "uuid": UUID1, "alterId": 0}],
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "vmess-grpc-reality",
                    "type": "vmess",
                    "port": p_vmess_grpc,
                    "listen": LOOPBACK,
                    "users": [{"username": "m1", "uuid": UUID1, "alterId": 0}],
                    "grpc-service-name": "reality-vmess-grpc",
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "vless-limited",
                    "type": "vless",
                    "port": p_limited,
                    "listen": LOOPBACK,
                    "users": [{"username": "u1", "uuid": UUID1}],
                    "reality-config": reality_cfg(
                        priv1,
                        [SID1],
                        limit_dl={
                            "after-bytes": 4096,
                            "bytes-per-sec": 32768,
                            "burst-bytes-per-sec": 16384,
                        },
                    ),
                },
                {
                    "name": "vless-strict-time",
                    "type": "vless",
                    "port": p_strict_time,
                    "listen": LOOPBACK,
                    "users": [{"username": "u1", "uuid": UUID1}],
                    "reality-config": reality_cfg(priv1, [SID1], max_diff=-1),
                },
                {
                    "name": "http-reality",
                    "type": "http",
                    "port": p_http_rel,
                    "listen": LOOPBACK,
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "socks-reality",
                    "type": "socks",
                    "port": p_socks_rel,
                    "listen": LOOPBACK,
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
                {
                    "name": "mixed-reality",
                    "type": "mixed",
                    "port": p_mixed_rel,
                    "listen": LOOPBACK,
                    "reality-config": reality_cfg(priv1, [SID1]),
                },
            ],
        }

    # Build vless:// subscription serving REALITY + Vision + X25519MLKEM768
    sub_uri = (
        f"vless://{UUID1}@{LOOPBACK}:{p_vless}"
        f"?encryption=none&security=reality&pbk={pub1}&sid={SID1}"
        f"&sni={COVER_SNI}&fp=chrome&flow=xtls-rprx-vision&support-x25519mlkem768=true#sub-reality"
    )
    sub_b64 = base64.b64encode((sub_uri + "\n").encode()).decode()

    with ExitStack() as stack:
        sub_srv, sub_port = start_subscription_server(sub_b64.encode())
        stack.callback(sub_srv.shutdown)
        stack.callback(sub_srv.server_close)

        srv_dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cli_dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        srv_fb = srv_dir / "fallback.jsonl"
        cli_fb = cli_dir / "fallback.jsonl"
        initial_srv_cfg = build_server_cfg([SID1, ""])

        proxies = [
            {
                "name": "vless-vis-x25519",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "udp": True,
                "xudp": True,
                "tls": True,
                "flow": "xtls-rprx-vision",
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "vless-vis-mlkem-chrome",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "udp": True,
                "tls": True,
                "flow": "xtls-rprx-vision",
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "reality-opts": {
                    "public-key": pub1,
                    "short-id": SID1,
                    "support-x25519mlkem768": True,
                },
            },
            {
                "name": "vless-vis-mlkem-firefox",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "tls": True,
                "flow": "xtls-rprx-vision",
                "servername": COVER_SNI,
                "client-fingerprint": "firefox",
                "reality-opts": {
                    "public-key": pub1,
                    "short-id": SID1,
                    "support-x25519mlkem768": True,
                },
            },
            {
                "name": "vless-vis-sid2",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "tls": True,
                "flow": "xtls-rprx-vision",
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": SID2},
            },
            {
                "name": "vless-grpc-x25519",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless_grpc,
                "uuid": UUID1,
                "network": "grpc",
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "grpc-opts": {"grpc-service-name": "reality-vless-grpc"},
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "vless-grpc-mlkem",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless_grpc,
                "uuid": UUID1,
                "network": "grpc",
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "safari",
                "grpc-opts": {"grpc-service-name": "reality-vless-grpc"},
                "reality-opts": {
                    "public-key": pub1,
                    "short-id": SID1,
                    "support-x25519mlkem768": True,
                },
            },
            {
                "name": "trojan-tcp",
                "type": "trojan",
                "server": LOOPBACK,
                "port": p_trojan,
                "password": TROJAN_PASS,
                "udp": True,
                "sni": COVER_SNI,
                "client-fingerprint": "firefox",
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "trojan-grpc",
                "type": "trojan",
                "server": LOOPBACK,
                "port": p_trojan_grpc,
                "password": TROJAN_PASS,
                "network": "grpc",
                "sni": COVER_SNI,
                "client-fingerprint": "chrome",
                "grpc-opts": {"grpc-service-name": "reality-trojan-grpc"},
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "vmess-tcp",
                "type": "vmess",
                "server": LOOPBACK,
                "port": p_vmess,
                "uuid": UUID1,
                "alterId": 0,
                "cipher": "auto",
                "udp": True,
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "safari",
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "vmess-grpc",
                "type": "vmess",
                "server": LOOPBACK,
                "port": p_vmess_grpc,
                "uuid": UUID1,
                "alterId": 0,
                "cipher": "auto",
                "network": "grpc",
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "grpc-opts": {"grpc-service-name": "reality-vmess-grpc"},
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "bad-sid",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": "deadbeef"},
            },
            {
                "name": "bad-sni",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "tls": True,
                "servername": "wrong.reality.test",
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "bad-pbk",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub2, "short-id": SID1},
            },
            {
                "name": "missing-fp",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_vless,
                "uuid": UUID1,
                "tls": True,
                "servername": COVER_SNI,
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
            {
                "name": "strict-time-client",
                "type": "vless",
                "server": LOOPBACK,
                "port": p_strict_time,
                "uuid": UUID1,
                "tls": True,
                "servername": COVER_SNI,
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            },
        ]

        extra_fps = ["ios", "edge", "qq", "chrome120", "firefox120", "safari16", "random", "randomized"]
        for fp in extra_fps:
            proxies.append(
                {
                    "name": f"fp-{fp}",
                    "type": "vless",
                    "server": LOOPBACK,
                    "port": p_vless,
                    "uuid": UUID1,
                    "tls": True,
                    "servername": COVER_SNI,
                    "client-fingerprint": fp,
                    "reality-opts": {"public-key": pub1, "short-id": ""},
                }
            )

        proxy_names = [p["name"] for p in proxies]
        cli_cfg = {
            "mixed-port": cli_mixed,
            "allow-lan": False,
            "mode": "rule",
            "log-level": "warning",
            "external-controller": f"{LOOPBACK}:{cli_ctl}",
            "proxies": proxies,
            "proxy-providers": {
                "sub": {
                    "type": "http",
                    "url": f"http://{LOOPBACK}:{sub_port}/sub.txt",
                    "path": "sub.yaml",
                    "interval": 3600,
                }
            },
            "proxy-groups": [
                {
                    "name": "PROXY",
                    "type": "select",
                    "proxies": proxy_names,
                    "use": ["sub"],
                }
            ],
            "rules": ["MATCH,PROXY"],
        }

        srv_env = {"RUST_ANYTHING_FALLBACK_LOG": str(srv_fb)}
        cli_env = {"RUST_ANYTHING_FALLBACK_LOG": str(cli_fb)}

        stack.enter_context(
            daemon(server_bin, json.dumps(initial_srv_cfg), srv_ctl, srv_mixed, env=srv_env)
        )
        for p in (p_vless, p_vless_grpc, p_trojan, p_trojan_grpc, p_vmess, p_vmess_grpc, p_limited, p_strict_time, p_http_rel, p_socks_rel, p_mixed_rel):
            wait_port_ready(p)

        stack.enter_context(
            daemon(client_bin, json.dumps(cli_cfg), cli_ctl, cli_mixed, env=cli_env)
        )
        wait_port_ready(cli_mixed)

        def select(name):
            status, _, body = request(cli_ctl, "PUT", "/proxies/PROXY", {"name": name})
            assert status == 204, f"{label}: select {name} -> {status} {body}"

        # 1. VLESS Vision + REALITY X25519 (TLS 1.3 128 KiB direct copy, TLS 1.2, plaintext, banner, XUDP)
        select("vless-vis-x25519")
        tls_roundtrip(cli_mixed, LOOPBACK, ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 128 * 1024)
        tls_roundtrip(cli_mixed, LOOPBACK, ports_map["tls12"], inner_cert, ssl.TLSVersion.TLSv1_2, 16 * 1024)
        plain_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"])
        banner_roundtrip(cli_mixed, LOOPBACK, ports_map["banner"])
        xudp_roundtrip(cli_mixed, LOOPBACK, ports_map["udp"], b"xudp-reality-ok")

        # 2. VLESS Vision + REALITY X25519MLKEM768 (Chrome & Firefox reused X25519 hybrid)
        for name in ("vless-vis-mlkem-chrome", "vless-vis-mlkem-firefox"):
            select(name)
            tls_roundtrip(cli_mixed, LOOPBACK, ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 128 * 1024)
            small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], f"mlkem-{name}".encode())

        # 3. VLESS gRPC + REALITY (X25519 & X25519MLKEM768)
        for name in ("vless-grpc-x25519", "vless-grpc-mlkem"):
            select(name)
            small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], f"grpc-{name}".encode())

        # 4. Trojan TCP/UDP + gRPC + REALITY
        select("trojan-tcp")
        small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], b"trojan-tcp-reality")
        udp_roundtrip(cli_mixed, ports_map["udp"], b"trojan-udp-reality")
        select("trojan-grpc")
        small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], b"trojan-grpc-reality")

        # 5. VMess TCP/UDP + gRPC + REALITY
        select("vmess-tcp")
        small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], b"vmess-tcp-reality")
        udp_roundtrip(cli_mixed, ports_map["udp"], b"vmess-udp-reality")
        select("vmess-grpc")
        small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], b"vmess-grpc-reality")

        # 6. Extra browser fingerprints (with empty short-id "")
        for fp in extra_fps:
            select(f"fp-{fp}")
            small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], f"fp-{fp}-ok".encode())

        # 7. Subscription URI (vless:// with REALITY + Vision + X25519MLKEM768)
        select("sub-reality")
        tls_roundtrip(cli_mixed, LOOPBACK, ports_map["tls13"], inner_cert, ssl.TLSVersion.TLSv1_3, 64 * 1024)

        # 8. Negative client auth checks + max-time-difference
        for neg in ("bad-sid", "bad-sni", "bad-pbk", "missing-fp", "strict-time-client"):
            select(neg)
            expect_proxy_failure(cli_mixed, ports_map["plain"])

        # 9. Ordinary TLS 1.3 fallback to cover server + rate-limited fallback download
        cover_resp = ordinary_tls_cover_get(p_vless, cover_cert, "/")
        assert cover_resp.endswith(COVER_SMALL), f"{label}: unexpected cover response"
        t0 = time.monotonic()
        limited_resp = ordinary_tls_cover_get(p_limited, cover_cert, "/large")
        elapsed = time.monotonic() - t0
        assert limited_resp.endswith(COVER_LARGE), f"{label}: unexpected large cover response"
        assert elapsed >= 0.25, f"{label}: expected rate-limited fallback >= 0.25s, got {elapsed:.3f}s"

        # 10. Named HTTP / SOCKS / Mixed listeners with REALITY (real Go REALITY client + cover fallback)
        run_go_probe(go_probe_bin, "http", p_http_rel, pub1, SID1, ports_map["plain"])
        run_go_probe(go_probe_bin, "socks5", p_socks_rel, pub1, SID1, ports_map["plain"])
        run_go_probe(go_probe_bin, "http", p_mixed_rel, pub1, SID1, ports_map["plain"])
        run_go_probe(go_probe_bin, "socks5", p_mixed_rel, pub1, SID1, ports_map["plain"])
        assert ordinary_tls_cover_get(p_http_rel, cover_cert, "/").endswith(COVER_SMALL)

        # 11. Hot reload rotating short-id from SID1 to SID2
        reloaded_srv_cfg = build_server_cfg([SID2])
        status, _, body = request(
            srv_ctl, "PUT", "/configs?force=true", {"payload": json.dumps(reloaded_srv_cfg)}
        )
        assert status == 204, f"{label}: reload failed {status} {body}"
        wait_port_ready(p_vless)
        select("vless-vis-x25519")
        expect_proxy_failure(cli_mixed, ports_map["plain"])
        select("vless-vis-sid2")
        small_tcp_roundtrip(cli_mixed, LOOPBACK, ports_map["plain"], b"after-hot-reload-sid2")

        check_fallback_empty(srv_fb, f"{label} server")
        check_fallback_empty(cli_fb, f"{label} client")
    print(f"PASS pair: {label}", flush=True)


def run_config_test_matrix(ref_bin, mahoro_bin, front_door_bin, priv1, pub1):
    cases = [
        ("vless_valid", True, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": True, "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": SID1, "support-x25519mlkem768": True},
            }],
        }),
        ("vless_no_fp_valid", True, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": True,
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            }],
        }),
        ("vless_no_tls_err", False, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": False, "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1},
            }],
        }),
        ("vless_bad_pbk_err", False, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": True, "client-fingerprint": "chrome",
                "reality-opts": {"public-key": "AAAA"},
            }],
        }),
        ("vless_bad_sid_len_err", False, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": True, "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": "010203040506070809"},
            }],
        }),
        ("vless_bad_sid_hex_err", False, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": True, "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": "zzzz"},
            }],
        }),
        ("vless_mutex_jls_err", False, {
            "proxies": [{
                "name": "p1", "type": "vless", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "tls": True, "client-fingerprint": "chrome",
                "jls-opts": {"username": "u", "password": "p"},
                "reality-opts": {"public-key": pub1},
            }],
        }),
        ("trojan_valid", True, {
            "proxies": [{
                "name": "p1", "type": "trojan", "server": LOOPBACK, "port": 443,
                "password": TROJAN_PASS, "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub1, "short-id": SID1},
            }],
        }),
        ("vmess_no_tls_err", False, {
            "proxies": [{
                "name": "p1", "type": "vmess", "server": LOOPBACK, "port": 443,
                "uuid": UUID1, "alterId": 0, "cipher": "auto", "tls": False,
                "reality-opts": {"public-key": pub1},
            }],
        }),
        ("listeners_all_valid", True, {
            "listeners": [
                {"name": "h", "type": "http", "port": 0, "reality-config": {"dest": "example.com:443", "private-key": priv1, "short-id": [SID1], "server-names": ["example.com"]}},
                {"name": "s", "type": "socks", "port": 0, "reality-config": {"dest": "example.com:443", "private-key": priv1, "short-id": [""], "server-names": ["example.com"]}},
                {"name": "m", "type": "mixed", "port": 0, "reality-config": {"dest": "example.com:443", "private-key": priv1, "short-id": [""], "server-names": ["example.com"]}},
                {"name": "v", "type": "vless", "port": 0, "users": [{"username": "u", "uuid": UUID1}], "reality-config": {"dest": "example.com:443", "private-key": priv1, "short-id": [""], "server-names": ["example.com"]}},
                {"name": "vm", "type": "vmess", "port": 0, "users": [{"username": "u", "uuid": UUID1, "alterId": 0}], "reality-config": {"dest": "example.com:443", "private-key": priv1, "short-id": [""], "server-names": ["example.com"]}},
                {"name": "t", "type": "trojan", "port": 0, "users": [{"username": "u", "password": TROJAN_PASS}], "reality-config": {"dest": "example.com:443", "private-key": priv1, "short-id": [""], "server-names": ["example.com"]}},
            ],
        }),
        ("listener_missing_fields_err", False, {
            "listeners": [
                {"name": "h", "type": "http", "port": 0, "reality-config": {"private-key": priv1}},
            ],
        }),
    ]
    checked = 0
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        for name, expect_ok, cfg in cases:
            cfg_path = d / f"{name}.yaml"
            cfg_path.write_text(json.dumps(cfg))
            for b in (ref_bin, mahoro_bin, front_door_bin):
                label = bin_label(b, ref_bin)
                fb = d / f"{name}-{label}.jsonl"
                env = os.environ.copy()
                env["RUST_ANYTHING_FALLBACK_LOG"] = str(fb)
                r = subprocess.run(
                    [str(b), "-d", str(d), "-f", str(cfg_path), "-t"],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                ok = r.returncode == 0
                assert ok == expect_ok, (
                    f"-t mismatch {name} on {label}: expected ok={expect_ok}, got rc={r.returncode} "
                    f"out={r.stdout!r} err={r.stderr!r}"
                )
                if b == front_door_bin and expect_ok:
                    check_fallback_empty(fb, f"-t {name}")
                checked += 1
    print(f"PASS -t matrix: {checked} checks", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref", default=str(REPO / "reference/mihomo/bin/mihomo"))
    parser.add_argument("--mahoro", default=str(REPO / "target/debug/mahoro"))
    parser.add_argument("--front-door", default=str(REPO / "rust/app/target/debug/mihomo"))
    args = parser.parse_args()

    ref_bin = Path(args.ref).resolve()
    mahoro_bin = Path(args.mahoro).resolve()
    front_door_bin = Path(args.front_door).resolve()

    priv1, pub1 = generate_reality_keypair(mahoro_bin)
    priv2, pub2 = generate_reality_keypair(ref_bin)

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        cover_cert, cover_key = make_sni_cert(tmp, "cover", COVER_SNI)
        inner_cert, inner_key, _ = make_cert(tmp, "inner")
        go_probe_bin = build_go_reality_proxy_probe(tmp)

        with ExitStack() as stack:
            cover_port = stack.enter_context(
                serving(ThreadedTCPServer((LOOPBACK, 0), make_cover_http_handler(cover_cert, cover_key)))
            )
            ports_map = {
                "plain": stack.enter_context(serving(ThreadedTCPServer((LOOPBACK, 0), PlainEcho))),
                "banner": stack.enter_context(serving(ThreadedTCPServer((LOOPBACK, 0), BannerEcho))),
                "tls13": stack.enter_context(
                    serving(ThreadedTCPServer((LOOPBACK, 0), tls_echo_handler(inner_cert, inner_key, ssl.TLSVersion.TLSv1_3)))
                ),
                "tls12": stack.enter_context(
                    serving(ThreadedTCPServer((LOOPBACK, 0), tls_echo_handler(inner_cert, inner_key, ssl.TLSVersion.TLSv1_2)))
                ),
                "udp": stack.enter_context(serving(ThreadedUDPServer((LOOPBACK, 0), socks["Echo"]))),
            }

            pairs = [
                (mahoro_bin, ref_bin, "mahoro(client) -> mihomo(server)"),
                (ref_bin, mahoro_bin, "mihomo(client) -> mahoro(server)"),
                (mahoro_bin, mahoro_bin, "mahoro(client) -> mahoro(server)"),
                (front_door_bin, ref_bin, "front_door(client) -> mihomo(server)"),
                (ref_bin, front_door_bin, "mihomo(client) -> front_door(server)"),
                (front_door_bin, front_door_bin, "front_door(client) -> front_door(server)"),
                (ref_bin, ref_bin, "mihomo(client) -> mihomo(server)"),
            ]
            for c_bin, s_bin, label in pairs:
                exercise_pair(
                    c_bin,
                    s_bin,
                    label=label,
                    ports_map=ports_map,
                    cover_port=cover_port,
                    cover_cert=cover_cert,
                    inner_cert=inner_cert,
                    priv1=priv1,
                    pub1=pub1,
                    priv2=priv2,
                    pub2=pub2,
                    go_probe_bin=go_probe_bin,
                )

        run_config_test_matrix(ref_bin, mahoro_bin, front_door_bin, priv1, pub1)
    print("ALL REALITY PARITY CHECKS PASSED", flush=True)


if __name__ == "__main__":
    main()
