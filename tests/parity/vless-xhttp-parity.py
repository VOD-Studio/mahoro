#!/usr/bin/env python3
"""Compare VLESS over XHTTP outbounds and named inbounds across mihomo, mahoro, and Front Door."""

import argparse
from contextlib import ExitStack, contextmanager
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
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
controller = runpy.run_path(str(CASES / "controller-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
reality = runpy.run_path(str(CASES / "reality-parity.py"))
encryption = runpy.run_path(str(CASES / "vless-encryption-parity.py"))

daemon, free_ports = controller["daemon"], controller["free_ports"]
read = socks["read"]
ThreadedTCPServer = vision["ThreadedTCPServer"]
ThreadedUDPServer = vision["ThreadedUDPServer"]
PlainEcho = vision["PlainEcho"]
tls_echo_handler = vision["tls_echo_handler"]
serving = vision["serving"]
make_cert = vision["make_cert"]
socks_tcp = vision["socks_tcp"]
tls_roundtrip = vision["tls_roundtrip"]
plain_roundtrip = vision["plain_roundtrip"]
xudp_roundtrip = vision["xudp_roundtrip"]
check_fallback_empty = vision["check_fallback_empty"]
bin_label = vision["bin_label"]
make_sni_cert = reality["make_sni_cert"]
generate_reality_keypair = reality["generate_reality_keypair"]
generate_vless_keys = encryption["generate_vless_keys"]

LOOPBACK = "127.0.0.1"
UUID1 = "4a07b40a-4d43-4136-a19a-e45d2271641a"
COVER_SNI = "cover.xhttp.test"
SID = "10f897e26c4b9478"
REUSE = {
    "max-connections": "0",
    "max-concurrency": "16-32",
    "c-max-reuse-times": "0",
    "h-max-request-times": "600-900",
    "h-max-reusable-secs": "1800-3000",
}
OBFS = {
    "x-padding-obfs-mode": True,
    "x-padding-key": "pad",
    "x-padding-header": "X-Pad",
    "x-padding-placement": "cookie",
    "x-padding-method": "tokenish",
    "x-padding-bytes": "16-64",
    "session-placement": "header",
    "session-key": "X-Sid",
    "seq-placement": "query",
    "seq-key": "n",
    "uplink-data-placement": "header",
    "uplink-data-key": "X-Data",
    "uplink-chunk-size": "64-128",
}


def go_config(options):
    """Converts proxy-style XHTTP keys to the reference `xhttp.Config` field names."""
    return {"".join(part.capitalize() for part in key.split("-")): value
            for key, value in options.items()}


@contextmanager
def h3_relay(executable, backend, cert, key, options):
    """Runs the reference XHTTP handler over HTTP/3 and TLS HTTP/1.1/2 in front of `backend`."""
    spec = {"backend": f"{LOOPBACK}:{backend}", "cert": str(cert), "key": str(key),
            "config": go_config(options)}
    process = subprocess.Popen([str(executable), json.dumps(spec)], stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True)
    try:
        ready = json.loads(process.stdout.readline())
        assert ready.get("event") == "ready", ready
        requests = []

        def collect():
            for line in process.stdout:
                requests.append(json.loads(line))

        threading.Thread(target=collect, daemon=True).start()
        yield ready["udp"], ready["tcp"], requests
    finally:
        process.kill()
        process.wait()


def request_shapes(requests):
    """What a client chose to send, independent of padding, sessions and timing."""
    def length(value):
        return "unknown" if value < 0 else "zero" if value == 0 else "known"

    return sorted({(request["proto"], request["method"], request["path"].split("/")[1],
                    request["acceptEncoding"], length(request["contentLength"]))
                   for request in requests})


def cover_handler(cert_path, key_path):
    """A REALITY cover server that accepts the h2 ALPN XHTTP clients offer."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert_path), str(key_path))
    context.set_alpn_protocols(["h2", "http/1.1"])

    class Cover(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(5)
            try:
                with context.wrap_socket(self.request, server_side=True) as tls:
                    tls.recv(1)
            except OSError as error:
                if os.environ.get("XHTTP_LOG_LEVEL") == "debug":
                    print(f"cover: {error!r}", flush=True)

    return Cover


def small_roundtrip(mixed_port, host, dst_port, payload):
    with socks_tcp(mixed_port, host, dst_port) as sock:
        sock.sendall(payload)
        assert read(sock, len(payload)) == payload


def bulk_roundtrip(mixed_port, host, dst_port, size):
    payload = bytes((i * 29 + 11) % 251 for i in range(size))
    with socks_tcp(mixed_port, host, dst_port) as sock:
        sock.settimeout(30)
        error = []

        def writer():
            try:
                sock.sendall(payload)
            except Exception as exc:
                error.append(exc)

        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        received = bytearray()
        while len(received) < size:
            chunk = sock.recv(65536)
            assert chunk, f"short echo through {host}: {len(received)}/{size}"
            received.extend(chunk)
        thread.join(timeout=30)
        assert not error, error
        assert bytes(received) == payload, host


def proxy_fails(mixed_port, host, dst_port):
    try:
        with socks_tcp(mixed_port, host, dst_port, accepted=False) as sock:
            sock.settimeout(5)
            try:
                sock.sendall(b"must-fail")
                data = sock.recv(16)
            except OSError:
                return
            assert data != b"must-fail", f"{host} unexpectedly relayed data"
    except (OSError, AssertionError):
        return


def exercise_pair(client_bin, server_bin, *, label, ports, cert, key, reality_keys, enc_keys,
                  relay):
    (
        srv_ctl, srv_mixed, p_h2c, p_tls, p_reality, p_enc, p_obfs, p_one, p_bad, p_plain,
        cli_ctl, cli_mixed,
    ) = free_ports(12)
    with ExitStack() as relays:
        h3_udp, h3_tcp, h3_requests = relays.enter_context(
            h3_relay(relay, p_plain, cert, key, {"path": "/h3"}))
        h3o_udp, _, h3o_requests = relays.enter_context(
            h3_relay(relay, p_plain, cert, key, {"path": "/h3o", **OBFS}))
        run_pair(client_bin, server_bin, label=label, ports=ports, cert=cert, key=key,
                 reality_keys=reality_keys, enc_keys=enc_keys,
                 sockets=(srv_ctl, srv_mixed, p_h2c, p_tls, p_reality, p_enc, p_obfs, p_one, p_bad,
                          p_plain, cli_ctl, cli_mixed),
                 relay_ports=(h3_udp, h3_tcp, h3o_udp))
        return request_shapes(h3_requests + h3o_requests)


def run_pair(client_bin, server_bin, *, label, ports, cert, key, reality_keys, enc_keys, sockets,
             relay_ports):
    (
        srv_ctl, srv_mixed, p_h2c, p_tls, p_reality, p_enc, p_obfs, p_one, p_bad, p_plain,
        cli_ctl, cli_mixed,
    ) = sockets
    h3_udp, h3_tcp, h3o_udp = relay_ports
    users = [{"username": "alice", "uuid": UUID1}]
    private_key, public_key = reality_keys
    server = {
        "mixed-port": srv_mixed,
        "mode": "rule",
        "find-process-mode": "off",
        "log-level": os.environ.get("XHTTP_LOG_LEVEL", "warning"),
        "listeners": [
            {"name": "XH2C", "type": "vless", "listen": LOOPBACK, "allow-insecure": True, "port": p_h2c, "users": users,
             "xhttp-config": {"path": "/xh"}},
            {"name": "XTLS", "type": "vless", "listen": LOOPBACK, "port": p_tls, "users": users,
             "certificate": "server.pem", "private-key": "server.key",
             "xhttp-config": {"path": "/xt", "host": "localhost"}},
            {"name": "XREALITY", "type": "vless", "listen": LOOPBACK, "port": p_reality, "users": users,
             "reality-config": {
                 "dest": f"{LOOPBACK}:{ports['cover']}",
                 "private-key": private_key,
                 "short-id": [SID],
                 "server-names": [COVER_SNI],
             },
             "xhttp-config": {"path": "/xr"}},
            {"name": "XENC", "type": "vless", "listen": LOOPBACK, "port": p_enc, "users": users,
             "decryption": f"mlkem768x25519plus.native.600s.{enc_keys['x_priv']}",
             "xhttp-config": {"path": "/xe", "mode": "packet-up"}},
            {"name": "XOBFS", "type": "vless", "listen": LOOPBACK, "allow-insecure": True, "port": p_obfs, "users": users,
             "xhttp-config": {"path": "/xo", **OBFS}},
            {"name": "XONE", "type": "vless", "listen": LOOPBACK, "allow-insecure": True, "port": p_one, "users": users,
             "xhttp-config": {"path": "/x1", "mode": "stream-one"}},
            {"name": "XBAD", "type": "vless", "listen": LOOPBACK, "allow-insecure": True, "port": p_bad, "users": users,
             "xhttp-config": {"path": "/xb", "mode": "bogus"}},
            {"name": "XPLAIN", "type": "vless", "listen": LOOPBACK, "allow-insecure": True, "port": p_plain,
             "users": users},
        ],
        "rules": ["IN-USER,alice,DIRECT", f"DST-PORT,{ports['cover']},DIRECT", "MATCH,REJECT"],
    }

    def proxy(name, port, mode=None, **extra):
        options = dict(extra.pop("xhttp", {}))
        if mode:
            options["mode"] = mode
        return {"name": name, "type": "vless", "server": LOOPBACK, "port": port, "uuid": UUID1,
                "udp": True, "network": "xhttp", "xhttp-opts": options, **extra}

    tls = {"tls": True, "servername": "localhost"}
    real = {"tls": True, "servername": COVER_SNI, "client-fingerprint": "chrome",
            "reality-opts": {"public-key": public_key, "short-id": SID}}
    h1 = {"alpn": ["http/1.1"]}
    h3 = {"alpn": ["h3"], **tls}
    proxies = [
        proxy("h3-one", h3_udp, "stream-one", xhttp={"path": "/h3"}, **h3),
        proxy("h3-up", h3_udp, "stream-up", xhttp={"path": "/h3"}, **h3),
        proxy("h3-packet", h3_udp, xhttp={"path": "/h3"}, **h3),
        proxy("h3-obfs-packet", h3o_udp, "packet-up", xhttp={"path": "/h3o", **OBFS}, **h3),
        proxy("h3-reuse-up", h3_udp, "stream-up", xhttp={"path": "/h3", "reuse-settings": REUSE}, **h3),
        proxy("h3-split", h3_udp, "packet-up", xhttp={"path": "/h3", "download-settings": {}}, **h3),
        proxy("h3-split-h2", h3_udp, "stream-up",
              xhttp={"path": "/h3", "download-settings": {"port": h3_tcp, "alpn": ["h2"]}}, **h3),
        proxy("fx-h2-packet", h3_tcp, "packet-up", xhttp={"path": "/h3"}, **tls),
        proxy("fx-h1-up", h3_tcp, "stream-up", xhttp={"path": "/h3"}, **tls, **h1),
        proxy("h3-no-tls", h3_udp, "stream-one", xhttp={"path": "/h3"}, alpn=["h3"]),
        proxy("h3-reality", p_reality, xhttp={"path": "/xr"}, alpn=["h3"], **real),
        proxy("h2c-one", p_h2c, "stream-one", xhttp={"path": "/xh"}),
        proxy("h2c-up", p_h2c, "stream-up", xhttp={"path": "/xh"}),
        proxy("h2c-packet", p_h2c, xhttp={"path": "/xh"}),
        proxy("h1-packet", p_h2c, "packet-up", xhttp={"path": "/xh"}, **h1),
        proxy("h1-up", p_h2c, "stream-up", xhttp={"path": "/xh"}, **h1),
        proxy("tls-one", p_tls, "stream-one", xhttp={"path": "/xt"}, **tls),
        proxy("tls-up", p_tls, "stream-up", xhttp={"path": "/xt"}, **tls),
        proxy("tls-packet", p_tls, "packet-up", xhttp={"path": "/xt"}, **tls),
        proxy("tls-h1-packet", p_tls, "packet-up", xhttp={"path": "/xt"}, **tls, **h1),
        proxy("tls-split-h1", p_tls, "packet-up",
              xhttp={"path": "/xt", "download-settings": {"alpn": ["http/1.1"]}}, **tls),
        proxy("reality-auto", p_reality, xhttp={"path": "/xr"}, **real),
        proxy("reality-split", p_reality, xhttp={"path": "/xr", "download-settings": {}}, **real),
        proxy("enc-packet", p_enc, xhttp={"path": "/xe"},
              encryption=f"mlkem768x25519plus.native.0rtt.{enc_keys['x_pub']}"),
        proxy("obfs-packet", p_obfs, "packet-up", xhttp={"path": "/xo", **OBFS}),
        proxy("obfs-up", p_obfs, "stream-up", xhttp={"path": "/xo", **OBFS}),
        proxy("reuse-packet", p_h2c, "packet-up", xhttp={"path": "/xh", "reuse-settings": REUSE}),
        proxy("reuse-up", p_h2c, "stream-up", xhttp={"path": "/xh", "reuse-settings": REUSE}),
        proxy("split-packet", p_h2c, "packet-up", xhttp={"path": "/xh", "download-settings": {}}),
        proxy("split-reuse-up", p_h2c, "stream-up",
              xhttp={"path": "/xh", "reuse-settings": REUSE, "download-settings": {}}),
        proxy("one-only", p_one, "stream-one", xhttp={"path": "/x1"}),
        proxy("one-mismatch", p_one, "packet-up", xhttp={"path": "/x1"}),
        proxy("wrong-path", p_h2c, "stream-one", xhttp={"path": "/nope"}),
        proxy("wrong-host", p_tls, "stream-one", xhttp={"path": "/xt", "host": "other.test"}, **tls),
    ]
    names = [entry["name"] for entry in proxies]
    client = {
        "mixed-port": cli_mixed,
        "mode": "rule",
        "find-process-mode": "off",
        "log-level": os.environ.get("XHTTP_LOG_LEVEL", "warning"),
        "tls": {"custom-certifactes": [cert.read_text()]},
        "hosts": {f"{name}.test": LOOPBACK for name in names},
        "proxies": proxies,
        "rules": [f"DOMAIN,{name}.test,{name}" for name in names] + ["MATCH,REJECT"],
    }

    with tempfile.TemporaryDirectory(prefix="mahoro-vless-xhttp-") as tmp:
        srv_fb = Path(tmp, "srv-fallback.log")
        cli_fb = Path(tmp, "cli-fallback.log")
        with (
            daemon(server_bin, json.dumps(server), srv_ctl, srv_mixed,
                   {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()},
                   env={"RUST_ANYTHING_FALLBACK_LOG": str(srv_fb)}),
            daemon(client_bin, json.dumps(client), cli_ctl, cli_mixed, {},
                   env={"RUST_ANYTHING_FALLBACK_LOG": str(cli_fb)}),
        ):
            failing = ("one-mismatch", "wrong-path", "wrong-host", "h3-no-tls", "h3-reality")
            working = [name for name in names if name not in failing]
            only = os.environ.get("XHTTP_ONLY")
            if only:
                working = [name for name in working if name in only.split(",")]
            for name in working:
                host = f"{name}.test"
                try:
                    small_roundtrip(cli_mixed, host, ports["plain"], f"hello-{name}".encode())
                    plain_roundtrip(cli_mixed, host, ports["plain"])
                    xudp_roundtrip(cli_mixed, host, ports["udp"], f"udp-{name}".encode())
                except Exception as error:
                    raise AssertionError(f"{label}: {name} failed: {error!r}") from error
            for name in ("h2c-packet", "tls-up", "reality-split", "reuse-packet", "split-reuse-up",
                         "h3-packet", "h3-up", "h3-split-h2"):
                bulk_roundtrip(cli_mixed, f"{name}.test", ports["plain"], 3 * 1024 * 1024 + 7)
            tls_roundtrip(cli_mixed, "tls-one.test", ports["tls13"], ports["inner_ca"],
                          ssl.TLSVersion.TLSv1_3, 262144)
            for _ in range(5):
                small_roundtrip(cli_mixed, "reuse-up.test", ports["plain"], b"reused-connection")
            for name in failing:
                proxy_fails(cli_mixed, f"{name}.test", ports["plain"])
            try:
                with socket.create_connection((LOOPBACK, p_bad), timeout=0.5):
                    raise AssertionError("listener with an unsupported XHTTP mode was bound")
            except OSError:
                pass
        check_fallback_empty(srv_fb, f"{label} server ({server_bin})")
        check_fallback_empty(cli_fb, f"{label} client ({client_bin})")
    print(f"PASS {label}", flush=True)


VALID_PUBLIC_KEY = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
VALIDATION = [
    ("auto", {}, True, ""),
    ("bogus-mode", {"xhttp-opts": {"mode": "bogus"}}, False,
     "xhttp mode bogus is not implemented yet"),
    ("zero-post-bytes", {"xhttp-opts": {"sc-max-each-post-bytes": "0"}}, False,
     "sc-max-each-post-bytes"),
    ("bad-interval", {"xhttp-opts": {"sc-min-posts-interval-ms": "x"}}, False,
     "invalid sc-min-posts-interval-ms: strconv.Atoi: parsing"),
    ("small-session", {"xhttp-opts": {"session-table": "hex", "session-length": "1-3"}}, False,
     "session-table or session-length is too small"),
    ("one-with-download", {"xhttp-opts": {"mode": "stream-one", "download-settings": {}}}, False,
     "cannot be used with download-settings"),
    ("download-reality-no-tls",
     {"xhttp-opts": {"download-settings": {"reality-opts": {"public-key": VALID_PUBLIC_KEY}}}}, False,
     "xhttp download-settings: REALITY requires TLS"),
    ("download-conflict",
     {"tls": True, "xhttp-opts": {"download-settings": {
         "reality-opts": {"public-key": VALID_PUBLIC_KEY}, "jls-opts": {"username": "u", "password": "p"}}}}, False,
     "xhttp download-settings security modes are mutually exclusive: JLS, REALITY"),
    ("bad-reuse", {"xhttp-opts": {"reuse-settings": {"max-concurrency": "a-b"}}}, False,
     "strconv.Atoi: parsing"),
    ("reuse-both-limits", {"xhttp-opts": {"reuse-settings": {
        "max-concurrency": "1", "max-connections": "1"}}}, True, ""),
    ("h3-split-tls", {"tls": True, "xhttp-opts": {"download-settings": {"alpn": ["h2"]}}}, True, ""),
    ("h3", {"tls": True, "alpn": ["h3"]}, True, ""),
    ("h3-no-tls", {"alpn": ["h3"]}, True, ""),
    ("h3-reality", {"tls": True, "alpn": ["h3"], "reality-opts": {"public-key": VALID_PUBLIC_KEY}},
     True, ""),
    ("download-h3", {"tls": True, "xhttp-opts": {"download-settings": {"alpn": ["h3"]}}}, True, ""),
]


def error_message(output):
    for line in output.splitlines():
        if "level=error" in line and 'msg="' in line:
            return line.split('msg="', 1)[1].rsplit('"', 1)[0]
    return output.strip().splitlines()[-1] if output.strip() else ""


def exercise_config_validation(binaries, original):
    messages = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-xhttp-cfg-") as tmp:
        for name, extra, expect_ok, expected in VALIDATION:
            config = {
                "mixed-port": 0,
                "mode": "rule",
                "proxies": [{"name": "p", "type": "vless", "server": "127.0.0.1", "port": 443,
                             "uuid": UUID1, "network": "xhttp", **extra}],
                "rules": ["MATCH,p"],
            }
            path = Path(tmp, f"{name}.yaml")
            path.write_text(json.dumps(config))
            for binary in binaries:
                fallback = Path(tmp, f"{name}-{binary.name}.fb")
                env = {**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
                result = subprocess.run([str(binary), "-d", tmp, "-f", str(path), "-t"],
                                        capture_output=True, text=True, env=env)
                output = result.stdout + result.stderr
                assert (result.returncode == 0) == expect_ok, (binary, name, output)
                assert expected in output, (binary, name, expected, output)
                if not expect_ok:
                    error = error_message(output)
                    if binary == original:
                        messages[name] = error
                    else:
                        assert error == messages[name], (binary, name, messages[name], error)
                check_fallback_empty(fallback, f"-t {name} ({binary})")
        listener = {
            "mixed-port": 0,
            "listeners": [{"name": "bad", "type": "vless", "listen": "127.0.0.1", "port": 12345,
                           "users": [{"username": "a", "uuid": UUID1}],
                           "xhttp-config": {"mode": "bogus"}}],
        }
        path = Path(tmp, "listener.yaml")
        path.write_text(json.dumps(listener))
        for binary in binaries:
            fallback = Path(tmp, f"listener-{binary.name}.fb")
            env = {**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
            result = subprocess.run([str(binary), "-d", tmp, "-f", str(path), "-t"],
                                    capture_output=True, text=True, env=env)
            assert result.returncode == 0, (binary, result.stdout, result.stderr)
            check_fallback_empty(fallback, f"-t listener ({binary})")
    print(f"PASS config validation ({len(VALIDATION) + 1}x{len(binaries)})", flush=True)
    return messages


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original", required=True, help="Pinned reference mihomo binary")
    parser.add_argument("--directions", default="ref-ref,bin-ref,ref-bin,bin-bin",
                        help="Comma-separated subset of ref-ref, bin-ref, ref-bin, bin-bin")
    parser.add_argument("--skip-validation", action="store_true")
    parser.add_argument("binaries", nargs="+", help="Mahoro / Front Door binaries to test")
    args = parser.parse_args()

    original = Path(args.original).resolve()
    targets = [Path(binary).resolve() for binary in args.binaries]
    directions = set(args.directions.split(","))
    if not args.skip_validation:
        exercise_config_validation([original, *targets], original)

    reality_keys = generate_reality_keypair(original)
    enc_keys = generate_vless_keys(original)
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-xhttp-fixtures-") as tmp:
        tmp = Path(tmp)
        relay = tmp / "xhttp-h3-relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", str(relay),
                        str(CASES.parent / "fixtures" / "xhttp-h3-relay.go")],
                       cwd=REFERENCE, check=True, timeout=600)
        cert, key, _ = make_cert(tmp, "outer")
        inner_cert, inner_key, _ = make_cert(tmp, "inner")
        cover_cert, cover_key = make_sni_cert(tmp, "cover", COVER_SNI)
        with ExitStack() as stack:
            ports = {
                "plain": stack.enter_context(serving(ThreadedTCPServer((LOOPBACK, 0), PlainEcho))),
                "tls13": stack.enter_context(serving(ThreadedTCPServer(
                    (LOOPBACK, 0),
                    tls_echo_handler(inner_cert, inner_key, ssl.TLSVersion.TLSv1_3)))),
                "udp": stack.enter_context(serving(ThreadedUDPServer((LOOPBACK, 0), socks["Echo"]))),
                "cover": stack.enter_context(serving(ThreadedTCPServer(
                    (LOOPBACK, 0), cover_handler(cover_cert, cover_key)))),
                "inner_ca": inner_cert,
            }
            pairs = []
            if "ref-ref" in directions:
                pairs.append(("mihomo(ref)->mihomo(ref)", original, original))
            for binary in targets:
                name = bin_label(binary, original)
                if "bin-ref" in directions:
                    pairs.append((f"{name}->mihomo(ref)", binary, original))
                if "ref-bin" in directions:
                    pairs.append((f"mihomo(ref)->{name}", original, binary))
                if "bin-bin" in directions:
                    pairs.append((f"{name}->{name}", binary, binary))
            shapes = {}
            for label, client, server in pairs:
                shape = exercise_pair(client, server, label=label, ports=ports, cert=cert, key=key,
                                      reality_keys=reality_keys, enc_keys=enc_keys, relay=relay)
                shapes.setdefault(client, []).append((label, shape))
            reference_shapes = shapes.get(original, [])
            if not os.environ.get("XHTTP_ONLY") and reference_shapes:
                expected = reference_shapes[0][1]
                for client, runs in shapes.items():
                    for label, shape in runs:
                        assert shape == expected, (label, shape, expected)
                print(f"PASS request shapes ({len(expected)} kinds across "
                      f"{sum(len(runs) for runs in shapes.values())} pairs)", flush=True)


if __name__ == "__main__":
    main()
