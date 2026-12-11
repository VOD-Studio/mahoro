#!/usr/bin/env python3
"""Compare encrypted ClientHello and forwarding on named HTTP, SOCKS, or Mixed listeners."""

import argparse
from contextlib import ExitStack
import http.server
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


ech = runpy.run_path(str(Path(__file__).with_name("controller-ech-parity.py")))
controller = ech["controller"]
ROOT, LOOPBACK = ech["ROOT"], ech["LOOPBACK"]
CREDENTIALS = "named:password"
BODY = b"named listener forwarded over ECH\n"


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        assert self.path == "/inside"
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *_):
        pass


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(self.rfile.read(len(BODY)))


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        payload, udp = self.request
        udp.sendto(payload, self.client_address)


def request(probe, port, origin, roots, config="", *, auth=CREDENTIALS, client=None, socks=False, udp=False):
    args = [
        probe, "-port", str(port), "-name", ech["INNER"], "-ca", roots,
        "-proxy-auth", auth,
    ]
    if socks:
        args.extend(("-socks-target", str(origin)))
        if udp:
            args.append("-socks-udp")
    else:
        args.extend(("-proxy-target", f"http://{LOOPBACK}:{origin}/inside"))
    if config:
        args.extend(("-ech", config))
    if client:
        args.extend(("-client", client[0], "-key", client[1]))
    return json.loads(subprocess.check_output(args, timeout=5))


def exercise(binary, probe, origin, udp_port, configs, identities, roots, clients, env, kind):
    first_config, first_key = configs[0]
    second_config, second_key = configs[1]
    (cert, key), (new_cert, new_key) = identities
    ca, client, foreign = clients
    before, after = ech["fingerprint"](cert), ech["fingerprint"](new_cert)
    ctl, mixed, inline, rotating, mutual = controller["free_ports"](5)
    template = {
        "type": kind, "listen": LOOPBACK, "certificate": "server.pem", "private-key": "server.key",
        "users": [{"username": "named", "password": "password"}],
    }
    listeners = [
        template | {"name": "Inline", "port": inline, "ech-key": first_key,
                    "certificate": cert.read_text(), "private-key": key.read_text()},
        template | {"name": "Rotating", "port": rotating, "ech-key": "ech.pem"},
        template | {"name": "Mutual", "port": mutual, "ech-key": first_key,
                    "client-auth-type": "require-and-verify", "client-auth-cert": "client-ca.pem"},
    ]
    config = f"""mixed-port: {mixed}
log-level: warning
find-process-mode: off
mode: rule
rules: ["MATCH,DIRECT"]
listeners: {json.dumps(listeners)}
"""
    fixtures = {
        "server.pem": cert.read_bytes(),
        "server.key": key.read_bytes(),
        "client-ca.pem": ca.read_bytes(),
        "ech.pem": ech["join_keys"](first_key, second_key).encode(),
    }
    reject = {"rejected": True, "retry_bytes": 0}
    socks = kind == "socks"

    def check(port, config=first_config, *, udp=False, **kwargs):
        target = udp_port if udp else origin
        return request(probe, port, target, roots, config, socks=socks, udp=udp, **kwargs)

    def success(cert_hash=before, *, accepted=True):
        result = {"ech": accepted, "cert": cert_hash, "alpn": "", "body": BODY.decode()}
        if socks:
            return result | {"status": "ok"}
        return result | {"status": 200, "protocol": "HTTP/1.1"}

    required = "auth-required" if socks else 407
    denied = "auth-rejected" if socks else 403

    with controller["daemon"](str(binary), config, ctl, mixed, fixtures, env=env) as home:
        ech["await_reply"](lambda: check(inline), success())
        assert check(inline, "") == success(accepted=False)
        assert check(inline, second_config) == reject
        assert check(inline, auth="")["status"] == required
        assert check(inline, auth="named:incorrect")["status"] == denied
        if socks:
            assert check(inline, udp=True) == success()

        assert check(mutual, client=client) == success()
        assert check(mutual, "", client=client) == success(accepted=False)
        assert check(mutual, client=client, auth="")["status"] == required
        assert "tls_error" in check(mutual)
        assert "tls_error" in check(mutual, client=foreign)
        if socks:
            assert check(mutual, client=client, udp=True) == success()

        assert check(rotating) == success()
        assert check(rotating, second_config) == success()

        replace = ech["install_atomically"]
        replace(home / "ech.pem", b"invalid ECH keys")
        replace(home / "server.pem", new_cert.read_bytes())
        replace(home / "server.key", new_key.read_bytes())
        ech["await_reply"](lambda: check(rotating), success(after))
        assert check(rotating, second_config) == success(after)

        replace(home / "server.key", key.read_bytes())
        replace(home / "ech.pem", second_key.encode())
        ech["await_reply"](lambda: check(rotating), reject)
        assert check(rotating, second_config) == success(after)
        if socks:
            assert check(rotating, second_config, udp=True) == success(after)
    print(f"{binary}: named {kind} ECH, forwarding, authentication, mTLS, and rotation passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--kind", choices=("http", "mixed", "socks"), default="http")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="mahoro-named-http-ech-") as directory:
        root = Path(directory)
        probe = root / "ech-probe"
        subprocess.run(
            ["go", "build", "-o", probe, ROOT / "rust/app-cases/fixtures/controller-ech-probe.go"],
            check=True,
        )
        configs = [ech["ech_key"](binary.resolve()) for binary in (args.original, args.build)]
        identities = [ech["certificate"](root, name) for name in ("initial", "rotated")]
        roots = root / "roots.pem"
        roots.write_bytes(b"".join(cert.read_bytes() for cert, _ in identities))
        clients = ech["mtls"]["credentials"](root)
        binaries = [args.original, args.build]
        if args.front_door:
            binaries.append(args.front_door)
        server = (socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)
                  if args.kind == "socks" else http.server.ThreadingHTTPServer((LOOPBACK, 0), Origin))
        server.daemon_threads = True
        with ExitStack() as stack:
            origin = stack.enter_context(controller["serving"](server))
            udp = (stack.enter_context(controller["serving"](socketserver.UDPServer((LOOPBACK, 0), UdpEcho)))
                   if args.kind == "socks" else None)
            for binary in binaries:
                fallback = root / "fallback.jsonl"
                env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
                exercise(binary.resolve(), probe, origin, udp, configs, identities, roots, clients, env, args.kind)
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
