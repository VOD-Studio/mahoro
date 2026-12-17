#!/usr/bin/env python3
"""Compare TLSMirror trust-root changes on ordinary loopback traffic."""

import argparse
import base64
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
mirror = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
local = runpy.run_path(str(CASES / "jls-listener-reload-parity.py"))
LOOPBACK, UUID, KEY, daemon, free_ports, request, serving = (
    mirror[name] for name in ("LOOPBACK", "UUID", "KEY", "daemon", "free_ports", "request", "serving")
)
reload = local["reload"]
tunnel = mirror["mux"]["grpc"]["tunnel"]
exchange = local["exchange"]
failed_tunnel = mirror["vmess"]["brutal"]["failed_tunnel"]


def cover(stack, peer):
    process = subprocess.Popen([peer, "cover", "ca"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    stack.callback(process.wait, 5)
    stack.callback(process.stdin.close)
    stack.callback(process.stdout.close)
    address = process.stdout.readline().decode().strip()
    root = base64.b64decode(process.stdout.readline()).decode()
    return address, root


def verify(binary, original, target, peer):
    ctl, mixed, relay_ctl, relay_mixed, port = free_ports(5)
    with tempfile.TemporaryDirectory(prefix="mahoro-tlsmirror-trust-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        cover_address, certificate_pem = cover(stack, peer)
        relay = {
            "mixed-port": relay_mixed, "log-level": "warning", "mode": "rule",
            "listeners": [{"name": "Mirror", "listen": LOOPBACK, "port": port,
                           "type": "vmess", "users": [{"username": "inside", "uuid": UUID}],
                           "tlsmirror-config": {"primary-key": KEY, "proxy": "DIRECT",
                                                "dest": cover_address}}],
            "rules": [f"DST-PORT,{target},DIRECT", "MATCH,REJECT"],
        }
        plain = mirror["node"]("Plain", port)
        browser = plain | {"name": "Browser", "client-fingerprint": "chrome"}
        client = {
            "mixed-port": mixed, "log-level": "warning", "mode": "rule",
            "proxies": [plain, browser],
            "proxy-groups": [{"name": "Route", "type": "select", "proxies": ["Plain", "Browser"]}],
            "rules": ["MATCH,Route"], "tls": {"custom-certifactes": [certificate_pem]},
        }
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(original, json.dumps(relay), relay_ctl, relay_mixed, env=env))
        stack.enter_context(daemon(binary, json.dumps(client), ctl, mixed, env=env))
        reload(relay_ctl, relay)
        reload(ctl, client)

        def select(name):
            status, _, result = request(ctl, "PUT", "/proxies/Route", {"name": name})
            assert status == 204, result

        with tunnel(mixed, target, b"trusted cover before reload") as established:
            select("Browser")
            with tunnel(mixed, target, b"browser trusts configured root"):
                pass

            reload(ctl, client | {"tls": {"custom-certifactes": []}})
            exchange(established, b"established flow after trust root removal")
            for name in ("Plain", "Browser"):
                select(name)
                failed_tunnel(mixed, target)

            reload(ctl, client)
            for name in ("Plain", "Browser"):
                select(name)
                with tunnel(mixed, target, b"trust root restored on reload"):
                    pass
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{Path(binary).name}: both TLS clients used the custom root and followed its reload",
          flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with tempfile.TemporaryDirectory(prefix="mahoro-tlsmirror-trust-peer-") as directory:
        peer = str(Path(directory, "peer"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                        str(CASES.parent / "fixtures/tlsmirror-stream-probe.go")],
                       cwd=CASES.parents[1] / "reference/mihomo", check=True)
        with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), mirror["vmess"]["framing"]["TcpEcho"])) as target:
            for binary in (original, args.build, args.front_door):
                if binary:
                    verify(str(Path(binary).resolve()), original, target, peer)


if __name__ == "__main__":
    main()
