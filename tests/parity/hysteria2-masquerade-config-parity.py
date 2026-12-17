#!/usr/bin/env python3
"""Compare deferred Hysteria 2 masquerade errors, port release and HTTP/3 recovery."""

import argparse
import base64
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
hy = runpy.run_path(str(CASES / "hysteria2-outbound-parity.py"))
daemon, free_ports, request, local = (hy[key] for key in ("daemon", "free_ports", "request", "LOOPBACK"))
ERROR = "Listener Mask listen err: "
INVALID = (
    "relative", "://", "1a:b", "FTP://localhost", "http://bad host", "http://[::1",
    "http://[bad]", "http://[127.0.0.1]", "https://abc[::1]", "http://localhost:wrong",
    "http://[::1]:wrong", "http://localhost:bad#unused", "http://bad name@localhost",
    "http://local%41", "http://localhost/a%zz", "file:///tmp/bad%2", "https://localhost/#%zz",
    "https://localhost/a\nb", "http://localhost/%", "file:///%ff/%!",
)


def error_since(log, offset):
    until = time.monotonic() + 3
    while True:
        for line in log.read_bytes()[offset:].decode().splitlines():
            if ERROR not in line:
                continue
            if ' msg="' in line:
                line = json.loads(line.split(" msg=", 1)[1])
            return line.split(ERROR, 1)[1]
        if time.monotonic() >= until:
            raise AssertionError(log.read_text())
        time.sleep(0.01)


def exercise(binary, probe, cert, key):
    ctl, mixed, port = free_ports(3)
    listener = {"type": "hysteria2", "name": "Mask", "listen": local, "port": port,
                "users": {"fixture": "local"}, "certificate": cert.read_text(), "private-key": key.read_text()}
    base = {"mixed-port": mixed, "mode": "rule", "rules": ["MATCH,REJECT"], "log-level": "warning"}
    errors = []
    with tempfile.TemporaryDirectory(prefix="mahoro-hy2-mask-") as directory:
        root = Path(directory, "site ü")
        root.mkdir()
        (root / "page.txt").write_text("recovered")
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}

        def config(mask, **extras):
            return json.dumps(base | {"listeners": [listener | {"masquerade": mask} | extras]})

        def check(raw):
            outcome = subprocess.run([binary, "-t", "-d", directory, "-f", "-"], capture_output=True,
                                     input=raw, text=True, env={**os.environ, **env}, timeout=8)
            assert outcome.returncode == 0, outcome

        def replace(raw):
            check(raw)
            status, _, data = request(ctl, "PUT", "/configs", {"payload": raw})
            assert status == 204, (binary, status, data)

        def released():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.bind((local, port))

        def live(mask, status, body=None):
            replace(config(mask))
            cases = [{"method": "GET", "path": "/page.txt", "authority": "localhost"},
                     {"method": "POST", "path": "/auth", "authority": "hysteria",
                      "headers": {"hysteria-auth": "local"}}]
            output = subprocess.check_output([probe, "hysteria2-http", f"{local}:{port}", "plain", cert],
                                             input=json.dumps(cases), text=True, timeout=7)
            page, auth = [json.loads(line) for line in output.splitlines()]
            assert (page["status"], auth["status"]) == (status, 233), (binary, mask, page, auth)
            if body is not None:
                assert base64.b64decode(page["body"] or "") == body, (binary, mask, page)

        initial = config("bad://address")
        check(initial)
        with daemon(binary, initial, ctl, mixed, env=env) as home:
            log = home / "process.log"
            first = error_since(log, 0)
            assert first == "unknown masquerade URL scheme: bad", first
            released()
            live(root.as_uri(), 200, b"recovered")
            for raw in [*(config(value) for value in INVALID), config("bad://address", obfs="unknown"),
                        config("bad://address", obfs="unknown", **{"obfs-password": "test"})]:
                offset = log.stat().st_size
                replace(raw)
                errors.append(error_since(log, offset))
                released()
            assert errors[-2:] == ["missing obfs password", "unknown obfs type: unknown"]
            live("file:///no-such-hy2-root/%FF", 404)
            live("http://", 502, b"")
            live("https:///missing", 502, b"")
            live("http://127.0.0.1:99999", 502, b"")
            live("http://127.0.0.1:1/abc?raw=%zz", 502, b"")
            live(root.as_uri(), 200, b"recovered")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(errors)} rejected listener starts, startup and seven live HTTP/3 reloads", flush=True)
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--peer")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-hy2-mask-files-") as directory:
        cert, key = hy["certificate"](directory)
        if args.peer:
            peer = Path(args.peer).resolve(strict=True)
        else:
            peer = Path(directory, "probe")
            subprocess.run(["go", "build", "-mod=readonly", "-o", peer, CASES.parent / "fixtures/hysteria-udp-peer.go"],
                           cwd=CASES.parents[1] / "reference/mihomo", check=True)
        expected = exercise(str(Path(args.original).resolve(strict=True)), peer, cert, key)
        for path in filter(None, (args.build, args.front_door)):
            actual = exercise(str(Path(path).resolve(strict=True)), peer, cert, key)
            for want, got in zip(expected, actual, strict=True):
                assert want == got, (path, want, got)


if __name__ == "__main__":
    main()
