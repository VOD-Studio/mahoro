#!/usr/bin/env python3
"""Compare controller core updates against a loopback release source on Linux x86-64."""

import argparse
import gzip
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "reference/mihomo"
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
sighup = runpy.run_path(str(Path(__file__).with_name("controller-sighup-parity.py")))
LOOPBACK = controller["LOOPBACK"]
BEARER = controller["BEARER"]
request = controller["request"]
LIMIT = 32 * 1024 * 1024
STABLE = "/releases/latest/download"
ALPHA = "/releases/download/Prerelease-Alpha"
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]


class Releases(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append(self.path)
        if self.path in (f"{STABLE}/version.txt", f"{ALPHA}/version.txt"):
            status, body = 200, f"{VERSION}\n".encode()
        elif self.path in self.server.assets:
            status, body = self.server.assets[self.path]
        else:
            status, body = 404, b"not found"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def verify(binary, server, home, asset_base, *, env=None):
    home.mkdir()
    executable = home / "kernel"
    payload = home / "payload"
    shutil.copy2(binary, executable)
    shutil.copy2(binary, payload)
    subprocess.run(["strip", "--strip-all", str(payload)], check=True)
    with payload.open("ab") as stream:
        stream.write(b"\nupgrade parity fixture\n")
    saved = digest(executable)
    payload_digest = digest(payload)
    assert payload_digest != saved
    archive = io.BytesIO()
    with gzip.GzipFile(filename=asset_base, fileobj=archive, mode="wb") as stream, payload.open("rb") as source:
        shutil.copyfileobj(source, stream)
    package = archive.getvalue()
    assert len(package) < LIMIT
    package_name = f"{asset_base}-{VERSION}.gz"
    stable_version = f"{STABLE}/version.txt"
    alpha_version = f"{ALPHA}/version.txt"
    stable_asset, alpha_asset = f"{STABLE}/{package_name}", f"{ALPHA}/{package_name}"
    server.assets = {stable_asset: (200, package), alpha_asset: (200, b"broken archive")}
    server.requests = []

    port, mixed = controller["free_ports"](2)
    config = f"mixed-port: {mixed}\nmode: rule\nlog-level: warning\n"
    with controller["daemon"](str(executable), config, port, mixed, home=home, env=env):
        assert request(port, "POST", "/upgrade", auth=None)[::2] == (401, {"message": "Unauthorized"})
        assert request(port, "GET", "/upgrade")[0] == 405
        assert not server.requests

        error = {"message": f"update error: already using latest version {VERSION}"}
        assert request(port, "POST", "/upgrade?force=false&force=true")[::2] == (500, error)
        assert request(port, "POST", "/upgrade/?channel=ALPHA&force=True")[::2] == (500, error)
        assert server.requests == [stable_version, alpha_version]

        status, _, body = request(port, "POST", "/upgrade/?channel=ALPHA&force=true")
        assert status == 500 and body["message"].startswith("unpacking:"), (status, body)
        assert server.requests[-2:] == [alpha_version, alpha_asset]

        server.assets[alpha_asset] = (200, bytes(LIMIT))
        status, _, body = request(port, "POST", "/upgrade?channel=alpha&force=true")
        assert status == 500 and body["message"].endswith(f"more than {LIMIT} bytes"), (status, body)
        assert not (home / "meta-backup").exists()
        assert digest(executable) == saved
        assert sighup["check_mode"](sighup["tcp"](port), "rule", BEARER)

        config_path = home / "config.yaml"
        config_path.write_text(config.replace("mode: rule", "mode: global"))
        with controller["websocket"](port, "/traffic", auth=BEARER) as receive:
            assert {"up", "down"} <= receive().keys()
            assert request(port, "POST", "/upgrade?channel=release&force=true")[::2] == (200, {"status": "ok"})
            sighup["await_result"](lambda: sighup["check_mode"](sighup["tcp"](port), "global", BEARER))
        assert server.requests[-2:] == [stable_version, stable_asset]
        assert digest(executable) == payload_digest
        assert (executable.stat().st_mode & 0o777) == (binary.stat().st_mode & 0o777)
        assert digest(home / "meta-backup" / executable.name) == saved
        assert not (home / "meta-update").exists(), home
    print(f"{binary.name}: controller upgrade, forced install, backup and restart passed", flush=True)


def build_reference(temp, release_root):
    source = REFERENCE / "component/updater/update_core.go"
    patched = temp / "update_core.go"
    original_root = "https://github.com/MetaCubeX/mihomo/releases/"
    text = source.read_text()
    assert text.count(original_root) == 4
    patched.write_text(text.replace(original_root, release_root))
    overlay = temp / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(patched)}}))
    binary = temp / "reference-mihomo"
    subprocess.run([
        "go", "build", "-overlay", str(overlay), "-tags", "with_gvisor",
        "-ldflags", f"-X github.com/metacubex/mihomo/constant.Version={VERSION}",
        "-o", str(binary), ".",
    ], cwd=REFERENCE, check=True, env={**os.environ, "GOAMD64": "v1"})
    return binary


def build_rust(target, release_root, front_door):
    if front_door:
        args, name = ["--manifest-path", "rust/app/Cargo.toml"], "mihomo"
    else:
        args, name = ["-p", "mahoro-cli"], "mahoro"
    subprocess.run(
        ["cargo", "build", "--target-dir", str(target), *args],
        cwd=ROOT, check=True, env={**os.environ, "MAHORO_UPDATE_RELEASE_ROOT": release_root},
    )
    return target / "debug" / name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, help="Cargo target directory for the fixture builds")
    parser.add_argument("--front-door", action="store_true", help="also verify the Rust migration Front Door")
    args = parser.parse_args()
    assert platform.system() == "Linux" and platform.machine() == "x86_64"
    with tempfile.TemporaryDirectory(prefix="mahoro-core-upgrade-") as directory, \
         http.server.ThreadingHTTPServer((LOOPBACK, 0), Releases) as server, \
         controller["serving"](server) as port:
        temp = Path(directory)
        target = args.target_dir.resolve() if args.target_dir else temp / "cargo"
        release_root = f"http://{LOOPBACK}:{port}/releases/"
        original = build_reference(temp, release_root)
        verify(original, server, temp / "original", "mihomo-linux-amd64-v1")
        native = build_rust(target, release_root, False)
        verify(native, server, temp / "native", "mahoro-linux-amd64-v1")
        if args.front_door:
            front_door = build_rust(target, release_root, True)
            fallback = temp / "fallback.log"
            verify(
                front_door, server, temp / "front-door", "mahoro-linux-amd64-v1",
                env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
            )
            assert not fallback.read_bytes()


if __name__ == "__main__":
    main()
