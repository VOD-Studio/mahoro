#!/usr/bin/env python3
"""Compare controller core updates against an isolated loopback release source."""

import argparse
from contextlib import contextmanager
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
import zipfile


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = (ROOT / "reference/mihomo").resolve()
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
sighup = runpy.run_path(str(Path(__file__).with_name("controller-sighup-parity.py")))
LOOPBACK = controller["LOOPBACK"]
BEARER = controller["BEARER"]
request = controller["request"]
LIMIT = 32 * 1024 * 1024
STABLE = "/releases/latest/download"
ALPHA = "/releases/download/Prerelease-Alpha"
VERSION = "v" + tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]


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
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # A declared oversize package can be rejected at the headers.
            if len(body) != LIMIT:
                raise
            print("oversize package: client stopped the transfer early", flush=True)

    def log_message(self, *_):
        pass


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


@contextmanager
def upgrade_daemon(executable, config, port, mixed, home, env, wine):
    prefix = (wine,) if wine else ()
    native_path = wine_path if wine else os.fspath
    try:
        with controller["daemon"](
            str(executable), config, port, mixed, home=home, env=env,
            prefix=prefix, native_path=native_path,
        ):
            yield
    finally:
        if executable.suffix == ".exe":
            subprocess.run(
                [*prefix, "taskkill", "/F", "/IM", executable.name],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
            )


def wine_path(path):
    return "Z:" + str(Path(path).resolve()).replace("/", "\\")


def verify_macho(path):
    subprocess.run(["/usr/bin/codesign", "--verify", path], check=True)
    subprocess.run([path, "-v"], check=True, timeout=15)


def verify(binary, server, home, asset_base, *, env=None, wine=None):
    windows = binary.suffix == ".exe"
    darwin = platform.system() == "Darwin"
    home.mkdir()
    executable = home / (f"{home.parent.name}-{home.name}.exe" if windows else "kernel")
    payload = home / "payload"
    shutil.copy2(binary, executable)
    shutil.copy2(binary, payload)
    if darwin:
        # Appending the usual marker invalidates a Mach-O signature. Give
        # the payload a distinct identifier and verify its signature instead.
        subprocess.run([
            "/usr/bin/codesign", "--force", "--sign", "-", "--identifier",
            "org.mahoro.upgrade-fixture", payload,
        ], check=True)
        verify_macho(executable)
        verify_macho(payload)
    else:
        if not windows:
            subprocess.run(["strip", "--strip-all", str(payload)], check=True)
        with payload.open("ab") as stream:
            stream.write(b"\nupgrade parity fixture\n")
    saved = digest(executable)
    payload_digest = digest(payload)
    assert payload_digest != saved
    package_name = f"{asset_base}-{VERSION}.{'zip' if windows else 'gz'}"
    if asset_base.startswith("mahoro-"):
        # Serve the exact archive layout used by the release workflow.
        pack = runpy.run_path(str(ROOT / "scripts/package-release.py"))["package"]
        asset = asset_base.removeprefix("mahoro-").replace("-amd64-v1", "-amd64")
        archive = pack(payload, asset, VERSION, home / "dist")
        assert archive.name == package_name, (archive.name, package_name)
        package = archive.read_bytes()
    else:
        data = io.BytesIO()
        if windows:
            with zipfile.ZipFile(data, mode="w", compression=zipfile.ZIP_DEFLATED) as stream:
                stream.write(payload, f"{asset_base}.exe")
        else:
            with gzip.GzipFile(filename=asset_base, fileobj=data, mode="wb") as stream, payload.open("rb") as source:
                shutil.copyfileobj(source, stream)
        package = data.getvalue()
    assert len(package) < LIMIT, (asset_base, len(package), LIMIT)
    stable_version = f"{STABLE}/version.txt"
    alpha_version = f"{ALPHA}/version.txt"
    stable_asset, alpha_asset = f"{STABLE}/{package_name}", f"{ALPHA}/{package_name}"
    server.assets = {stable_asset: (200, package), alpha_asset: (200, b"broken archive")}
    server.requests = []

    port, mixed = controller["free_ports"](2)
    config = (
        f"mixed-port: {mixed}\nmode: rule\nlog-level: warning\n"
        "rules:\n  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n  - MATCH,REJECT\n"
    )

    def upgrade(path, **kwargs):
        return request(port, "POST", path, timeout=15 if windows or darwin else 5, **kwargs)

    with upgrade_daemon(executable, config, port, mixed, home, env, wine):
        assert upgrade("/upgrade", auth=None)[::2] == (401, {"message": "Unauthorized"})
        assert request(port, "GET", "/upgrade")[0] == 405
        assert not server.requests

        error = {"message": f"update error: already using latest version {VERSION}"}
        response = upgrade("/upgrade?force=false&force=true")[::2]
        assert response == (500, error), (response, server.requests)
        assert upgrade("/upgrade/?channel=ALPHA&force=True")[::2] == (500, error)
        assert server.requests == [stable_version, alpha_version]

        status, _, body = upgrade("/upgrade/?channel=ALPHA&force=true")
        assert status == 500 and body["message"].startswith("unpacking:"), (status, body)
        assert server.requests[-2:] == [alpha_version, alpha_asset]

        server.assets[alpha_asset] = (200, bytes(LIMIT))
        status, _, body = upgrade("/upgrade?channel=alpha&force=true")
        assert status == 500 and body["message"].endswith(f"more than {LIMIT} bytes"), (status, body)
        assert not (home / "meta-backup").exists()
        assert digest(executable) == saved
        assert sighup["check_mode"](sighup["tcp"](port), "rule", BEARER)

        config_path = home / "config.yaml"
        config_path.write_text(config.replace("mode: rule", "mode: global"))
        with controller["websocket"](port, "/traffic", auth=BEARER) as receive:
            assert {"up", "down"} <= receive().keys()
            assert upgrade("/upgrade?channel=release&force=true")[::2] == (200, {"status": "ok"})
            try:
                sighup["await_result"](
                    lambda: sighup["check_mode"](sighup["tcp"](port), "global", BEARER),
                    attempts=1200 if darwin else 200,
                )
            finally:
                # Distinguish a failed restart from a failed replacement even
                # when the previous process did not come back on its port.
                backup = home / "meta-backup" / executable.name
                assert server.requests[-2:] == [stable_version, stable_asset]
                assert digest(executable) == payload_digest, "unexpected installed digest"
                if not windows:
                    assert (executable.stat().st_mode & 0o777) == (binary.stat().st_mode & 0o777)
                assert digest(backup) == saved, "unexpected backup digest"
                assert not (home / "meta-update").exists(), home
                if darwin:
                    print(f"{binary.name}: payload and backup digests match", flush=True)
                    verify_macho(backup)
                    verify_macho(executable)
    print(f"{binary.name}: controller upgrade, forced install, backup and restart passed", flush=True)


def build_reference(temp, release_root, windows=False):
    source = REFERENCE / "component/updater/update_core.go"
    patched = temp / "update_core.go"
    original_root = "https://github.com/MetaCubeX/mihomo/releases/"
    text = source.read_text()
    assert text.count(original_root) == 4
    patched.write_text(text.replace(original_root, release_root))
    overlay = temp / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(patched)}}))
    binary = temp / ("reference-mihomo.exe" if windows else "reference-mihomo")
    env = {**os.environ, "GOAMD64": "v1"}
    ldflags = f"-X github.com/metacubex/mihomo/constant.Version={VERSION}"
    if windows:
        env.update(GOOS="windows", GOARCH="amd64", CGO_ENABLED="0")
        ldflags = f"-s -w {ldflags}"
    elif platform.system() == "Darwin":
        env.update(CGO_ENABLED="0")
        ldflags = f"-s -w {ldflags}"
    subprocess.run([
        "go", "build", "-overlay", str(overlay), "-tags", "with_gvisor",
        "-ldflags", ldflags, "-o", str(binary), ".",
    ], cwd=REFERENCE, check=True, env=env)
    return binary


def build_rust(target, release_root, windows, wine):
    name = "mahoro"
    args = ["-p", "mahoro-cli", "--locked"]
    cmd = ["cargo", "build", "--release", "--target-dir", str(target)]
    artifact_dir = target
    if wine:
        triple = "x86_64-pc-windows-gnu"
        cmd.extend(("--target", triple))
        artifact_dir /= triple
    artifact_dir /= "release"
    subprocess.run(
        [*cmd, *args],
        cwd=ROOT, check=True, env={**os.environ, "MAHORO_UPDATE_RELEASE_ROOT": release_root},
    )
    return artifact_dir / (f"{name}.exe" if windows else name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path, help="Cargo target directory for the fixture builds")
    parser.add_argument("--entry", choices=("all", "original", "rust"), default="all",
                        help="run the pinned reference and Rust checks together or separately")
    parser.add_argument("--wine", help="run x86-64 Windows targets on Linux with this Wine executable")
    args = parser.parse_args()
    windows = platform.system() == "Windows" or bool(args.wine)
    system = platform.system()
    machine = platform.machine().lower()
    assert system in ("Linux", "Windows", "Darwin")
    assert machine in ("x86_64", "amd64") or (system == "Darwin" and machine == "arm64")
    assert not args.wine or platform.system() == "Linux"
    asset_platform = "windows" if windows else system.lower()
    asset_arch = "arm64" if machine == "arm64" else "amd64-v1"
    with tempfile.TemporaryDirectory(prefix="mahoro-core-upgrade-") as directory, \
         http.server.ThreadingHTTPServer((LOOPBACK, 0), Releases) as server, \
         controller["serving"](server) as port:
        temp = Path(directory)
        target = args.target_dir.resolve() if args.target_dir else temp / "cargo"
        release_root = f"http://{LOOPBACK}:{port}/releases/"
        if args.entry != "rust":
            original = build_reference(temp, release_root, windows)
            verify(original, server, temp / "original", f"mihomo-{asset_platform}-{asset_arch}", wine=args.wine)
        if args.entry == "original":
            return
        native = build_rust(target, release_root, windows, args.wine)
        mahoro_asset = f"mahoro-{asset_platform}-{asset_arch}"
        verify(native, server, temp / "native", mahoro_asset, wine=args.wine)


if __name__ == "__main__":
    main()
