#!/usr/bin/env python3
"""Verify the native CLI and API version contracts in ADR-006 and ADR-011."""

import argparse
from datetime import datetime, timedelta
from pathlib import Path
import platform
import re
import runpy
import subprocess
import tempfile
import tomllib


controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon, free_ports, request = (controller[name] for name in ("daemon", "free_ports", "request"))
ROOT = Path(__file__).resolve().parents[2]
VERSION = "v" + tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
OS = platform.system().lower()
MACHINE = platform.machine().lower()
ARCH = {
    "x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64",
    "i386": "386", "i686": "386", "x86": "386", "powerpc64": "ppc64",
    "powerpc64le": "ppc64le", "loongarch64": "loong64", "mipsel": "mipsle",
    "mips64el": "mips64le", "armv7l": "arm",
}.get(MACHINE, MACHINE)
TAGS = ["with_gvisor", "no_tailscale", "no_zerotier"]


def invoke(binary, args):
    return subprocess.run([binary, *args], capture_output=True, text=True, timeout=8)


def check_baseline():
    reference = ROOT / "reference" / "mihomo"
    if not (reference / ".git").exists():
        print("reference/mihomo is absent: baseline tag check skipped")
        return
    tag = subprocess.run(
        ["git", "-C", reference, "describe", "--tags", "--exact-match", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    assert tag == VERSION, (tag, VERSION)
    print(f"pinned Mihomo baseline {tag} matches the workspace version")


def check_version(binary, arch, tags):
    with tempfile.TemporaryDirectory(prefix="mahoro-version-contract-") as directory:
        home = Path(directory) / "unused"
        base = ["-d", home, "-f", home / "unused.yaml"]
        result = invoke(binary, ["-v", *base, "-t", "-config", "not-base64"])
        assert result.returncode == 0 and not result.stderr and not home.exists(), result
        lines = result.stdout.splitlines()
        assert len(lines) == 2 and lines[1] == f"Use tags: {', '.join(tags)}", lines
        banner_prefix = f"Mahoro {VERSION} {OS} {arch} with rustc "
        assert lines[0].startswith(banner_prefix), lines[0]
        compiler, built = lines[0][len(banner_prefix):].rsplit(" ", 1)
        assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?(?: \([a-f0-9]+ [0-9-]+\))?", compiler), compiler
        assert datetime.fromisoformat(built).utcoffset() == timedelta(0), built
        for args in (["--v=1"], ["-v", "--compat-version=false"]):
            same = invoke(binary, [*args, *base])
            assert same.returncode == 0 and same.stdout == result.stdout and not same.stderr, same
        for args in (["--compat-version"], ["-v", "--compat-version=true"]):
            compatibility = invoke(binary, [*args, *base])
            banner = result.stdout.replace("Mahoro ", "Mihomo Meta ", 1)
            assert compatibility.returncode == 0 and compatibility.stdout == banner and not compatibility.stderr, compatibility
        assert not home.exists(), home
        config = Path(directory) / "config.yaml"
        config.write_text("mixed-port: 0\n")
        tested = invoke(binary, ["--v=false", "-t", "-d", directory, "-f", config])
        assert tested.returncode == 0 and "test is successful" in tested.stdout, tested
    ctl, mixed = free_ports(2)
    with daemon(binary, f"mixed-port: {mixed}\n", ctl, mixed):
        status, _, body = request(ctl, "GET", "/version")
        assert status == 200 and body == {"meta": True, "version": f"mahoro-{VERSION}"}, body
        status, _, body = request(ctl, "GET", "/configs")
        assert status == 200 and body["global-ua"] == f"clash.meta/{VERSION}", body
    print(f"{binary}: native version banner, compatibility prefix, option handling, /version and global-ua passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", default=ARCH, help="expected GOARCH when testing under emulation")
    parser.add_argument("--low-memory", action="store_true", help="expect the with_low_memory tag")
    parser.add_argument("--no-default-features", action="store_true", help="expect FakeTCP and EasyTier disabled")
    parser.add_argument("--proto-tailscale", action="store_true", help="expect native Tailscale enabled")
    parser.add_argument("--proto-zerotier", action="store_true", help="expect native ZeroTier enabled")
    parser.add_argument("binaries", nargs="*", default=["target/debug/mahoro", "rust/app/target/debug/mihomo"])
    args = parser.parse_args()
    check_baseline()
    tags = TAGS.copy()
    if args.no_default_features:
        tags[1:1] = ["no_fake_tcp", "no_easytier"]
    if args.low_memory:
        tags.insert(1, "with_low_memory")
    if args.proto_tailscale:
        tags.remove("no_tailscale")
    if args.proto_zerotier:
        tags.remove("no_zerotier")
    for binary in args.binaries:
        check_version(str(Path(binary).resolve()), args.arch, tags)


if __name__ == "__main__":
    main()
