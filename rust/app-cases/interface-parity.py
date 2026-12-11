#!/usr/bin/env python3
"""Compare interface lookup and cache behavior in private Linux and Android networks."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]


def configure_network(ip):
    ip("link", "set", "lo", "up")
    ip("link", "add", "match-wide", "type", "veth", "peer", "name", "match-narrow")
    ip("link", "add", "match-down", "type", "veth", "peer", "name", "down-peer")
    for interface, mtu, mac in (
        ("match-wide", "1300", "02:00:00:00:00:11"),
        ("match-narrow", "1450", "02:00:00:00:00:22"),
        ("match-down", "1400", "02:00:00:00:00:33"),
    ):
        ip("link", "set", interface, "mtu", mtu, "address", mac, "addrgenmode", "none")
    ip("link", "set", "match-wide", "up")
    ip("link", "set", "match-narrow", "up")
    for interface, address in (
        ("match-wide", "169.254.23.4/24"),
        ("match-wide", "10.23.0.73/24"),
        ("match-wide", "fe80::10/64"),
        ("match-wide", "2001:db8:1::1/64"),
        ("match-wide", "2001:db8:2::1/64"),
        ("match-narrow", "10.23.0.86/26"),
        ("match-down", "192.0.2.77/24"),
    ):
        ip("addr", "add", address, "dev", interface, *(["nodad"] if ":" in address else []))


def test_command(native):
    return [native, "--ignored", "--exact", "interface_lookup_matches_pinned_mihomo", "--nocapture"]


def inside(reference, native, parent):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    configure_network(lambda *args: subprocess.run(["ip", *args], check=True))
    subprocess.run(
        test_command(native),
        env={**os.environ, "MAHORO_IFACE_PROBE": reference, "MAHORO_IFACE_PARENT_NAMESPACE": parent},
        check=True,
    )


def build_reference(directory, environment=None):
    reference = str(Path(directory) / "iface-probe")
    fixture = ROOT / "rust/app-cases/fixtures/interface-probe.go"
    subprocess.run(
        ["go", "build", "-mod=readonly", "-o", reference, str(fixture)],
        cwd=ROOT / "reference/mihomo", env=environment, check=True,
    )
    return reference


def build_native(target=None, environment=None):
    build = subprocess.run([
        "cargo", "test", "-p", "mahoro-net", "--test", "interface_parity",
        "--no-run", "--message-format=json", *(["--target", target] if target else []),
    ], cwd=ROOT, env=environment, check=True, text=True, stdout=subprocess.PIPE)
    return next(
        item["executable"] for line in build.stdout.splitlines()
        if (item := json.loads(line)).get("executable")
    )


def android(directory, serial, cc):
    command = ["adb", "-s", serial]

    def shell(*args):
        return subprocess.run(
            [*command, "shell", shlex.join(args)], check=True, text=True, stdout=subprocess.PIPE,
        ).stdout.strip()

    abi = shell("getprop", "ro.product.cpu.abi")
    architecture, goarch = {"x86_64": ("x86_64", "amd64"), "arm64-v8a": ("aarch64", "arm64")}[abi]
    target = f"{architecture}-linux-android"
    cargo_target = target.replace("-", "_").upper()
    reference = build_reference(directory, {
        **os.environ, "GOOS": "android", "GOARCH": goarch, "CGO_ENABLED": "1", "CC": cc,
    })
    native = build_native(target, {
        **os.environ, f"CC_{target.replace('-', '_')}": cc, f"CARGO_TARGET_{cargo_target}_LINKER": cc,
    })

    remote = shell("mktemp", "-d", "/data/local/tmp/mahoro-interface.XXXXXX")
    try:
        parent = shell("readlink", "/proc/self/ns/net")
        remote_reference, remote_native = f"{remote}/iface-probe", f"{remote}/iface-test"
        for artifact, destination in ((reference, remote_reference), (native, remote_native)):
            subprocess.run([*command, "push", artifact, destination], check=True)
            shell("chmod", "+x", destination)
        script = [
            "set -eu",
            f'if [ "$(readlink /proc/self/ns/net)" = {shlex.quote(parent)} ]; then exit 1; fi',
            f"export MAHORO_IFACE_PROBE={shlex.quote(remote_reference)}",
            f"export MAHORO_IFACE_PARENT_NAMESPACE={shlex.quote(parent)}",
            'export FORCE_ANET="$1"',
        ]
        configure_network(lambda *args: script.append(shlex.join(["ip", *args])))
        script.append(shlex.join(test_command(remote_native)))
        local = Path(directory) / "netns.sh"
        local.write_text("\n".join(script) + "\n")
        remote_script = f"{remote}/netns.sh"
        subprocess.run([*command, "push", str(local), remote_script], check=True)
        for force in ("0", "1"):
            print(f"Android FORCE_ANET={force}", flush=True)
            print(shell("su", "0", "unshare", "-n", "sh", remote_script, force))
    finally:
        shell("rm", "-r", remote)


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "--inside":
        inside(*sys.argv[2:])
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--android-serial", help="ADB serial of a rooted test emulator")
    parser.add_argument("--cc", help="NDK clang for the emulator ABI")
    args = parser.parse_args()
    if bool(args.android_serial) != bool(args.cc):
        parser.error("--android-serial and --cc are required together")
    with tempfile.TemporaryDirectory(prefix="mahoro-interface-parity-") as directory:
        if args.android_serial:
            android(directory, args.android_serial, str(Path(args.cc).resolve()))
            return
        reference = build_reference(directory)
        native = build_native()
        parent = str(Path("/proc/self/ns/net").readlink())
        subprocess.run([
            "unshare", "--user", "--map-root-user", "--net", sys.executable,
            __file__, "--inside", reference, native, parent,
        ], check=True)


if __name__ == "__main__":
    main()
