#!/usr/bin/env python3
"""Compare interface lookup and cache behavior in a private Linux network."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def inside(reference, native, parent):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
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
    subprocess.run(
        [native, "--ignored", "--exact", "interface_lookup_matches_pinned_mihomo", "--nocapture"],
        env={**os.environ, "MAHORO_IFACE_PROBE": reference, "MAHORO_IFACE_PARENT_NAMESPACE": parent},
        check=True,
    )


def main():
    if len(sys.argv) == 5 and sys.argv[1] == "--inside":
        inside(*sys.argv[2:])
        return
    with tempfile.TemporaryDirectory(prefix="mahoro-interface-parity-") as directory:
        reference = str(Path(directory) / "iface-probe")
        fixture = ROOT / "rust/app-cases/fixtures/interface-probe.go"
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", reference, str(fixture)],
            cwd=ROOT / "reference/mihomo", check=True,
        )
        build = subprocess.run([
            "cargo", "test", "-p", "mahoro-net", "--test", "interface_parity",
            "--no-run", "--message-format=json",
        ], cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE)
        native = next(
            item["executable"] for line in build.stdout.splitlines()
            if (item := json.loads(line)).get("executable")
        )
        parent = str(Path("/proc/self/ns/net").readlink())
        subprocess.run([
            "unshare", "--user", "--map-root-user", "--net", sys.executable,
            __file__, "--inside", reference, native, parent,
        ], check=True)


if __name__ == "__main__":
    main()
