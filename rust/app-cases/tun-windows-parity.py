#!/usr/bin/env python3
"""Exercise a disposable Wintun adapter on a Windows GitHub-hosted runner."""

import argparse
import ctypes
import hashlib
from io import BytesIO
import ipaddress
import json
import os
from pathlib import Path
import runpy
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from zipfile import ZipFile


FIXTURE = runpy.run_path(str(Path(__file__).with_name("tun-darwin-parity.py")))
BASE, LOCAL, PEER, ANSWER, controller = (FIXTURE[key] for key in ("BASE", "LOCAL", "PEER", "ANSWER", "controller"))
PREFIX = ipaddress.ip_network(LOCAL + "/30", strict=False)
URL = "https://www.wintun.net/builds/wintun-0.14.1.zip"
ARCHIVE = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
DLLS = {
    "amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
    "arm": "daad267411ecdc70a0535e274d2c3e9da3d0084bdac7662cb8424dd4a031b4d9",
    "arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
    "x86": "d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931",
}


def verified_dll(data):
    if hashlib.sha256(data).hexdigest() != ARCHIVE:
        raise ValueError("unexpected Wintun archive SHA-256")
    with ZipFile(BytesIO(data)) as archive:
        for arch, expected in DLLS.items():
            if hashlib.sha256(archive.read(f"wintun/bin/{arch}/wintun.dll")).hexdigest() != expected:
                raise ValueError(f"unexpected {arch} DLL SHA-256")
        return archive.read("wintun/bin/amd64/wintun.dll")


def powershell(script, **env):
    prefix = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
"""
    return subprocess.run(
        ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", prefix + script],
        env={**os.environ, **env}, capture_output=True, encoding="utf-8", timeout=60,
    )


def query(script, **env):
    result = powershell(script, **env)
    if result.returncode:
        raise RuntimeError(result.stderr[:1200])
    return json.loads(result.stdout)


def baseline():
    # Virtual adapters, a pre-existing test subnet or specific routes to it
    # would make it impossible to attribute traffic and teardown to this test.
    snapshot = query(r"""
$existing = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'Wintun' })
$nodes = @(Get-NetAdapter -IncludeHidden | Sort-Object InterfaceGuid | ForEach-Object { $_.InterfaceGuid })
$routes = @(Get-NetRoute -PolicyStore ActiveStore)
$default = @($routes | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0', '::/0' } |
    ForEach-Object { "$($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)" } | Sort-Object)
$dns = @(Get-DnsClientServerAddress | ForEach-Object {
    "$($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses -join ',')"
} | Sort-Object)
@{
    Existing = $existing.Count
    Nodes = $nodes
    Default = $default
    DNS = $dns
    Routes = @($routes | ForEach-Object { $_.DestinationPrefix })
} | ConvertTo-Json -Compress -Depth 4
""")
    if snapshot.pop("Existing"):
        raise RuntimeError("expected a clean runner without Wintun devices")
    for raw in snapshot.pop("Routes"):
        prefix = ipaddress.ip_network(raw, strict=False)
        if prefix.version == 4 and prefix.prefixlen and prefix.overlaps(PREFIX):
            raise RuntimeError("test subnet already has a route")
    return snapshot


def interface(name):
    luid = ctypes.c_uint64()
    ip = ctypes.windll.iphlpapi
    status = ip.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(name), ctypes.byref(luid))
    if status in (2, 87, 1168):  # file not found, invalid alias or interface not found
        return None
    if status:
        raise ctypes.WinError(status)
    guid = (ctypes.c_ubyte * 16)()
    index = ctypes.c_uint32()
    for convert, output in ((ip.ConvertInterfaceLuidToGuid, guid), (ip.ConvertInterfaceLuidToIndex, index)):
        status = convert(ctypes.byref(luid), ctypes.byref(output))
        if status:
            raise ctypes.WinError(status)
    # sing-tun derives the GUID in little-endian Windows memory order.
    if bytes(guid) != hashlib.md5(("wintun" + name).encode()).digest():
        raise RuntimeError(f"unexpected adapter GUID {uuid.UUID(bytes_le=bytes(guid))}")
    if not luid.value or not index.value:
        raise RuntimeError("missing adapter identifier")
    return index.value


def check_adapter(name):
    index = interface(name)
    if not index:
        raise RuntimeError("no interface for active TUN")
    state = query(r"""
$index = [int]$env:ADAPTER_INDEX
$ip = Get-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4
$addresses = @(Get-NetIPAddress -InterfaceIndex $index -AddressFamily IPv4)
$routes = @(Get-NetRoute -InterfaceIndex $index -AddressFamily IPv4 -PolicyStore ActiveStore)
@{
    Addresses = @($addresses | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    Routes = @($routes | ForEach-Object { $_.DestinationPrefix })
    MTU = [int]$ip.NlMtu
    Servers = @((Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4).ServerAddresses)
} | ConvertTo-Json -Compress
""", ADAPTER_INDEX=str(index))
    assert state["MTU"] == 1600 and state["Addresses"] == [LOCAL + "/30"], state
    assert str(PREFIX) in state["Routes"] and "0.0.0.0/0" not in state["Routes"], state
    assert not any(state["Servers"]), state
    # Only contact the peer if Windows actually selected the new interface.
    selected = ctypes.c_uint32()
    dest = ctypes.c_uint32(int.from_bytes(socket.inet_aton(PEER), "little"))
    status = ctypes.windll.iphlpapi.GetBestInterface(dest, ctypes.byref(selected))
    if status or selected.value != index:
        raise RuntimeError("the test peer was not routed via the temporary adapter")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((PEER, 53))
        assert sock.getsockname()[0] == LOCAL


def traffic(name):
    check_adapter(name)
    udp = BASE["udp_dns"](PEER, "udp.wintun.test")
    assert udp == {"id": 0x2468, "rcode": 0, "answers": [ANSWER], "from": [PEER, 53]}, udp
    tcp = BASE["tcp_dns"](PEER, ["one.wintun.test", "two.wintun.test"])
    assert tcp == [{"id": 0x1000 + i, "rcode": 0, "answers": [ANSWER]} for i in range(2)], tcp


def profile(port, name):
    return {
        "external-controller": f"127.0.0.1:{port}",
        "find-process-mode": "off", "mode": "rule", "log-level": "info", "ipv6": False,
        "hosts": {key + ".wintun.test": ANSWER for key in ("udp", "one", "two")},
        "dns": {"enable": True, "fake-ip-range": LOCAL + "/24", "nameserver": ["127.0.0.1"],
                "enhanced-mode": "redir-host", "use-hosts": True},
        "tun": {"enable": True, "device": name, "stack": "gvisor", "mtu": 1600,
                "dns-hijack": ["any:53", "tcp://any:53"], "dns-mode": "disabled",
                "auto-route": False, "auto-detect-interface": False, "strict-route": False,
                "auto-redirect": False, "inet6-address": []},
        "rules": ["MATCH,REJECT"],
    }


def wait_for(test, label):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline:
        if value := test():
            return value
        time.sleep(0.15)
    raise RuntimeError(f"timeout waiting for {label}")


def run(label, source, dll):
    name = "MH" + uuid.uuid4().hex[:12]
    before = baseline()
    if interface(name) is not None:
        raise RuntimeError("test alias is already in use")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="mahoro-wintun-") as work:
        home = Path(work)
        binary = home / source.name
        shutil.copyfile(source, binary)
        # Validate the vendor signature before any adapter creation, including
        # the reference run. Go should only use its embedded copy.
        library = home / "wintun.dll"
        library.write_bytes(dll)
        signature = query(r"""
$sig = Get-AuthenticodeSignature -LiteralPath $env:LIBRARY
@{Valid = ($sig.Status -eq 'Valid'); Subject = $sig.SignerCertificate.Subject} | ConvertTo-Json -Compress
""", LIBRARY=str(library))
        if not signature["Valid"] or "WireGuard LLC" not in signature["Subject"]:
            raise RuntimeError(f"unexpected Authenticode signature {signature}")
        if label == "go":
            library.unlink()
        config, log, fallback = home / "config.json", home / "daemon.log", home / "fallback.log"
        config.write_text(json.dumps(profile(port, name)))
        with log.open("w") as output:
            process = subprocess.Popen(
                [binary, "-d", home, "-f", config], cwd=home, stdout=output, stderr=subprocess.STDOUT,
                env={**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
            )

        def ready():
            if process.poll() is not None:
                raise RuntimeError(f"unexpected daemon exit {process.returncode}")
            try:
                state = controller(port)
            except OSError:
                return None
            if state.get("enable") and interface(name):
                return state

        def disable():
            controller(port, {"enable": False})
            assert not controller(port)["enable"]
            wait_for(lambda: interface(name) is None, "adapter removal")

        try:
            for cycle in (1, 2):
                if cycle > 1:
                    controller(port, {"enable": True})
                state = wait_for(ready, "active Wintun")
                assert state["device"] == name and state["mtu"] == 1600, state
                assert not state["auto-route"] and not state["auto-detect-interface"], state
                traffic(name)
                disable()
                print(f"{label} cycle {cycle} GUID, MTU, route, UDP, TCP and removal passed", flush=True)
            assert not fallback.exists() or not fallback.read_bytes(), "Front Door used its fallback"
        except Exception:
            print(log.read_text(errors="replace")[-4000:], file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                try:
                    if interface(name):
                        disable()
                finally:
                    process.terminate()
                    process.wait(timeout=10)
            wait_for(lambda: interface(name) is None, "final adapter removal")
            after = baseline()
            if after != before:
                raise RuntimeError("network state changed " + ", ".join(k for k in before if before[k] != after[k]))
    print(f"{label} original adapter inventory, default routes and DNS retained", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-archive", type=Path, help="only check hashes, without loading a DLL")
    parser.add_argument("--original", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--disposable-runner", action="store_true")
    args = parser.parse_args()
    if args.verify_archive:
        verified_dll(args.verify_archive.read_bytes())
        print("Wintun 0.14.1 archive and all four DLL hashes verified")
        return
    if not (args.disposable_runner and sys.platform == "win32" and os.getenv("RUNNER_ARCH") == "X64"
            and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted" and os.getenv("GITHUB_ACTIONS") == "true"
            and ctypes.windll.shell32.IsUserAnAdmin() and __debug__):
        parser.error("live mode requires an elevated disposable GitHub-hosted x64 Windows runner")
    binaries = [("go", args.original), ("native", args.build), ("front", args.front_door)]
    if not all(path and path.is_file() for _, path in binaries):
        parser.error("provide all three binaries")
    with urllib.request.urlopen(URL, timeout=30) as response:
        dll = verified_dll(response.read())
    for label, path in binaries:
        run(label, path.resolve(), dll)


if __name__ == "__main__":
    main()
