#!/usr/bin/env python3
"""Exercise REDIR and TPROXY in two private networks on a rootable Android AVD."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import shlex
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
Device = runpy.run_path(str(CASES / "process-routing-android-parity.py"))["Device"]
PROXY = {4: "198.18.0.1", 6: "fd00:27e::1"}
ORIGIN = {4: "198.18.0.2", 6: "fd00:27e::2"}
PROFILES = (("tproxy", "tcp", 4), ("tproxy", "udp", 4),
            ("tproxy", "tcp", 6), ("tproxy", "udp", 6), ("redir", "tcp", 4))


def wait_file(device, path):
    for _ in range(100):
        value = device.shell("cat", path, check=False)
        if value:
            return value
        time.sleep(0.025)
    raise RuntimeError(f"did not receive a readiness signal in {path}")


@contextmanager
def namespace(device, path):
    with device.running(["unshare", "-n", "--", "sh", "-c", "echo $$; exec sleep 600"], path):
        pid = int(wait_file(device, path))
        current = device.shell("readlink", "/proc/self/ns/net")
        ns = device.shell("readlink", f"/proc/{pid}/ns/net")
        if not ns or ns == current:
            raise RuntimeError("expected an isolated network namespace")
        yield pid, ["nsenter", "-t", pid, "-n", "-F", "--"]


def networks(device, home, probe, stack):
    _, proxy = stack.enter_context(namespace(device, home / "proxy.pid"))
    peer, origin = stack.enter_context(namespace(device, home / "origin.pid"))
    device.shell(*proxy, "ip", "link", "add", "proxy0", "type", "veth", "peer", "name", "origin0")
    device.shell(*proxy, "ip", "link", "set", "origin0", "netns", peer)
    for prefix, name, addresses in ((proxy, "proxy0", PROXY), (origin, "origin0", ORIGIN)):
        for interface in ("lo", name):
            device.shell(*prefix, "ip", "link", "set", interface, "up")
        for version, address in addresses.items():
            cidr, options = ("24", []) if version == 4 else ("64", ["nodad"])
            device.shell(*prefix, "ip", f"-{version}", "addr", "add", f"{address}/{cidr}", "dev", name, *options)
    for version in (4, 6):
        device.shell(*proxy, "ip", f"-{version}", "rule", "add", "fwmark", "0x87", "lookup", 187)
        device.shell(*proxy, "ip", f"-{version}", "route", "add", "local", ORIGIN[version], "dev", "lo", "table", 187)
    log = home / "echo.log"
    stack.enter_context(device.running([*origin, probe, "echo"], log))
    assert wait_file(device, log) == "ready"
    return proxy


def config(named, base, ipv4=False):
    body = """mode: rule
allow-lan: true
bind-address: "*"
log-level: warning
find-process-mode: off
ipv6: true
external-controller: 127.0.0.1:19090
rules: ["IN-TYPE,REDIR,DIRECT", "IN-TYPE,TPROXY,DIRECT", "MATCH,REJECT"]
"""
    if ipv4:
        body = body.replace('bind-address: "*"', 'bind-address: "0.0.0.0"')
    if named:
        address = {} if ipv4 else {"listen": "::"}
        listeners = [{"type": kind, "name": kind, **address, "port": base + i}
                     for i, kind in enumerate(("tproxy", "redir"))]
        return body + "listeners: " + json.dumps(listeners) + "\n"
    return body + f"tproxy-port: {base}\nredir-port: {base + 1}\n"


def intercept(device, ns, network, version, source, listener, redirect):
    tool = "iptables" if version == 4 else "ip6tables"
    args = ["-p", network, "-d", ORIGIN[version], "--sport", source, "--dport", 18080]
    if redirect:
        device.shell(*ns, tool, "-t", "nat", "-A", "OUTPUT", *args, "-j", "REDIRECT", "--to-ports", listener)
    else:
        device.shell(*ns, tool, "-t", "mangle", "-A", "OUTPUT", *args, "-j", "MARK", "--set-mark", "0x87")
        device.shell(*ns, tool, "-t", "mangle", "-A", "PREROUTING", "-i", "lo", "-m", "mark", "--mark",
                     "0x87", *args, "-j", "TPROXY", "--on-port", listener)


def verify(device, ns, probe, named, base, source, limit, replace, *, ipv4=False):
    cases = []
    for index, (kind, network, version) in enumerate(PROFILES):
        port = source + index
        intercept(device, ns, network, version, port, base + (kind == "redir"), kind == "redir")
        cases.append(dict(Network=network, Source=PROXY[version], Target=ORIGIN[version], Port=port, Limit=limit,
                          NoDestination=ipv4 and network == "udp" and version == 6))
    command = [*ns, probe, json.dumps(cases)]
    if replace:
        command.append(json.dumps({"payload": config(named, base + 10, ipv4=True)}))
    data = json.loads(device.shell(*command))
    for case, (kind, network, version) in zip(cases, PROFILES, strict=True):
        matches = [item for item in data["connections"]
                   if item["metadata"]["sourcePort"] == str(case["Port"])]
        if case["NoDestination"]:
            assert not matches, matches
            continue
        assert len(matches) == 1, (case, data)
        entry, = matches
        meta = entry["metadata"]
        expected = {
            "network": network, "type": "TProxy" if kind == "tproxy" else "Redir",
            "inboundName": kind if named else "DEFAULT-" + kind.upper(),
            "inboundPort": str(base + (kind == "redir")), "sourceIP": PROXY[version],
            "destinationIP": ORIGIN[version], "destinationPort": "18080",
            "dscp": 46 if network == "udp" else 0,
        }
        assert {k: meta[k] for k in expected} == expected, (expected, meta)
        assert entry["chains"] == ["DIRECT"] and entry["rule"] == "InType", entry


def exercise(device, home, probe, binary, limit, stack):
    ns = networks(device, home, probe, stack)
    for index, named in enumerate((True, False)):
        directory = home / ("named" if named else "default")
        device.shell("mkdir", directory)
        path, fallback = directory / "config.yaml", directory / "fallback.log"
        device.adb("shell", f"printf '%s' {shlex.quote(config(named, 17700))} >{path}")
        args = [*ns, "env", f"RUST_ANYTHING_FALLBACK_LOG={fallback}", binary, "-d", directory, "-f", path]
        with device.running(args, directory / "daemon.log"):
            source = 24700 + index * 100
            verify(device, ns, probe, named, 17700, source, limit, True)
            verify(device, ns, probe, named, 17710, source + 10, limit, False, ipv4=True)
        assert not device.shell("cat", fallback, check=False)
        print(f"{binary.name} {directory.name} passed TCP REDIR v4, TCP/UDP TPROXY v4/v6, "
              "DSCP, UDP boundaries, reuse, held connections and IPv4 wildcard replacement", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="Path to the matching Android NDK clang wrapper")
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--receive-limit", type=int, choices=(8192, 16384), default=16384)
    args = parser.parse_args()
    device = Device(args.serial)
    if device.shell("id", "-u") != "0" or device.shell("getprop", "ro.kernel.qemu") != "1":
        raise SystemExit("requires adb root on a disposable Android emulator")
    arch = {"x86_64": "amd64", "arm64-v8a": "arm64"}[device.shell("getprop", "ro.product.cpu.abi")]
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-android-transparent-"))
        fixture = Path(directory, "probe")
        subprocess.run(["go", "build", "-mod=readonly", "-o", fixture,
                        CASES.parent / "fixtures/android-transparent-probe.go"], check=True,
                       cwd=ROOT / "reference/mihomo",
                       env=dict(os.environ, GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=args.cc))
        base = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-transparent.XXXXXX"))
        assert base.parent == PurePosixPath("/data/local/tmp") and base.name.startswith("mahoro-transparent.")
        stack.callback(device.shell, "rm", "-rf", base)

        def install(path, remote):
            device.adb("push", path.resolve(), remote)
            device.shell("chmod", "700", remote)
            return remote

        probe = install(fixture, base / "probe")
        for path, name in ((args.original, "reference"), (args.build, "mahoro"), (args.front_door, "front-door")):
            if path:
                with ExitStack() as processes:
                    home = base / name
                    device.shell("mkdir", home)
                    exercise(device, home, probe, install(path, home / name), args.receive_limit, processes)


if __name__ == "__main__":
    main()
