#!/usr/bin/env python3
"""Compare Windows process-based routing on Windows or Wine."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CASES = Path(__file__).resolve().parent
process = runpy.run_path(str(CASES / "process-routing-parity.py"))
socks = process["socks"]
verify_metadata = process["verify_metadata"]
config = process["config"]
LOOPBACK, SECRET, daemon, free_ports, request, serving = (
    socks["controller"][key] for key in
    ("LOOPBACK", "SECRET", "daemon", "free_ports", "request", "serving")
)


def verify(binary, probe, tcp, udp, wine, *, front_door=False):
    prefix = [wine] if wine else []

    def native_path(path):
        if wine:
            return "Z:" + str(Path(path).resolve()).replace("/", "\\")
        return os.fspath(path)

    name = probe.name
    executable = native_path(probe)
    identity = (name, executable, 0)
    empty = ("", "", 0)
    ctl, mixed = free_ports(2)

    def exchange(label, rule, expected, *, listen, udp_bind):
        print(f"{binary}: {listen} {label}", flush=True)
        host = f"[{listen}]" if listen == "::1" else listen
        completed = subprocess.run(
            [*prefix, str(probe), f"{host}:{mixed}", f"{LOOPBACK}:{tcp}",
             f"{LOOPBACK}:{udp}", f"http://{LOOPBACK}:{ctl}", SECRET, udp_bind],
            check=False, capture_output=True, text=True, timeout=15,
        )
        assert completed.returncode == 0, completed.stderr
        entries = json.loads(completed.stdout)
        assert set(entries) == {"tcp", "udp"}, entries
        for entry in entries.values():
            verify_metadata(entry, expected, rule)

    count = 0
    with tempfile.TemporaryDirectory(prefix="mahoro-process-win-fallback-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": native_path(fallback)} if front_door else None
        config_path = Path(directory, "config.yaml")
        uid_rule = "UID,0,REJECT"
        for fields, location in (
            ({"rules": [uid_rule]}, "rules[0]"),
            ({"sub-rules": {"local": [uid_rule]}}, "sub-rules[local][0]"),
        ):
            config_path.write_text(config(mixed, **fields))
            invalid = subprocess.run(
                [*prefix, str(binary), "-d", native_path(directory), "-f", native_path(config_path), "-t"],
                check=False, capture_output=True, text=True, timeout=15, env={**os.environ, **(env or {})},
            )
            message = invalid.stdout + invalid.stderr
            diagnostic = f"{location} [{uid_rule}] error: uid rule not support this platform"
            assert invalid.returncode == 1 and diagnostic in message, message
            count += 1
        for listen, any_address in ((LOOPBACK, "0.0.0.0"), ("::1", "::")):
            binding = {"allow-lan": True, "bind-address": f"[{listen}]" if listen == "::1" else listen,
                       "ipv6": listen == "::1"}
            cases = [
                ("name", "strict", [f"PROCESS-NAME,{name},DIRECT", "MATCH,REJECT"], identity, "ProcessName"),
                ("path", "strict", [f"PROCESS-PATH,{executable},DIRECT", "MATCH,REJECT"], identity, "ProcessPath"),
                ("unused rule", "strict", ["MATCH,DIRECT", f"PROCESS-NAME,{name},REJECT"], empty, "Match"),
                ("disabled", "off", [f"PROCESS-NAME,{name},REJECT", "MATCH,DIRECT"], empty, "Match"),
            ]
            for label, mode, rules, expected, rule in cases:
                body = config(mixed, rules=rules, **binding, **{"find-process-mode": mode})
                with daemon(binary, body, ctl, mixed, prefix=prefix, native_path=native_path, env=env):
                    exchange(label, rule, expected, listen=listen, udp_bind=listen)
                    count += 2
                    if label == "name":
                        exchange("wildcard UDP bind", rule, expected, listen=listen, udp_bind=any_address)
                        count += 2

            body = config(mixed, rules=["MATCH,DIRECT"], **binding)
            with daemon(binary, body, ctl, mixed, prefix=prefix, native_path=native_path, env=env):
                for mode, find_mode, expected, rule in (
                    ("rule", "always", identity, "Match"),
                    ("direct", "always", identity, ""),
                    ("direct", "off", empty, ""),
                ):
                    status, _, data = request(ctl, "PATCH", "/configs", {"mode": mode, "find-process-mode": find_mode})
                    assert status == 204, (status, data)
                    exchange(f"PATCH {mode} {find_mode}", rule, expected, listen=listen, udp_bind=any_address)
                    count += 2
        if front_door:
            assert not fallback.read_bytes()
    print(f"{binary}: passed {count} Windows process routing cases", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--wine", help="Wine executable for the Windows targets")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-process-win-"))
        probe = Path(directory, "process-routing-probe.exe")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", str(probe), str(CASES.parent / "fixtures/process-routing-probe.go")],
            cwd=ROOT / "reference/mihomo", check=True,
            env=dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="0"),
        )
        local = (LOOPBACK, 0)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(local, process["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer(local, socks["Echo"])))
        for binary, front_door in ((args.original, False), (args.build, False), (args.front_door, True)):
            if binary:
                verify(binary.resolve(), probe, tcp, udp, args.wine, front_door=front_door)


if __name__ == "__main__":
    main()
