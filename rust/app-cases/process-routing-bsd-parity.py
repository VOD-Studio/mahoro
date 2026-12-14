#!/usr/bin/env python3
"""Compare native macOS and FreeBSD process routing on live TCP and UDP sessions."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import platform
import runpy
import socketserver
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
process = runpy.run_path(str(CASES / "process-routing-parity.py"))
socks = process["socks"]
LOOPBACK, config, daemon, exchange, free_ports, request, serving = (
    process[key] for key in ("LOOPBACK", "config", "daemon", "exchange", "free_ports", "request", "serving")
)


def process_executable():
    if platform.system() != "Darwin":
        return Path(sys.executable).resolve()
    # A framework Python launcher may exec Python.app. sys.executable then
    # describes the launcher, while process rules see the running Mach-O.
    import ctypes
    proc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    proc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    proc.proc_pidpath.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(4096)
    if proc.proc_pidpath(os.getpid(), buffer, len(buffer)) <= 0:
        raise OSError(ctypes.get_errno(), "proc_pidpath")
    return Path(os.fsdecode(buffer.value))


def verify(binary, tcp, udp, *, front_door):
    executable = process_executable()
    print(f"Checking {executable} (launcher {sys.executable})", flush=True)
    identity = (executable.name, str(executable), 0)
    empty = ("", "", 0)
    ctl, mixed = free_ports(2)
    count = 0
    with tempfile.TemporaryDirectory(prefix="mahoro-process-bsd-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if front_door else None
        uid_rule = "UID,0,REJECT"
        path = Path(directory, "config.yaml")
        for fields, location in (
            ({"rules": [uid_rule]}, "rules[0]"),
            ({"sub-rules": {"local": [uid_rule]}}, "sub-rules[local][0]"),
        ):
            path.write_text(config(mixed, **fields))
            result = subprocess.run(
                [binary, "-d", directory, "-f", path, "-t"],
                text=True, capture_output=True, timeout=10, check=False,
                env={**os.environ, **(env or {})},
            )
            message = result.stdout + result.stderr
            assert result.returncode == 1, message
            assert f"{location} [{uid_rule}] error: uid rule not support this platform" in message, message
            count += 1

        for listen in (LOOPBACK, "::1"):
            ipv6 = listen == "::1"
            binding = {"allow-lan": True, "bind-address": f"[{listen}]" if ipv6 else listen, "ipv6": ipv6}
            cases = (
                ("process name", "strict", [f"PROCESS-NAME,{identity[0]},DIRECT", "MATCH,REJECT"], identity, "ProcessName"),
                ("process path", "strict", [f"PROCESS-PATH,{executable},DIRECT", "MATCH,REJECT"], identity, "ProcessPath"),
                ("unreached rule", "strict", ["MATCH,DIRECT", f"PROCESS-NAME,{identity[0]},REJECT"], empty, "Match"),
                ("off", "off", [f"PROCESS-NAME,{identity[0]},REJECT", "MATCH,DIRECT"], empty, "Match"),
            )
            for label, mode, rules, expected, rule in cases:
                print(f"{binary}: {listen} {label}", flush=True)
                body = config(mixed, rules=rules, **binding, **{"find-process-mode": mode})
                with daemon(binary, body, ctl, mixed, env=env):
                    exchange(ctl, mixed, tcp, udp, expected, rule, listen=listen)
                    count += 2
                    if label == "process name" and platform.system() == "Darwin":
                        with ExitStack() as stack:
                            client = socks["start_client"](stack, listen="::" if ipv6 else "0.0.0.0")
                            socks["exchange"](client, mixed, socks["target"](LOOPBACK, udp), b"wildcard UDP", listen=listen)
                            process["verify_metadata"](socks["connection"](ctl, client), identity, "ProcessName")
                            count += 1

            body = config(mixed, rules=["MATCH,DIRECT"], **binding)
            with daemon(binary, body, ctl, mixed, env=env):
                for mode, find_mode, expected, rule in (
                    ("rule", "always", identity, "Match"),
                    ("direct", "always", identity, ""),
                    ("direct", "off", empty, ""),
                ):
                    status, _, details = request(ctl, "PATCH", "/configs", {"mode": mode, "find-process-mode": find_mode})
                    assert status == 204, details
                    exchange(ctl, mixed, tcp, udp, expected, rule, listen=listen)
                    count += 2
        if front_door:
            assert not fallback.read_bytes()
    print(f"{binary}: passed {count} {platform.system()} process routing cases", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    if platform.system() not in ("Darwin", "FreeBSD"):
        parser.error("run on macOS or FreeBSD with native binaries")
    with ExitStack() as stack:
        local = (LOOPBACK, 0)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(local, process["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer(local, socks["Echo"])))
        for binary, front_door in ((args.original, False), (args.build, False), (args.front_door, True)):
            if binary:
                verify(binary.resolve(), tcp, udp, front_door=front_door)


if __name__ == "__main__":
    main()
