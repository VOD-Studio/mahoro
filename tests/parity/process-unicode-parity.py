#!/usr/bin/env python3
"""Check Go simple folding and wildcard lowercase on the owning Linux process."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import shutil
import socketserver
import subprocess
import tempfile


process = runpy.run_path(str(Path(__file__).with_name("process-routing-parity.py")))
LOOPBACK, daemon, free_ports, request, serving = (
    process[key] for key in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)

CLIENT = """
import os
from pathlib import Path
import runpy
import sys

script, ctl, mixed, tcp, udp, expected = sys.argv[1:]
path = Path("/proc/self/exe").resolve()
identity = (path.name, str(path), os.getuid())
exchange = runpy.run_path(script)["exchange"]
exchange(int(ctl), int(mixed), int(tcp), int(udp), identity, expected)
"""


def run(binary, home, tcp, udp):
    ctl, mixed = free_ports(2)
    executable = home / "ΣςStraßeİſK"
    shutil.copy2("/proc/self/exe", executable)
    fallback = home / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    initial = {"mixed-port": mixed, "find-process-mode": "strict", "rules": ["MATCH,DIRECT"]}
    patterns = (
        ("NAME", "ςΣSTRAẞEİSk", "ProcessName"),
        ("NAME", "ςΣSTRASSEİSk", "Match"),
        ("NAME", "ςΣSTRAẞEiSk", "Match"),
        ("PATH", str(home / "ςΣSTRAẞEİSk"), "ProcessPath"),
        ("NAME-WILDCARD", "σς*STRAẞEiſK", "ProcessNameWildcard"),
        ("NAME-WILDCARD", "σσ*", "Match"),
        ("PATH-WILDCARD", "*/σςstraßeİſk", "ProcessPathWildcard"),
        ("PATH-WILDCARD", "*/σςstraßeİSk", "Match"),
    )
    with daemon(str(binary.resolve()), json.dumps(initial), ctl, mixed, env=env):
        for kind, pattern, expected in patterns:
            routes = [f"PROCESS-{kind},{pattern},DIRECT", "MATCH,DIRECT"]
            status, _, body = request(ctl, "PUT", "/configs", {"payload": json.dumps(
                initial | {"rules": routes}, ensure_ascii=False,
            )})
            assert status == 204, (binary, routes, body)
            subprocess.run([
                executable, "-c", CLIENT,
                str(Path(__file__).with_name("process-routing-parity.py").resolve()),
                str(ctl), str(mixed), str(tcp), str(udp), expected,
            ], check=True, timeout=15)
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: {2 * len(patterns)} Unicode process routes passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), process["TcpEcho"],
        )))
        udp = stack.enter_context(serving(socketserver.UDPServer(
            (LOOPBACK, 0), process["socks"]["Echo"],
        )))
        for binary in (args.original, args.build, args.front_door):
            if binary is not None:
                with tempfile.TemporaryDirectory(prefix="mahoro-process-") as tmp:
                    run(binary, Path(tmp).resolve(), tcp, udp)


if __name__ == "__main__":
    main()
