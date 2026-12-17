#!/usr/bin/env python3
"""Compare named Kcptun socket buffers on Linux loopback using ss."""

import argparse
from contextlib import ExitStack
import ctypes
import os
from pathlib import Path
import re
import runpy
import socket
import socketserver
import subprocess

CASES = Path(__file__).resolve().parent
named = runpy.run_path(str(CASES / "shadowsocks-kcptun-inbound-parity.py"))
LOOPBACK = named["LOOPBACK"]


def observed_buffers(port):
    result = subprocess.run(
        ["ss", "-H", "-n", "-u", "-a", "-m", f"sport = :{port}"],
        capture_output=True, check=True, text=True, timeout=2,
    )
    matches = re.findall(r"skmem:\(r\d+,rb(\d+),t\d+,tb(\d+)", result.stdout)
    assert len(matches) == 1, (port, result.stdout)
    read, write = matches[0]
    return int(read), int(write)


def kernel_buffers(configured):
    signed = ctypes.c_int(configured or 4_194_304).value
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, signed)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, signed)
        return (
            sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
            sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
        )


def verify(server, client, endpoints, configured):
    echo, health = endpoints
    options = named["AES_GCM_OPTIONS"]
    if configured is not None:
        options = options | {"sockbuf": configured}
    with named["setup"](server, client, health, options, 2) as (ctl, _, mixed, port, _):
        with named["proxy_client"](mixed, echo, "socks5") as stream:
            named["exchange"](stream, b"named Kcptun socket buffers")
            row, = named["wait_rows"](ctl, port, lambda rows: len(rows) == 1)
            source = int(row["metadata"]["sourcePort"])
            listener = observed_buffers(port)
            sender = observed_buffers(source)
            expected = kernel_buffers(configured)
            case = f"{Path(server).name} <- {Path(client).name}, sockbuf={configured}"
            assert listener == sender == expected, (case, listener, sender, expected)
            print(f"{case}, listener={listener}, sender={sender}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    original = str(args.original.resolve())
    os.environ.setdefault("RUST_ANYTHING_ORIGINAL", original)
    cases = [(original, original)]
    for candidate in (args.build, args.front_door):
        if candidate:
            binary = str(candidate.resolve())
            cases.extend(((binary, original), (original, binary)))
    with ExitStack() as stack:
        endpoints = tuple(
            stack.enter_context(named["serving"](
                socketserver.ThreadingTCPServer((LOOPBACK, 0), named["outbound"]["TcpEcho"])))
            for _ in range(2)
        )
        for server, client in cases:
            for configured in (None, 0, 4096, -1, -(2**31), 2**32, -(2**32) + 4096):
                verify(server, client, endpoints, configured)


if __name__ == "__main__":
    main()
