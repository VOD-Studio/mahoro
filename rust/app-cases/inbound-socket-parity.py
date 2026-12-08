#!/usr/bin/env python3
"""Inspect Linux listener socket options and verify their lifetime across config reloads."""

import argparse
import ctypes
import errno
import os
from pathlib import Path
import runpy
import signal
import socket
import socketserver
import tempfile
import time
from unittest.mock import patch


sighup = runpy.run_path(str(Path(__file__).with_name("controller-sighup-parity.py")))
ctl = sighup["controller"]
tunnels = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = ctl["LOOPBACK"]


def listener_options(pid, ports):
    """Read the real daemon sockets through a pidfd, allowing transient fd closure."""
    getfd = ctypes.CDLL(None, use_errno=True).pidfd_getfd
    pidfd = os.pidfd_open(pid)
    states = {}
    try:
        for entry in Path(f"/proc/{pid}/fd").iterdir():
            try:
                if not str(entry.readlink()).startswith("socket:"):
                    continue
            except FileNotFoundError:
                continue
            dup = getfd(pidfd, int(entry.name), 0)
            if dup < 0:
                error = ctypes.get_errno()
                if error == errno.EBADF:
                    continue
                raise OSError(error, os.strerror(error))
            with socket.socket(fileno=dup) as sock:
                if sock.family not in (socket.AF_INET, socket.AF_INET6):
                    continue
                if not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN):
                    continue
                port = sock.getsockname()[1]
                if port in ports:
                    states[port] = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN)
    finally:
        os.close(pidfd)
    return states


def verify(binary, backend):
    (control, tls, next_control, next_tls, http, socks, mixed, dns, plain, named,
     fresh_socks, fresh_dns, fresh_plain, fresh_named, final_mixed) = ctl["free_ports"](15)
    backlog = int(Path("/proc/sys/net/core/somaxconn").read_text())
    target = f"{LOOPBACK}:{backend}"

    def config(enabled, controller_ports, data_ports):
        controller, secure = controller_ports
        socks, mixed, dns, plain, named = data_ports
        return f"""
port: {http}
socks-port: {socks}
mixed-port: {mixed}
external-controller: {LOOPBACK}:{controller}
external-controller-tls: {LOOPBACK}:{secure}
inbound-tfo: {str(enabled).lower()}
log-level: warning
find-process-mode: off
dns:
  enable: true
  listen: {LOOPBACK}:{dns}
  nameserver: [rcode://success]
tunnels:
  - "tcp,{LOOPBACK}:{plain},{target},DIRECT"
listeners:
  - type: tunnel
    name: Named
    listen: {LOOPBACK}
    port: {named}
    network: [tcp]
    target: {target}
    proxy: DIRECT
"""

    old_controller = (control, tls)
    new_controller = (next_control, next_tls)
    old_data = (socks, mixed, dns, plain, named)
    fresh_data = (fresh_socks, mixed, fresh_dns, fresh_plain, fresh_named)
    with tempfile.TemporaryDirectory(prefix="mahoro-inbound-sockets-") as directory:
        home = Path(directory)
        path = home / "config.yaml"
        path.write_text(config(False, old_controller, old_data))
        with sighup["daemon"](binary, home, ["-f", str(path)]) as (process, _):
            def current(port):
                status, _, body = ctl["request"](port, "GET", "/configs", auth=None)
                assert status == 200, (status, body)
                return body

            def wait_options(off, on=()):
                expected = {**dict.fromkeys(off, 0), **dict.fromkeys(on, backlog)}
                for _ in range(200):
                    actual = listener_options(process.pid, expected)
                    if actual == expected:
                        return
                    time.sleep(0.025)
                raise AssertionError((expected, actual))

            sighup["await_result"](lambda: current(control)["mixed-port"] == mixed)
            wait_options((control, tls, http, *old_data))
            with socket.create_connection((LOOPBACK, plain), timeout=3) as established:
                tunnels["tcp_echo"](established, b"A", b"initial tunnel")
                fresh = config(True, old_controller, fresh_data)
                status, _, body = ctl["request"](
                    control, "PUT", "/configs?force=true", {"payload": fresh}, auth=None,
                )
                assert status == 204, (status, body)
                assert current(control)["inbound-tfo"] is True
                wait_options((control, tls, http, mixed),
                             (fresh_socks, fresh_dns, fresh_plain, fresh_named))
                tunnels["tcp_echo"](established, b"A", b"established tunnel")
                for port in (fresh_plain, fresh_named):
                    with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
                        tunnels["tcp_echo"](stream, b"A", b"Fast Open listener")

                path.write_text(config(True, new_controller, fresh_data))
                process.send_signal(signal.SIGHUP)
                sighup["await_result"](lambda: current(next_control)["inbound-tfo"] is True)
                wait_options((http, mixed),
                             (next_control, next_tls, fresh_socks, fresh_dns, fresh_plain, fresh_named))

                disabled = config(False, new_controller, (fresh_socks, final_mixed, dns, plain, named))
                status, _, body = ctl["request"](
                    next_control, "PUT", "/configs?force=true", {"payload": disabled}, auth=None,
                )
                assert status == 204, (status, body)
                assert current(next_control)["inbound-tfo"] is False
                wait_options((http, final_mixed, dns, plain, named),
                             (next_control, next_tls, fresh_socks))
    print(f"{binary}: native TCP Fast Open listener options, relay and rebind passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnels["TcpEcho"])
    server.tag = b"A"
    with ctl["serving"](server) as port:
        verify(args.original, port)
        verify(args.build, port)
        if args.front_door:
            with tempfile.TemporaryDirectory(prefix="mahoro-socket-fallback-") as directory:
                fallback = Path(directory, "fallback.jsonl")
                with patch.dict(os.environ, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
                    verify(args.front_door, port)
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
