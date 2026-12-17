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
import struct
import tempfile
import time
from unittest.mock import patch


sighup = runpy.run_path(str(Path(__file__).with_name("controller-sighup-parity.py")))
ctl = sighup["controller"]
tunnels = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = ctl["LOOPBACK"]
IPPROTO_MPTCP = 262
SOL_MPTCP = 284
MPTCP_INFO = 1
MPTCP_INFO_FLAG_FALLBACK = 1
TCPI_OPT_SYN_DATA = 32
CONTROLLER_MARK = 0x3A17
NAMED_TUNNEL_MARK = 0x3A18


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
                    states[port] = (
                        sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_FASTOPEN),
                        sock.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL),
                        sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK),
                    )
    finally:
        os.close(pidfd)
    return states


def supports_mptcp():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM, IPPROTO_MPTCP):
            return True
    except OSError as error:
        if error.errno not in (errno.EPROTONOSUPPORT, errno.ENOPROTOOPT, errno.EINVAL):
            raise
        return False


def connect_tunnel(port, protocol, syn_data):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM, protocol) as stream:
        if syn_data:
            payload = b"TCP Fast Open SYN data"
            assert stream.sendto(payload, socket.MSG_FASTOPEN, (LOOPBACK, port)) == len(payload)
            stream.settimeout(3)
            assert tunnels["read"](stream, len(payload) + 1) == b"A" + payload
            tcp_info = stream.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 8)
            assert tcp_info[5] & TCPI_OPT_SYN_DATA, (port, tcp_info)
            return
        stream.settimeout(3)
        stream.connect((LOOPBACK, port))
        tunnels["tcp_echo"](stream, b"A", b"configured listener")
        if protocol == IPPROTO_MPTCP:
            mptcp_info = stream.getsockopt(SOL_MPTCP, MPTCP_INFO, 16)
            flags, = struct.unpack_from("=I", mptcp_info, 8)
            assert not flags & MPTCP_INFO_FLAG_FALLBACK, (port, flags)


def verify(binary, backend, fast_open, multipath, mptcp_available, fast_open_data):
    (control, tls, next_control, next_tls, http, socks, mixed, dns, plain, named,
     fresh_socks, fresh_dns, fresh_plain, fresh_named, final_mixed) = ctl["free_ports"](15)
    backlog = int(Path("/proc/sys/net/core/somaxconn").read_text())
    protocol = IPPROTO_MPTCP if multipath and mptcp_available else socket.IPPROTO_TCP
    syn_data = fast_open_data and fast_open and protocol == socket.IPPROTO_TCP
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
external-controller-routing-mark: 1
inbound-tfo: {str(enabled and fast_open).lower()}
inbound-mptcp: {str(enabled and multipath).lower()}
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
    routing-mark: {NAMED_TUNNEL_MARK}
"""

    old_controller = (control, tls)
    new_controller = (next_control, next_tls)
    old_data = (socks, mixed, dns, plain, named)
    fresh_data = (fresh_socks, mixed, fresh_dns, fresh_plain, fresh_named)
    with tempfile.TemporaryDirectory(prefix="mahoro-inbound-sockets-") as directory:
        home = Path(directory)
        path = home / "config.yaml"
        path.write_text(config(False, old_controller, old_data))
        args = ["-f", str(path), "-ext-ctl-routing-mark", str(CONTROLLER_MARK)]
        with sighup["daemon"](binary, home, args) as (process, _):
            def current(port):
                status, _, body = ctl["request"](port, "GET", "/configs", auth=None)
                assert status == 200, (status, body)
                return body

            def wait_options(off, on=()):
                def mark(port):
                    if port in (*old_controller, *new_controller):
                        return CONTROLLER_MARK
                    return NAMED_TUNNEL_MARK if port in (named, fresh_named) else 0

                expected = {
                    **{port: (0, socket.IPPROTO_TCP, mark(port)) for port in off},
                    **{port: (backlog if fast_open else 0, protocol, mark(port)) for port in on},
                }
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
                configured = current(control)
                assert configured["inbound-tfo"] == fast_open, configured
                assert configured["inbound-mptcp"] == multipath, configured
                wait_options((control, tls, http, mixed),
                             (fresh_socks, fresh_dns, fresh_plain, fresh_named))
                tunnels["tcp_echo"](established, b"A", b"established tunnel")
                for port in (fresh_plain, fresh_named):
                    connect_tunnel(port, protocol, syn_data)

                path.write_text(config(True, new_controller, fresh_data))
                process.send_signal(signal.SIGHUP)
                sighup["await_result"](lambda: current(next_control)["inbound-mptcp"] == multipath)
                wait_options((http, mixed),
                             (next_control, next_tls, fresh_socks, fresh_dns, fresh_plain, fresh_named))

                disabled = config(False, new_controller, (fresh_socks, final_mixed, dns, plain, named))
                status, _, body = ctl["request"](
                    next_control, "PUT", "/configs?force=true", {"payload": disabled}, auth=None,
                )
                assert status == 204, (status, body)
                configured = current(next_control)
                assert not configured["inbound-tfo"] and not configured["inbound-mptcp"], configured
                wait_options((http, final_mixed, dns, plain, named),
                             (next_control, next_tls, fresh_socks))
    result = "MPTCP negotiated" if protocol == IPPROTO_MPTCP else "plain TCP relay"
    if multipath and not mptcp_available:
        result = "MPTCP unavailable, verified plain TCP fallback"
    if syn_data:
        result += ", kernel acknowledged SYN data"
    print(f"{binary}: TFO={fast_open}, MPTCP={multipath}, {result}, socket marks and rebind passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--mptcp-fallback", action="store_true",
                        help="require an MPTCP-disabled network namespace")
    parser.add_argument("--fast-open-data", action="store_true",
                        help="verify cookie-free SYN data in a TFO-enabled network namespace")
    args = parser.parse_args()
    mptcp_available = supports_mptcp()
    if args.mptcp_fallback:
        assert not mptcp_available, "MPTCP is available in this namespace"
    else:
        assert mptcp_available, "run --mptcp-fallback on kernels without MPTCP"
    options = ((False, True), (True, True)) if args.mptcp_fallback else (
        (True, False), (False, True), (True, True),
    )
    server = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnels["TcpEcho"])
    server.tag = b"A"
    with ctl["serving"](server) as port:
        for fast_open, multipath in options:
            scenario = (port, fast_open, multipath, mptcp_available, args.fast_open_data)
            verify(args.original, *scenario)
            verify(args.build, *scenario)
            if args.front_door:
                with tempfile.TemporaryDirectory(prefix="mahoro-socket-fallback-") as directory:
                    fallback = Path(directory, "fallback.jsonl")
                    with patch.dict(os.environ, {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
                        verify(args.front_door, *scenario)
                    assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
