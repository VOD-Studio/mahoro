#!/usr/bin/env python3
"""Check SOCKS domain-form IP literals against DNS-issued FakeIP leases."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
FAKE = runpy.run_path(str(CASES / "fakeip-udp-parity.py"))
SOCKS = FAKE["socks"]
VISION = runpy.run_path(str(CASES / "vless-vision-parity.py"))
LOOPBACK = SOCKS["LOOPBACK"]


class Echo6(VISION["ThreadedTCPServer"]):
    address_family = socket.AF_INET6


def domain(ip, port):
    return bytes((3, len(ip))) + ip.encode() + struct.pack("!H", port)


def tcp(listener, ip, port, version):
    read = SOCKS["read"]
    with socket.create_connection((LOOPBACK, listener), timeout=3) as sock:
        if version == 5:
            sock.sendall(b"\x05\x01\x00")
            assert read(sock, 2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00" + domain(ip, port))
            assert read(sock, 2) == b"\x05\x00"
            header = read(sock, 2)
            read(sock, {1: 4, 4: 16}[header[1]] + 2)
        else:
            sock.sendall(b"\x04\x01" + struct.pack("!H", port) + b"\0\0\0\x01\0" + ip.encode() + b"\0")
            assert read(sock, 8)[:2] == b"\0\x5a"
        sock.sendall(b"numeric target")
        assert read(sock, 14) == b"numeric target"


def exercise(binary, upstream, tcp4, tcp6, udp4, udp6):
    ctl, plain, mixed, listen = SOCKS["free_ports"](4)
    config = FAKE["config_for"](upstream, plain, mixed, listen)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-numeric-")))
        fallback = home / "fallback.log"
        stack.enter_context(SOCKS["daemon"](binary, config, ctl, mixed, home=home,
                                           env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        assert SOCKS["request"](ctl, "PUT", "/configs", {"payload": config})[0] == 204
        f4 = FAKE["lease"](listen, "echo.test", 1)
        f6 = FAKE["lease"](listen, "echo6.test", 28)
        mapped = f"::ffff:{f4}"
        for version in (4, 5):
            for host, port in [(f4, tcp4), (mapped, tcp4), (f6, tcp6)]:
                tcp(mixed, host, port, version)
        client = SOCKS["start_client"](stack, 1)
        exchange = SOCKS["exchange"]
        target = SOCKS["target"]
        source = exchange(client, plain, domain(f4, udp4), b"numeric", origin=target(f4, udp4))
        assert exchange(client, mixed, domain(f6, udp6), b"IPv6", origin=target(f6, udp6)) == source
        assert exchange(client, plain, domain(mapped, udp4), b"mapped", origin=target(f4, udp4)) == source
        alias = FAKE["lease"](listen, "echo-alias.test", 1)
        assert alias != f4
        assert exchange(client, mixed, target(alias, udp4), b"alias", origin=target(f4, udp4)) == source
        entry = SOCKS["connection"](ctl, client)
        assert entry["metadata"]["dnsMode"] == "fake-ip" and entry["metadata"]["host"] == "echo.test"
        assert SOCKS["request"](ctl, "POST", "/cache/fakeip/flush")[0] == 204
        client.settimeout(0.25)
        SOCKS["no_reply"](client, mixed, b"\0\0\0" + domain(f4, udp4) + b"flushed")
        fresh = SOCKS["start_client"](stack, 0.25)
        SOCKS["no_reply"](fresh, mixed, b"\0\0\0" + domain(mapped, udp4) + b"expired")
        SOCKS["connection"](ctl, fresh, wanted=False)
        assert not fallback.exists() or not fallback.read_text()
    print(f"{binary}: SOCKS4a and SOCKS5 numeric domains, dual-stack UDP leases, "
          "mapped IPv4, first reverse lease and expiration passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.in_namespace:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                        *sys.argv[1:], "--in-namespace"], check=True, timeout=90,
                       env=dict(os.environ, MAHORO_UDP_PARENT_NET=os.readlink("/proc/self/ns/net")))
        return
    assert os.readlink("/proc/self/ns/net") != os.environ["MAHORO_UDP_PARENT_NET"]
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "-6", "address", "add", "2001:db8:172:1::1/64", "dev", "lo", "nodad"], check=True)
    with ExitStack() as stack:
        serving = SOCKS["serving"]
        upstream = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), FAKE["Upstream"])))
        tcp4 = stack.enter_context(serving(VISION["ThreadedTCPServer"]((LOOPBACK, 0), VISION["PlainEcho"])))
        tcp6 = stack.enter_context(serving(Echo6(("::1", 0), VISION["PlainEcho"])))
        udp4 = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), SOCKS["Echo"])))
        udp6 = stack.enter_context(serving(SOCKS["EchoV6"](("::1", 0), SOCKS["Echo"])))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), upstream, tcp4, tcp6, udp4, udp6)


if __name__ == "__main__":
    main()
