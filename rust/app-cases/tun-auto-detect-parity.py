#!/usr/bin/env python3
"""Compare Linux TUN automatic outbound interface selection in private namespaces."""

from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
dns = runpy.run_path(str(CASES / "dns-truncated-upstream-parity.py"))
certificate = runpy.run_path(str(CASES / "proxy-provider-parity.py"))["loopback_certificate"]
DNS_ANSWERS = {"A": "192.0.2.11", "B": "192.0.2.12"}
PREFIX_TARGET = "198.18.1.8"
DEFAULT_TARGET = "203.0.113.8"
TUN_TARGET = "198.18.0.2"
V6_PREFIX_TARGET = "2001:db8:1::8"
V6_DEFAULT_TARGET = "2001:db8:9::8"
V6_B = "2001:db8:2::8"
TARGETS = (PREFIX_TARGET, DEFAULT_TARGET, TUN_TARGET, V6_PREFIX_TARGET, V6_DEFAULT_TARGET)


def ip(*args):
    subprocess.run(["ip", *args], check=True)


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as reader:
            if payload := reader.read(5):
                self.request.sendall(self.server.tag + payload)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(self.server.tag + data, self.client_address)


class TcpServerV6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


class UdpServerV6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class DnsTls(socketserver.BaseRequestHandler):
    def handle(self):
        with self.request.makefile("rb") as reader:
            while header := reader.read(2):
                length, = struct.unpack("!H", header)
                query = reader.read(length)
                response = dns["routing"]["response"](query, self.server.answer)
                self.request.sendall(struct.pack("!H", len(response)) + response)


def peer(name, address, tag, port, dns_port, cert, key):
    print("ready", flush=True)
    assert sys.stdin.readline() == "start\n"
    ip("link", "set", "lo", "up")
    ip("link", "set", name, "up")
    ip("addr", "add", f"{address}/24", "dev", name)
    address_v6 = V6_PREFIX_TARGET if tag == "A" else V6_B
    ip("-6", "addr", "add", f"{address_v6}/64", "dev", name, "nodad")
    for target in TARGETS:
        if ":" in target:
            if target != address_v6:
                ip("-6", "addr", "add", f"{target}/128", "dev", name, "nodad")
        elif address != target:
            ip("addr", "add", f"{target}/32", "dev", name)
    with ExitStack() as stack:
        for target in TARGETS:
            tcp_type = TcpServerV6 if ":" in target else socketserver.ThreadingTCPServer
            udp_type = UdpServerV6 if ":" in target else socketserver.UDPServer
            tcp = tcp_type((target, port), TcpEcho)
            tcp.tag = tag.encode()
            port = stack.enter_context(socks["serving"](tcp))
            udp = udp_type((target, port), UdpEcho)
            udp.tag = tcp.tag
            stack.enter_context(socks["serving"](udp))
        tls = socketserver.ThreadingTCPServer((DEFAULT_TARGET, dns_port), DnsTls)
        tls.answer = DNS_ANSWERS[tag]
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        tls.socket = context.wrap_socket(tls.socket, server_side=True)
        dns_port = stack.enter_context(socks["serving"](tls))
        udp_dns = socketserver.UDPServer((DEFAULT_TARGET, dns_port), dns["routing"]["UdpDns"])
        udp_dns.answer = tls.answer
        stack.enter_context(socks["serving"](udp_dns))
        print(port, dns_port, flush=True)
        sys.stdin.read()


@contextmanager
def link(local, remote, local_ip, remote_ip, tag, cert, key, ports=(0, 0)):
    ip("link", "add", local, "type", "veth", "peer", "name", remote)
    args = ["unshare", "--net", sys.executable, __file__, "--peer", remote,
            remote_ip, tag, *map(str, ports), str(cert), str(key)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        def read():
            assert select.select([process.stdout], [], [], 5)[0], "peer unavailable"
            return process.stdout.readline()
        try:
            assert read().strip() == "ready"
            ip("link", "set", remote, "netns", str(process.pid))
            ip("link", "set", local, "up")
            ip("addr", "add", f"{local_ip}/24", "dev", local)
            local_v6 = "2001:db8:1::1" if tag == "A" else "2001:db8:2::1"
            ip("-6", "addr", "add", f"{local_v6}/64", "dev", local, "nodad")
            process.stdin.write("start\n")
            process.stdin.flush()
            yield tuple(map(int, read().split()))
        finally:
            process.stdin.close()
            process.wait(timeout=5)


def tcp_probe(mixed, target, port, *, refused=False):
    with socket.create_connection(("127.0.0.1", mixed), timeout=2) as stream:
        stream.sendall(b"\x05\x01\0")
        assert socks["read"](stream, 2) == b"\x05\0"
        stream.sendall(b"\x05\x01\0" + socks["target"](target, port))
        version = stream.recv(1)
        response = version + socks["read"](stream, 1) if version else b""
        if response != b"\x05\0":
            assert refused, response
            return None
        socks["read"](stream, 8)
        stream.sendall(b"probe")
        if refused:
            try:
                payload = stream.recv(6)
            except (ConnectionResetError, TimeoutError):
                payload = b""
            assert not payload, (target, payload)
            return None
        return socks["read"](stream, 6)


def udp_probe(mixed, target, port, *, refused=False):
    with ExitStack() as stack:
        client = socks["start_client"](stack)
        dst = socks["target"](target, port)
        client.sendto(b"\0\0\0" + dst + b"probe", ("127.0.0.1", mixed))
        try:
            reply, sender = client.recvfrom(128)
        except TimeoutError:
            if refused:
                return None
            raise
        assert not refused, (target, reply)
        assert sender == ("127.0.0.1", mixed) and reply.startswith(b"\0\0\0" + dst), reply
        return reply[3 + len(dst):]


def device_open():
    return subprocess.run(["ip", "link", "show", "probetun"], capture_output=True).returncode == 0


def reload(ctl, config, *, autodetect, enabled=True, interface=None):
    config["tun"].update({"enable": enabled, "auto-detect-interface": autodetect})
    if interface is None:
        config.pop("interface-name", None)
    else:
        config["interface-name"] = interface
    result = socks["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})
    assert result[0] == 204, result
    assert device_open() == enabled, config["tun"]


def same_path(mixed, port, target, tcp, udp):
    actual = (tcp_probe(mixed, target, port), udp_probe(mixed, target, port))
    expected = (tcp + b"probe", udp + b"probe")
    assert actual == expected, (target, actual, expected)


def default_via(interface, gateway, action="replace"):
    ip("route", action, "default", "via", gateway, "dev", interface)


def compare(binary, port, dns_port, loopback_port):
    default_via("routea", PREFIX_TARGET)
    ctl, mixed = socks["free_ports"](2)
    config = {
        "mode": "rule", "mixed-port": mixed, "log-level": "warning", "ipv6": True,
        "tun": {"enable": True, "device": "probetun", "stack": "mixed",
                "auto-route": False, "auto-detect-interface": False},
        "dns": {
            "enable": True,
            "nameserver": [f"tls://{DEFAULT_TARGET}:{dns_port}#skip-cert-verify=true"],
            "nameserver-policy": {"plain.test": f"udp://{DEFAULT_TARGET}:{dns_port}"},
        },
        "rules": ["MATCH,DIRECT"],
    }
    with tempfile.TemporaryDirectory(prefix="mahoro-tun-fallback-") as fallback_dir:
        fallback = Path(fallback_dir, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with socks["daemon"](binary, json.dumps(config), ctl, mixed, env=env):
            reload(ctl, config, autodetect=False)
            same_path(mixed, port, PREFIX_TARGET, b"B", b"B")
            same_path(mixed, port, DEFAULT_TARGET, b"B", b"B")
            same_path(mixed, port, TUN_TARGET, b"B", b"B")
            same_path(mixed, port, V6_PREFIX_TARGET, b"B", b"B")

            reload(ctl, config, autodetect=True)
            same_path(mixed, port, PREFIX_TARGET, b"A", b"A")
            same_path(mixed, port, DEFAULT_TARGET, b"A", b"A")
            same_path(mixed, port, TUN_TARGET, b"A", b"A")
            same_path(mixed, port, V6_PREFIX_TARGET, b"A", b"A")

            reload(ctl, config, autodetect=True, interface="routeb")
            same_path(mixed, port, PREFIX_TARGET, b"B", b"B")
            same_path(mixed, port, V6_PREFIX_TARGET, b"B", b"B")
            reload(ctl, config, autodetect=True)
            dns["expect_answer"](ctl, "cold.test", DNS_ANSWERS["A"])
            dns["expect_answer"](ctl, "warm.test", DNS_ANSWERS["A"])
            dns["expect_answer"](ctl, "plain.test", DNS_ANSWERS["A"])

            default_via("routeb", "198.18.2.8")
            deadline = time.monotonic() + 6
            while tcp_probe(mixed, DEFAULT_TARGET, port) != b"Bprobe":
                assert time.monotonic() < deadline, "default interface remained routea"
                time.sleep(0.2)
            same_path(mixed, port, DEFAULT_TARGET, b"B", b"B")
            same_path(mixed, port, PREFIX_TARGET, b"A", b"A")
            same_path(mixed, port, TUN_TARGET, b"B", b"B")
            dns["expect_answer"](ctl, "after-route.test", DNS_ANSWERS["B"])
            dns["expect_answer"](ctl, "warm.test", DNS_ANSWERS["A"])

            default_via("routeb", "198.18.2.8", "del")
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                try:
                    tcp_probe(mixed, DEFAULT_TARGET, port, refused=True)
                    break
                except AssertionError:
                    time.sleep(0.2)
            else:
                raise AssertionError("default interface remained routeb after route removal")
            udp_probe(mixed, DEFAULT_TARGET, port, refused=True)
            same_path(mixed, port, PREFIX_TARGET, b"A", b"A")
            same_path(mixed, loopback_port, "127.0.0.1", b"L", b"L")

            ip("-6", "route", "add", "default", "via", V6_PREFIX_TARGET, "dev", "routea")
            try:
                deadline = time.monotonic() + 6
                while time.monotonic() < deadline:
                    try:
                        same_path(mixed, port, V6_DEFAULT_TARGET, b"A", b"A")
                        break
                    except (AssertionError, OSError):
                        time.sleep(0.2)
                else:
                    raise AssertionError("IPv6-only default did not select routea")
                same_path(mixed, port, V6_PREFIX_TARGET, b"A", b"A")
                reload(ctl, config, autodetect=True, enabled=False)
                same_path(mixed, port, PREFIX_TARGET, b"B", b"B")
                same_path(mixed, port, V6_PREFIX_TARGET, b"B", b"B")
                same_path(mixed, port, V6_DEFAULT_TARGET, b"B", b"B")
            finally:
                ip("-6", "route", "del", "default", "via", V6_PREFIX_TARGET, "dev", "routea")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    assert not device_open()
    print(f"{binary}: Linux TUN automatic TCP, UDP and DNS interface selection matched", flush=True)


def isolated(binaries):
    ip("link", "set", "lo", "up")
    with ExitStack() as stack:
        cert, key = stack.enter_context(certificate())
        ports = stack.enter_context(link("routea", "peera", "198.18.1.1", PREFIX_TARGET, "A", cert, key))
        stack.enter_context(link("routeb", "peerb", "198.18.2.1", "198.18.2.8", "B", cert, key, ports))
        ip("route", "replace", f"{PREFIX_TARGET}/32", "dev", "routeb", "src", "198.18.2.1")
        for target in (DEFAULT_TARGET, TUN_TARGET):
            ip("route", "replace", f"{target}/32", "via", "198.18.2.8", "dev", "routeb")
        ip("-6", "route", "replace", f"{V6_PREFIX_TARGET}/128", "dev", "routeb", "src", "2001:db8:2::1")
        ip("-6", "route", "replace", f"{V6_DEFAULT_TARGET}/128", "via", V6_B, "dev", "routeb")
        tcp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), TcpEcho)
        tcp.tag = b"L"
        loopback_port = stack.enter_context(socks["serving"](tcp))
        udp = socketserver.UDPServer(("127.0.0.1", loopback_port), UdpEcho)
        udp.tag = tcp.tag
        stack.enter_context(socks["serving"](udp))
        for binary in binaries:
            compare(binary, *ports, loopback_port)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--peer", name, address, tag, port, dns_port, cert, key]:
            peer(name, address, tag, int(port), int(dns_port), cert, key)
        case ["--isolated", *binaries]:
            isolated(binaries)
        case [*binaries] if binaries:
            subprocess.run([
                "unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                "--isolated", *[str(Path(binary).resolve()) for binary in binaries],
            ], check=True)
        case _:
            sys.exit(f"usage: {sys.argv[0]} BINARIES...")
