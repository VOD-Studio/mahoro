#!/usr/bin/env python3
"""Replay HTTP/2 CONNECT-IP using a local TUN peer in a Linux network namespace."""

import argparse
from contextlib import ExitStack, contextmanager
import base64
import fcntl
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
REFERENCE = ROOT / "reference/mihomo"
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
Gateway = runpy.run_path(str(CASES / "dialer-proxy-parity.py"))["Gateway"]
daemon, free_ports, read, request, serving, target = (
    socks[name] for name in ("daemon", "free_ports", "read", "request", "serving", "target")
)
LOOPBACK = "127.0.0.1"
NEAR = ("10.231.56.2", "fd87:4d2c:12::2")
FAR = ("10.231.56.1", "fd87:4d2c:12::1")


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        assert self.client_address[0] in NEAR, self.client_address
        while data := self.request.recv(8192):
            self.request.sendall(data)
        self.request.sendall(b"fin")


class TcpV6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


class TrackedGateway(Gateway):
    def handle(self):
        self.server.connections.append(self.client_address)
        try:
            super().handle()
        except ConnectionResetError:
            pass  # The reconnect case deliberately terminates a live relay.


class DnsReply(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        assert self.client_address[0] == NEAR[0], self.client_address
        end = wire.find(b"\0", 12) + 1
        kind = int.from_bytes(wire[end:end + 2], "big")
        question = wire[12:end + 4]
        name = b"\x04echo\x06masque\x04test\0"
        assert question[:-4].lower() == name, question
        answer = b""
        if kind == 1:
            address = socket.inet_aton(FAR[0])
            answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 30, len(address)) + address
        hdr = struct.pack("!HHHHH", 0x8180, 1, bool(answer), 0, 0)
        sock.sendto(wire[:2] + hdr + question + answer, self.client_address)
        self.server.queries.append(kind)


@contextmanager
def tun():
    # Use a packet interface only within the test namespace. The descriptor is passed to the relay.
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_CLOEXEC)
    try:
        result = fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", b"masque-test", 0x1001))
        name = result[:16].rstrip(b"\0").decode()
        subprocess.run(["ip", "addr", "add", FAR[0] + "/24", "dev", name], check=True)
        subprocess.run(["ip", "-6", "addr", "add", FAR[1] + "/64", "dev", name, "nodad"], check=True)
        subprocess.run(["ip", "link", "set", name, "up"], check=True)
        yield fd
    finally:
        os.close(fd)


def identity(directory, name, curve):
    cert, key, public = (directory / (name + ext) for ext in (".pem", ".key", ".der"))
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" + curve,
        "-nodes", "-days", "1", "-subj", "/CN=" + name, "-keyout", key, "-out", cert,
    ], check=True, capture_output=True)
    private = subprocess.check_output(["openssl", "ec", "-in", key, "-outform", "DER"], stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", public], check=True)
    return cert, key, public, base64.b64encode(private).decode()


@contextmanager
def relay(probe, server, client, fd, *, port=0, status=200, tls12=False, tls12_signature=None,
          empty_client_cert=False, authority=None, key_exchange=None, tls12_cipher=None):
    cert, key, _, _ = server
    with tempfile.TemporaryFile() as logs:
        args = [probe, "-cert", cert, "-key", key, "-client-spki", client[2],
                "-tun-fd", str(fd), "-port", str(port), "-status", str(status)]
        if tls12:
            args.append("-tls12")
        if tls12_signature:
            args.extend(("-tls12-signature", tls12_signature))
        if tls12_cipher:
            args.extend(("-tls12-cipher", str(tls12_cipher)))
        if empty_client_cert:
            args.append("-empty-client-cert")
        if authority:
            args.extend(("-authority", authority))
        if key_exchange:
            args.extend(("-key-exchange", str(key_exchange)))
        with subprocess.Popen(args, pass_fds=(fd,), stdout=subprocess.PIPE, stderr=logs) as process:
            try:
                line = process.stdout.readline()
                assert line, "MASQUE relay did not start"
                yield int(line), process
            except Exception:
                logs.seek(0)
                print(logs.read().decode(errors="replace"), flush=True)
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)


def open_tcp(mixed, address, port):
    stream = socket.create_connection((LOOPBACK, mixed), timeout=5)
    try:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + target(address, port))
        version, status, _, kind = read(stream, 4)
        assert version == 5 and kind in (1, 4)
        read(stream, (4 if kind == 1 else 16) + 2)
        return stream, status
    except BaseException:
        stream.close()
        raise


def exchange_tcp(mixed, address, port, *, accepted=True):
    wire, status = open_tcp(mixed, address, port)
    with wire:
        if not accepted:
            # SOCKS may acknowledge first, before dialing the outbound.
            if status == 0:
                try:
                    wire.sendall(b"reject")
                    assert not wire.recv(1), "rejected TLS connection carried traffic"
                except ConnectionResetError:
                    pass
            return
        assert status == 0, (address, status)
        payload = bytes(range(251)) * 132
        wire.sendall(payload)
        assert read(wire, len(payload)) == payload
        wire.shutdown(socket.SHUT_WR)
        assert read(wire, 3) == b"fin"


def config(mixed, port, client, server, *, upstream=None, **options):
    proxy = {"name": "Link", "type": "masque", "network": "h2", "server": LOOPBACK,
             "port": port, "private-key": client[3], "public-key": base64.b64encode(server[2].read_bytes()).decode(),
             "ip": NEAR[0], "ipv6": NEAR[1], "uri": "https://masque.example.test/some/path?query=1",
             "handshake-timeout": 3, "udp": True} | options
    proxies = [proxy]
    if upstream is not None:
        proxy["dialer-proxy"] = "Hop"
        proxies.append({"name": "Hop", "type": "http", "server": LOOPBACK, "port": upstream})
    return f"""mixed-port: {mixed}
find-process-mode: off
log-level: warning
proxies: {json.dumps(proxies)}
rules: ["MATCH,Link"]
"""


def exercise(binary, probe, client, server, foreign, fallback):
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with ExitStack() as stack:
        fd = stack.enter_context(tun())
        tcp4 = stack.enter_context(socketserver.ThreadingTCPServer((FAR[0], 0), TcpEcho))
        tcp6 = stack.enter_context(TcpV6((FAR[1], 0), TcpEcho))
        udp4 = stack.enter_context(socketserver.UDPServer((FAR[0], 0), socks["Echo"]))
        udp6 = stack.enter_context(socks["EchoV6"]((FAR[1], 0), socks["Echo"]))
        dns = stack.enter_context(socketserver.UDPServer((FAR[0], 0), DnsReply))
        dns.queries = []
        tcp_port, tcp6_port, udp_port, udp6_port, dns_port = (
            stack.enter_context(serving(service)) for service in (tcp4, tcp6, udp4, udp6, dns)
        )
        control, mixed = free_ports(2)
        with relay(probe, server, client, fd) as (port, process):
            gateway = stack.enter_context(socketserver.ThreadingTCPServer((LOOPBACK, 0), TrackedGateway))
            gateway.destination, gateway.forward, gateway.connections = f"{LOOPBACK}:{port}", port, []
            upstream = stack.enter_context(serving(gateway))
            body = config(mixed, port, client, server, upstream=upstream, **{
                "remote-dns-resolve": True, "dns": [f"udp://{FAR[0]}:{dns_port}"],
            })
            with daemon(binary, body, control, mixed, env=env):
                status, _, proxy = request(control, "GET", "/proxies/Link")
                assert (status, proxy["type"], proxy["udp"]) == (200, "Masque", True), proxy
                assert proxy["dialer-proxy"] == "Hop", proxy
                exchange_tcp(mixed, FAR[0], tcp_port)
                exchange_tcp(mixed, FAR[1], tcp6_port)
                exchange_tcp(mixed, "echo.masque.test", tcp_port)
                assert 1 in dns.queries, dns.queries
                client_udp = socks["start_client"](stack, seconds=5)
                socks["exchange"](client_udp, mixed, target(FAR[0], udp_port), b"\x00" * 1000)
                socks["exchange"](client_udp, mixed, target(FAR[1], udp6_port), b"ipv6")
                socks["exchange"](client_udp, mixed, target("echo.masque.test", udp_port), b"domain",
                                  origin=target(FAR[0], udp_port))
                assert process.stdout.readline().strip() == b"CONNECT"
                assert len(gateway.connections) == 1, gateway.connections
                process.terminate()
                process.wait(timeout=5)
                time.sleep(0.1)
                with relay(probe, server, client, fd, port=port) as (_, restarted):
                    exchange_tcp(mixed, FAR[0], tcp_port)
                    assert restarted.stdout.readline().strip() == b"CONNECT"
                    assert len(gateway.connections) == 2, gateway.connections

        for pinned, expected_client, allow_invalid, status, accepted in (
            (foreign, client, False, 200, False), (foreign, client, True, 200, True),
            (server, foreign, False, 200, False), (server, client, False, 403, False),
        ):
            control, mixed = free_ports(2)
            with relay(probe, server, expected_client, fd, status=status) as (port, _):
                body = config(mixed, port, client, pinned, **{"skip-cert-verify": allow_invalid})
                with daemon(binary, body, control, mixed, env=env):
                    exchange_tcp(mixed, FAR[0], tcp_port, accepted=accepted)

        for uri, authority in (
            ("http://masque.example.test:80", "masque.example.test:80"),
            ("https://masque.example.test:00443/path", "masque.example.test:00443"),
            ("https://MASQUE.example.test/path", "MASQUE.example.test:443"),
            ("https://[2001:db8::42]:443/path", "[2001:db8::42]:443"),
            ("https://[2001:db8::42]/path", "2001:db8::42:443"),
            ("https://[2001:0DB8:0000::0042]:/path", "2001:0DB8:0000::0042:443"),
            ("http://例子.test:80", "xn--fsqu00a.test:80"),
            ("https://masque.example.test:65536", "masque.example.test:65536"),
            ("https://[fe80::42%25eth0]:443", "[fe80::42%eth0]:443"),
            ("https://[fe80::42%25eth0]/path", "fe80::42%eth0:443"),
            ("https://[FE80:0::0042%25en%30]:00065536/path", "[FE80:0::0042%en0]:00065536"),
            ("https://[fe80::42%25en%30]:/path", "fe80::42%en0:443"),
        ):
            control, mixed = free_ports(2)
            with relay(probe, server, client, fd, authority=authority) as (port, _):
                body = config(mixed, port, client, server, uri=uri)
                with daemon(binary, body, control, mixed, env=env):
                    exchange_tcp(mixed, FAR[0], tcp_port)

    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: MASQUE HTTP/2 IPv4/IPv6 TCP and UDP, DNS, dialer-proxy, reconnect, mTLS, "
          "CONNECT status and URI authorities passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default=str(REFERENCE / "bin/mihomo"))
    parser.add_argument("--build", default=str(ROOT / "target/debug/mahoro"))
    parser.add_argument("--front-door")
    parser.add_argument("--curve", choices=("P-256", "P-384"), default="P-256")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-h2-") as directory:
        directory = Path(directory)
        probe = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", probe, CASES.parent / "fixtures/masque-h2-relay.go"],
                       cwd=REFERENCE, check=True, timeout=60)
        client = identity(directory, "client", args.curve)
        server = identity(directory, "relay-not-the-sni", args.curve)
        foreign = identity(directory, "wrong-pin", "P-384" if args.curve == "P-256" else "P-256")
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), probe, client, server, foreign, directory / "fallback.jsonl")


if __name__ == "__main__":
    main()
