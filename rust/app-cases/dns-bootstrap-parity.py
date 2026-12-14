#!/usr/bin/env python3
"""Replay encrypted DNS bootstrap, racing, and cache behavior."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
import socketserver
import struct
from time import monotonic


tls = runpy.run_path(str(Path(__file__).with_name("dns-tls-parity.py")))
direct = runpy.run_path(str(Path(__file__).with_name("direct-dns-parity.py")))
retry = tls["retry"]
routing = retry["routing"]
daemon, free_ports, request, serving, LOOPBACK = (
    tls[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
ANSWER, V6_ANSWER = "192.0.2.90", "192.0.2.91"


def bootstrap_reply(wire, counts):
    end = routing["dns"]["name_end"](wire, 12)
    label = wire[13:13 + wire[12]].decode().lower()
    kind, _ = struct.unpack_from("!2H", wire, end)
    counts[label, kind] += 1
    data = b""
    code = 3 if label in {"localhost", "missing"} else 0
    if label == "v6-only" and kind == 28:
        data = socket.inet_pton(socket.AF_INET6, "::1")
    elif label == "ipv4" and kind == 1:
        data = socket.inet_aton(LOOPBACK)
    header = wire[:2] + struct.pack("!5H", 0x8180 | code, 1, bool(data), 0, 0)
    rr = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data if data else b""
    return header + wire[12:end + 4] + rr


class BootstrapDot(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        read = retry["read"]
        size, = struct.unpack("!H", read(stream, 2))
        reply = bootstrap_reply(read(stream, size), self.server.queries)
        stream.sendall(struct.pack("!H", len(reply)) + reply)


class BootstrapDoh(tls["DnsHttp"]):
    def reply_dns(self, wire):
        reply = bootstrap_reply(wire, self.server.queries)
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Connection", "close")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


class Blackhole(socketserver.BaseRequestHandler):
    def handle(self):
        pass


class UdpV6(socketserver.UDPServer):
    address_family = socket.AF_INET6


def configuration(mixed, endpoint, bootstrap, certificate, ipv6=False, direct_endpoint=None):
    values = ", ".join(f"'{server}'" for server in bootstrap)
    config = f"""
mixed-port: {mixed}
ipv6: {str(ipv6).lower()}
log-level: warning
rules: ['MATCH,DIRECT']
dns:
  enable: true
  use-system-hosts: false
  nameserver: ['{endpoint}']
  default-nameserver: [{values}]
"""
    if direct_endpoint:
        config += f"  direct-nameserver: ['{direct_endpoint}']\n"
    return config + tls["tls_config"](certificate)


def check_cache(binary, endpoint, bootstrap, counts, certificate, direct_endpoint, peer):
    ctl, mixed = free_ports(2)
    counts.clear()
    config = configuration(mixed, endpoint, bootstrap, certificate, direct_endpoint=direct_endpoint)
    with daemon(binary, config, ctl, mixed), ThreadPoolExecutor(max_workers=4) as workers:
        direct["wait_for_tcp"](mixed, peer)
        started = monotonic()
        jobs = [
            workers.submit(retry["expect_answer"], ctl, f"concurrent-{i}.test", ANSWER)
            for i in range(4)
        ]
        for job in jobs:
            job.result()
        elapsed = monotonic() - started
        assert elapsed < 4, elapsed  # The silent upstream takes five seconds to time out.
        direct["expect_tcp"](mixed, "direct-cache.test", peer, LOOPBACK)
        assert counts == {("ipv4", 1): 1}, counts

        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        retry["expect_answer"](ctl, "concurrent-0.test", ANSWER)
        assert counts == {("ipv4", 1): 1}, counts

        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        retry["expect_answer"](ctl, "after-reload.test", ANSWER)
        assert counts == {("ipv4", 1): 2}, counts


def check_ipv6_and_failure(binary, port, doh, counts, certificate):
    ctl, mixed = free_ports(2)
    config = configuration(mixed, f"udp://v6-only.test:{port}", [doh], certificate, ipv6=True)
    with daemon(binary, config, ctl, mixed):
        retry["expect_answer"](ctl, "v6-bootstrap.test", V6_ANSWER)
        for name in ("localhost", "boot-alias.test"):
            local = configuration(mixed, f"udp://{name}:{port}", [doh], certificate)
            local += f"hosts:\n  boot-alias.test: boot-address.test\n  boot-address.test: {LOOPBACK}\n"
            result = request(ctl, "PUT", "/configs", {"payload": local})
            assert result[0] == 204, result
            retry["expect_answer"](ctl, "local-bootstrap.test", ANSWER)
        assert all((name, 1) not in counts for name in ("localhost", "boot-alias")), counts

        failing = configuration(mixed, f"udp://missing.test:{port}", [doh], certificate)
        assert request(ctl, "PUT", "/configs", {"payload": failing})[0] == 204
        status, _, result = request(ctl, "GET", "/dns/query?name=unresolved.test&type=A")
        assert status == 500 and "Answer" not in result, (status, result)
        assert counts["missing", 1] >= 1 and counts["missing", 28] == 0, counts


def check_scoped(binary, port, certificate):
    ctl, mixed = free_ports(2)
    bootstrap = UdpV6(("::1", 0), routing["UdpDns"])
    bootstrap.answer = LOOPBACK
    index = next((index for index, name in socket.if_nameindex() if name in ("lo", "lo0")), 1)
    with serving(bootstrap) as boot_port:
        scoped = f"udp://[::1%25{index}]"
        config = configuration(mixed, f"{scoped}:{port}", [f"{scoped}:{boot_port}"], certificate, ipv6=True)
        with daemon(binary, config, ctl, mixed):
            retry["expect_answer"](ctl, "scoped.test", V6_ANSWER)
            assert request(ctl, "PATCH", "/configs", {"ipv6": False})[0] == 204
            status, _, body = request(ctl, "GET", "/dns/query?name=disabled-scope.test&type=A")
            assert (status, body) == (500, {
                "message": "all DNS requests failed, first error: dns resolve failed: ip version error",
            }), (status, body)
            assert request(ctl, "PATCH", "/configs", {"ipv6": True})[0] == 204
            retry["expect_answer"](ctl, "enabled-scope.test", V6_ANSWER)
            by_name = config.replace(f"{scoped}:{port}", f"udp://ipv4.bootstrap.test:{port}")
            assert request(ctl, "PUT", "/configs", {"payload": by_name})[0] == 204
            retry["expect_answer"](ctl, "after-bootstrap.test", ANSWER)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        cert, key = stack.enter_context(tls["providers"]["loopback_certificate"]())
        dot = socketserver.ThreadingTCPServer((LOOPBACK, 0), BootstrapDot)
        doh = ThreadingHTTPServer((LOOPBACK, 0), BootstrapDoh)
        dot.queries, doh.queries = Counter(), Counter()
        dot_url = f"tls://{LOOPBACK}:{tls['secure'](stack, dot, cert, key, 'dot')}"
        doh_url = f"https://{LOOPBACK}:{tls['secure'](stack, doh, cert, key, 'http/1.1')}/dns-query"

        blackhole = socketserver.UDPServer((LOOPBACK, 0), Blackhole)
        slow = f"udp://{LOOPBACK}:{stack.enter_context(serving(blackhole))}"
        ipv4 = socketserver.UDPServer((LOOPBACK, 0), routing["UdpDns"])
        port = stack.enter_context(serving(ipv4))
        ipv6 = UdpV6(("::1", port), routing["UdpDns"])
        stack.enter_context(serving(ipv6))
        ipv4.answer, ipv6.answer = ANSWER, V6_ANSWER

        certificate = cert.read_text()
        endpoint = f"udp://ipv4.bootstrap.test:{port}"
        direct_dns = socketserver.UDPServer((LOOPBACK, 0), direct["Upstream"])
        direct_dns.answer = LOOPBACK
        direct_port = stack.enter_context(serving(direct_dns))
        direct_endpoint = f"udp://ipv4.bootstrap.test:{direct_port}"
        tcp_peer = socketserver.ThreadingTCPServer((LOOPBACK, 0), direct["TcpPeer"])
        peer = stack.enter_context(serving(tcp_peer))
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                for bootstrap, counts in (([slow, dot_url], dot.queries), ([doh_url], doh.queries)):
                    check_cache(binary, endpoint, bootstrap, counts, certificate, direct_endpoint, peer)
                check_ipv6_and_failure(binary, port, doh_url, doh.queries, certificate)
                check_scoped(binary, port, certificate)
                print(f"{binary}: encrypted bootstrap, racing, cache and scoped IPv6 passed")


if __name__ == "__main__":
    main()
