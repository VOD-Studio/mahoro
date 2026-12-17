#!/usr/bin/env python3
"""Compare TCP-based DNS upstream dialing after a multi-address bootstrap reply."""

import argparse
from collections import Counter
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
import socketserver
import struct


tls = runpy.run_path(str(Path(__file__).with_name("dns-tls-parity.py")))
retry = tls["retry"]
routing = retry["routing"]
daemon, free_ports, request, serving, LOOPBACK = (
    tls[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
REFUSED = "127.0.0.2"
ANSWER = "192.0.2.95"


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        end = routing["dns"]["name_end"](wire, 12)
        label = wire[13:13 + wire[12]]
        kind, dns_class = struct.unpack_from("!2H", wire, end)
        self.server.queries[label, kind] += 1
        addresses = []
        if kind == 1:
            addresses = [REFUSED] if label == b"dual" else [REFUSED, LOOPBACK]
        elif kind == 28 and label == b"dual":
            addresses = ["::1"]
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, len(addresses), 0, 0)
        answer = bytearray(header + wire[12:end + 4])
        for ip in addresses:
            data = socket.inet_pton(socket.AF_INET if kind == 1 else socket.AF_INET6, ip)
            answer += b"\xc0\x0c" + struct.pack("!HHIH", kind, dns_class, 60, len(data)) + data
        sock.sendto(answer, self.client_address)


class TcpV6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


def dns_config(mixed, bootstrap, endpoints, certificate):
    return f"""
mixed-port: {mixed}
ipv6: true
tcp-concurrent: false
log-level: warning
dns:
  enable: true
  use-system-hosts: false
  default-nameserver: [{LOOPBACK}:{bootstrap}]
  nameserver: ['tcp://multi.test:{endpoints['tcp']}']
  nameserver-policy:
    '+.tls.test': 'tls://multi.test:{endpoints['tls']}'
    '+.https.test': 'https://multi.test:{endpoints['https']}/dns-query'
    '+.retry.test': 'udp://multi.test:{endpoints['tcp']}'
    '+.dual.test': 'tcp://dual.test:{endpoints['dual']}'
""" + tls["tls_config"](certificate)


def exercise(binary, bootstrap, endpoints, certificate):
    ctl, mixed = free_ports(2)
    bootstrap.queries.clear()
    config = dns_config(mixed, bootstrap.server_address[1], endpoints, certificate)
    with daemon(binary, config, ctl, mixed):
        for name in ("serial.test", "retry.test", "tls.test", "https.test", "dual.test"):
            retry["expect_answer"](ctl, name, ANSWER)
        for key in ((b"multi", 1), (b"dual", 1), (b"dual", 28)):
            assert bootstrap.queries[key] == 1, bootstrap.queries
        assert bootstrap.queries[b"multi", 28] >= 1, bootstrap.queries

        result = request(ctl, "PATCH", "/configs", {"tcp-concurrent": True})
        assert result[0] == 204, result
        # Leave the first address's accept queue full so a serial dial cannot finish in time.
        with socket.socket() as listener:
            address = (REFUSED, endpoints["tcp"])
            listener.bind(address)
            listener.listen(0)
            with socket.create_connection(address, timeout=1):
                retry["expect_answer"](ctl, "parallel.test", ANSWER)
        retry["expect_answer"](ctl, "parallel.dual.test", ANSWER)

        result = request(ctl, "PATCH", "/configs", {"ipv6": False})
        assert result[0] == 204, result
        status, _, body = request(ctl, "GET", "/dns/query?name=disabled.dual.test&type=A")
        assert status == 500 and "Answer" not in body, (status, body)
    print(f"{binary}: DNS TCP, DoT, DoH, UDP-to-TCP retry and dual-stack dialing passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        cert, key = stack.enter_context(tls["providers"]["loopback_certificate"]("multi.test"))
        bootstrap = socketserver.UDPServer((LOOPBACK, 0), Bootstrap)
        bootstrap.queries = Counter()
        stack.enter_context(serving(bootstrap))

        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), retry["TcpDns"])
        dual = TcpV6(("::1", 0), retry["TcpDns"])
        dot = socketserver.ThreadingTCPServer((LOOPBACK, 0), retry["TcpDns"])
        doh = ThreadingHTTPServer((LOOPBACK, 0), tls["DnsHttp"])
        doh.graceful_shutdown = False
        for server in (tcp, dual, dot, doh):
            server.answer = ANSWER
            server.queries = Counter()
        tcp_port = stack.enter_context(serving(tcp))
        for ip in (LOOPBACK, REFUSED):
            udp = socketserver.UDPServer((ip, tcp_port), retry["UdpDns"])
            udp.queries = Counter()
            stack.enter_context(serving(udp))
        endpoints = {
            "tcp": tcp_port,
            "dual": stack.enter_context(serving(dual)),
            "tls": tls["secure"](stack, dot, cert, key, "dot"),
            "https": tls["secure"](stack, doh, cert, key, "http/1.1"),
        }
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), bootstrap, endpoints, cert.read_text())


if __name__ == "__main__":
    main()
