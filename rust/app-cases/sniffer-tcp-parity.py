#!/usr/bin/env python3
"""Compare configured TCP sniffing, destination overrides and relayed bytes."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import struct
import tempfile
import time


def helpers(name):
    return runpy.run_path(str(Path(__file__).with_name(f"{name}-parity.py")))


controller = helpers("controller")
socks = helpers("socks-udp")
dns = helpers("dns-listener")
geoip = helpers("geoip-routing")
fallback = helpers("dns-fallback")
LOOPBACK = controller["LOOPBACK"]
OTHER = "127.0.0.2"
ORIGINAL = "original.sniff.test"
SNIFFED = "observed.sniff.test"
MAPPED = "mapped.sniff.test"
MAPPED_IP = "192.0.2.123"
HTTP = f"GET / HTTP/1.1\r\nHost: {SNIFFED}\r\n\r\n".encode()


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(socket.inet_aton(self.server.server_address[0]))
        while data := self.request.recv(8192):
            self.request.sendall(data)


class DnsTarget(socketserver.BaseRequestHandler):
    def handle(self):
        wire, listener = self.request
        end = dns["name_end"](wire, 12) + 4
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(MAPPED_IP)
        listener.sendto(header + wire[12:end] + answer, self.client_address)


def client_hello():
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).wrap_bio(
        incoming, outgoing, server_hostname=SNIFFED,
    )
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        wire = outgoing.read()
    assert wire[0] == 0x16 and len(wire) == 5 + int.from_bytes(wire[3:5], "big"), wire.hex()
    return wire


def tls_record(kind, payload):
    return kind + len(payload).to_bytes(2, "big") + payload


def exchange(ctl, mixed, port, target, chunks, expected_ip, expected_rule):
    with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + socks["target"](target, port))
        assert socks["read"](client, 10).startswith(b"\x05\x00")
        for chunk in chunks:
            client.sendall(chunk)
            time.sleep(0.03)
        received_ip = socket.inet_ntoa(socks["read"](client, 4))
        assert received_ip == expected_ip, (received_ip, expected_ip)
        payload = b"".join(chunks)
        assert socks["read"](client, len(payload)) == payload
        status, _, snapshot = controller["request"](ctl, "GET", "/connections")
        source_port = str(client.getsockname()[1])
        connection, = [
            item for item in snapshot["connections"]
            if item["metadata"]["sourcePort"] == source_port
        ]
        assert status == 200 and connection["rulePayload"] == expected_rule, connection


def verify(binary, port, upstream):
    http = f"  sniff:\n    HTTP:\n      ports: [{port}]"
    hello = client_hello()
    split = tls_record(hello[:3], hello[5:8]) + tls_record(hello[:3], hello[8:])
    proto = fallback["proto_bytes"]
    site = proto(1, proto(1, b"CN") + proto(2, b"\x08\x03" + proto(2, SNIFFED.encode())))
    fixtures = {"geosite.dat": site, "geoip.dat": geoip["fixtures"]()["/geoip.dat"]}
    cases = [
        ("split-http", http, LOOPBACK, [HTTP[:2], HTTP[2:19], HTTP[19:]], OTHER, SNIFFED),
        ("rule-only", http + "\n      override-destination: false", LOOPBACK, [HTTP], LOOPBACK, SNIFFED),
        ("denied-port", "  sniff:\n    HTTP:\n      ports: [0]", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("unconfigured", "", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("pure-ip-disabled", http + "\n  parse-pure-ip: false", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("domain-default", http, ORIGINAL, [HTTP], LOOPBACK, ""),
        ("force-domain", http + f"\n  force-domain: [{ORIGINAL}]", ORIGINAL, [HTTP], OTHER, SNIFFED),
        ("skip-domain", http + "\n  skip-domain: ['+.sniff.test']", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("skip-source", http + "\n  skip-src-address: [127.0.0.0/8]", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("skip-destination", http + "\n  skip-dst-address: [127.0.0.0/8]", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("skip-domain-provider", http + "\n  skip-domain: ['rule-set:domains']", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("skip-destination-provider", http + "\n  skip-dst-address: ['rule-set:ips']", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("skip-geosite", http + "\n  skip-domain: ['geosite:cn']", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("skip-geoip", http + "\n  skip-src-address: ['geoip:cn']", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("force-dns-mapping", http, MAPPED_IP, [HTTP], OTHER, SNIFFED),
        ("dns-mapping-disabled", http + "\n  force-dns-mapping: false", MAPPED_IP, [HTTP], LOOPBACK, ""),
        ("legacy", f"  sniffing: [http]\n  port-whitelist: ['{port}-{port}']", LOOPBACK, [HTTP], OTHER, SNIFFED),
        ("split-tls", f"  sniff:\n    TLS:\n      ports: [{port}]", LOOPBACK,
         [split[:1], split[1:11], split[11:31], split[31:]], OTHER, SNIFFED),
        ("tls-only", f"  sniff:\n    TLS:\n      ports: [{port}]", LOOPBACK, [HTTP], LOOPBACK, ""),
        ("server-first", http, LOOPBACK, [], LOOPBACK, ""),
        ("failures", http, LOOPBACK, [HTTP], LOOPBACK, ""),
        ("toggle", http, LOOPBACK, [HTTP], OTHER, SNIFFED),
    ]
    for name, options, target, chunks, address, rule in cases:
        ctl, mixed, dns_port = controller["free_ports"](3)
        mapping = name in ("force-dns-mapping", "dns-mapping-disabled")
        dns_mode = f"""
dns:
  enable: true
  listen: {LOOPBACK}:{dns_port}
  enhanced-mode: redir-host
  use-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
""" if mapping else ""
        config = f"""
mixed-port: {mixed}
log-level: warning
geodata-mode: true
hosts:
  {ORIGINAL}: {LOOPBACK}
  {SNIFFED}: {OTHER}
  {MAPPED}: {LOOPBACK}
rule-providers:
  domains:
    type: inline
    behavior: domain
    payload: [{SNIFFED}]
  ips:
    type: inline
    behavior: ipcidr
    payload: [127.0.0.0/8]
sniffer:
  enable: true
{options}
{dns_mode}
rules:
  - DOMAIN,{SNIFFED},DIRECT
  - MATCH,DIRECT
"""
        try:
            with tempfile.TemporaryDirectory(prefix="mahoro-sniffer-") as directory:
                fallback_log = Path(directory, "fallback.log")
                env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}
                with controller["daemon"](binary, config, ctl, mixed, fixtures, env=env):
                    if mapping:
                        query = dns["question"](MAPPED)
                        _, answers, _ = dns["decode"](dns["wait_for_dns"](dns_port, query), query)
                        assert answers[0][3] == socket.inet_aton(MAPPED_IP), answers
                    if name == "failures":
                        for _ in range(6):
                            exchange(ctl, mixed, port, target, [b"raw payload"], LOOPBACK, "")
                    exchange(ctl, mixed, port, target, chunks, address, rule)
                    if name == "toggle":
                        request = controller["request"]
                        assert request(ctl, "PATCH", "/configs", {"sniffing": False})[0] == 204
                        exchange(ctl, mixed, port, target, chunks, LOOPBACK, "")
                        assert request(ctl, "PATCH", "/configs", {"sniffing": True})[0] == 204
                        exchange(ctl, mixed, port, target, chunks, address, rule)
                assert not fallback_log.exists() or not fallback_log.read_bytes(), binary
        except Exception as error:
            raise AssertionError(f"{binary}: {name}") from error
    print(f"{binary}: {len(cases)} TCP sniffing cases passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        serving = controller["serving"]
        port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)))
        stack.enter_context(serving(socketserver.ThreadingTCPServer((OTHER, port), Echo)))
        upstream = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), DnsTarget)))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), port, upstream)


if __name__ == "__main__":
    main()
