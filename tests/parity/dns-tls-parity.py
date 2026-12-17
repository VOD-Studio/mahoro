#!/usr/bin/env python3
"""Compare certificate trust for the daemon's DoT and DoH upstreams."""

import argparse
import base64
from collections import Counter
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import runpy
import socketserver
import ssl
import textwrap
from urllib.parse import parse_qs, urlsplit


retry = runpy.run_path(str(Path(__file__).with_name("dns-truncated-upstream-parity.py")))
providers = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))
daemon, free_ports, request, serving, LOOPBACK = (
    retry[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
DOT, DOH = "192.0.2.80", "192.0.2.81"


class DnsHttp(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urlsplit(self.path)
        assert url.path == "/dns-query", self.path
        encoded = parse_qs(url.query)["dns"][0]
        self.reply_dns(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))

    def do_POST(self):
        assert self.path == "/dns-query", self.path
        assert self.headers["Content-Type"] == "application/dns-message"
        wire = self.rfile.read(int(self.headers["Content-Length"]))
        self.reply_dns(wire)

    def reply_dns(self, wire):
        response = retry["routing"]["response"](wire, self.server.answer)
        self.server.queries["https"] += 1
        label = wire[13:13 + wire[12]].lower()
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        if label == b"chunked":
            self.close_connection = False
            self.send_header("Connection", "keep-alive")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Trailer", "X-Fixture")
            self.end_headers()
            for chunk in (response[:19], response[19:]):
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\nX-Fixture: clean\r\n\r\n")
        else:
            self.close_connection = True
            self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(response) + (label == b"incomplete")))
            self.end_headers()
            self.wfile.write(response)
        if self.server.graceful_shutdown:
            self.wfile.flush()
            self.connection.settimeout(2)
            try:
                self.connection.unwrap()
            except OSError:
                pass

    def log_message(self, *_):
        pass


def secure(stack, server, cert, key, alpn):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols([alpn])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    return stack.enter_context(serving(server))


def tls_config(certificate):
    return "tls:\n  custom-certifactes:\n    - |\n" + textwrap.indent(certificate, "      ")


def check_trust(binary, dot, doh, certificate):
    ctl, mixed = free_ports(2)
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
dns:
  enable: true
  nameserver: ['tls://{LOOPBACK}:{dot}']
  nameserver-policy:
    '+.https.test': https://{LOOPBACK}:{doh}/dns-query
"""
    with daemon(binary, config, ctl, mixed):
        for name in ("untrusted.test", "untrusted.https.test"):
            status, _, result = request(ctl, "GET", f"/dns/query?name={name}&type=A")
            assert status == 500 and "Answer" not in result, (status, result)

        # An invalid entry must leave the other custom certificates usable.
        trusted = config + tls_config(certificate) + "    - invalid-certificate\n"
        assert request(ctl, "PUT", "/configs", {"payload": trusted})[0] == 204
        retry["expect_answer"](ctl, "trusted.test", DOT)
        retry["expect_answer"](ctl, "trusted.https.test", DOH)

        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        status, _, result = request(ctl, "GET", "/dns/query?name=trusted.https.test&type=A")
        assert status == 500 and "Answer" not in result, (status, result)
    print(f"{binary}: DoT/DoH trust, invalid certificate entries and trust reload passed")


def check_http_framing(binary, doh, certificate):
    ctl, mixed = free_ports(2)
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
dns:
  enable: true
  nameserver: ['https://{LOOPBACK}:{doh}/dns-query']
""" + tls_config(certificate)
    with daemon(binary, config, ctl, mixed):
        retry["expect_answer"](ctl, "length.test", DOH)
        retry["expect_answer"](ctl, "chunked.test", DOH)
        status, _, result = request(ctl, "GET", "/dns/query?name=incomplete.test&type=A")
        assert status == 500 and "Answer" not in result, (status, result)
    print(f"{binary}: DoH Content-Length, chunked keep-alive and incomplete body passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        cert, key = stack.enter_context(providers["loopback_certificate"]())
        dot = socketserver.ThreadingTCPServer((LOOPBACK, 0), retry["TcpDns"])
        dot.answer, dot.queries = DOT, Counter()
        doh = ThreadingHTTPServer((LOOPBACK, 0), DnsHttp)
        doh.answer, doh.queries = DOH, Counter()
        doh.graceful_shutdown = True
        dot_port = secure(stack, dot, cert, key, "dot")
        doh_port = secure(stack, doh, cert, key, "http/1.1")
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                doh.graceful_shutdown = True
                check_trust(binary, dot_port, doh_port, cert.read_text())
                doh.graceful_shutdown = False
                check_http_framing(binary, doh_port, cert.read_text())


if __name__ == "__main__":
    main()
