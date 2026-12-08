#!/usr/bin/env python3
"""Compare per-upstream DoT certificate verification."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import ssl
import struct


tls = runpy.run_path(str(Path(__file__).with_name("dns-tls-parity.py")))
daemon, free_ports, request, serving, LOOPBACK = (
    tls[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
routing = tls["retry"]["routing"]
ANSWER = tls["DOT"]
UPSTREAM_NAME = "upstream.test"
CERTIFICATE_NAME = "certificate.test"


class DnsTls(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        try:
            length, = struct.unpack("!H", routing["read"](stream, 2))
            query = routing["read"](stream, length)
        except (OSError, ValueError, struct.error):
            return
        label = query[13:13 + query[12]].decode()
        self.server.seen.append((label, stream.sni))
        answer = routing["response"](query, ANSWER)
        stream.sendall(struct.pack("!H", len(answer)) + answer)


def expect_answer(ctl, name):
    tls["retry"]["expect_answer"](ctl, name, ANSWER)


def expect_error(ctl, name):
    status, _, body = request(ctl, "GET", f"/dns/query?name={name}&type=A")
    assert status == 500 and "Answer" not in body, (name, status, body)


def config(mixed, port, options="", certificate=""):
    return f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
hosts:
  {UPSTREAM_NAME}: {LOOPBACK}
dns:
  enable: true
  use-system-hosts: false
  default-nameserver: [{LOOPBACK}]
  nameserver: ['tls://{UPSTREAM_NAME}:{port}{options}']
""" + (tls["tls_config"](certificate) if certificate else "")


def replace(ctl, payload):
    status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
    assert status == 204, (status, body)


def check_certificate_options(binary, upstream, certificate):
    ctl, mixed = free_ports(2)
    port = upstream.server_address[1]
    upstream.seen.clear()
    with daemon(binary, config(mixed, port, certificate=certificate), ctl, mixed):
        expect_error(ctl, "mismatched.test")
        replace(ctl, config(mixed, port, f"#name-cert-verify={CERTIFICATE_NAME}", certificate))
        expect_answer(ctl, "matching-override.test")

        replace(ctl, config(mixed, port, f"#name-cert-verify={CERTIFICATE_NAME}"))
        expect_error(ctl, "untrusted-override.test")
        replace(ctl, config(mixed, port, "#skip-cert-verify=true"))
        expect_answer(ctl, "skip.test")

        wrong_name = "#skip-cert-verify=true&name-cert-verify=wrong-name.test"
        replace(ctl, config(mixed, port, wrong_name, certificate))
        expect_error(ctl, "override-still-verifies.test")

    assert upstream.seen == [
        ("matching-override", UPSTREAM_NAME), ("skip", UPSTREAM_NAME),
    ], upstream.seen
    print(f"{binary}: DoT certificate name, SNI, trust and skip-cert-verify passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        cert, key = stack.enter_context(tls["providers"]["loopback_certificate"](CERTIFICATE_NAME))
        upstream = socketserver.ThreadingTCPServer((LOOPBACK, 0), DnsTls)
        upstream.seen = []
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.sni_callback = lambda stream, name, _: setattr(stream, "sni", name)
        upstream.socket = context.wrap_socket(upstream.socket, server_side=True)
        stack.enter_context(serving(upstream))
        certificate = cert.read_text()
        for binary in (args.original, args.build):
            if binary:
                check_certificate_options(str(Path(binary).resolve()), upstream, certificate)


if __name__ == "__main__":
    main()
