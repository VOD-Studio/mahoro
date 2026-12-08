#!/usr/bin/env python3
"""Compare the controller's configured DNS-over-HTTPS mount on loopback."""

import argparse
import base64
import http.client
from pathlib import Path
import runpy
import socket
import socketserver
import ssl
import struct


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
loopback_certificate = runpy.run_path(str(Path(__file__).with_name("proxy-provider-parity.py")))["loopback_certificate"]
LOOPBACK = dns["LOOPBACK"]
MOUNT = "/client/dns-query"
MEDIA_TYPE = "application/dns-message"
ORIGIN = "https://panel.example"
HEADERS = {"Content-Type": MEDIA_TYPE}


class Upstream(dns["Upstream"]):
    def handle(self):
        wire, server = self.request
        end = dns["name_end"](wire, 12)
        kind, _ = struct.unpack_from("!2H", wire, end)
        if kind != 16:
            return super().handle()
        records = []
        for letter in b"abcdefghijklmnopqr":
            text = bytes((160,)) + bytes((letter,)) * 160
            records.append(b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(text)) + text)
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0)
        server.sendto(header + wire[12:end + 4] + b"".join(records), self.client_address)


def exchange(port, method, path, body=None, headers=None, *, context=None):
    connection = (http.client.HTTPSConnection(LOOPBACK, port, timeout=7, context=context)
                  if context else http.client.HTTPConnection(LOOPBACK, port, timeout=7))
    try:
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        return (
            response.status,
            response.getheader("Content-Type"),
            response.getheader("Access-Control-Allow-Origin"),
            response.read(),
        )
    finally:
        connection.close()


def get_query(wire, path=MOUNT):
    return path + "?dns=" + base64.urlsafe_b64encode(wire).rstrip(b"=").decode()


def record(binary, upstream, certificate, key):
    port, mixed, tls_port = dns["free_ports"](3)
    config = f"""
mixed-port: {mixed}
log-level: warning
external-doh-server: {MOUNT}
external-controller-cors:
  allow-origins: [{ORIGIN}]
hosts:
  local.test: 192.0.2.14
dns:
  enable: true
  use-system-hosts: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ['upstream.test', 'missing.test']
  nameserver: [{LOOPBACK}:{upstream}]
  default-nameserver: [{LOOPBACK}:{upstream}]
"""
    cases = {}
    local = dns["question"]("local.test")
    fake = dns["question"]("fake.test")
    upstream_a = dns["question"]("upstream.test")
    missing = dns["question"]("missing.test")
    txt = dns["question"]("upstream.test", 16)
    edns = dns["question"]("upstream.test", 16, edns=8192)
    tls_config = f"""external-controller-tls: {LOOPBACK}:{tls_port}
tls:
  certificate: controller.pem
  private-key: controller-key.pem
"""
    tls_fixtures = {"controller.pem": certificate.read_bytes(), "controller-key.pem": key.read_bytes()}

    def check_packet(label, method, path, query, body=None, headers=None, *, context=None):
        status, media_type, origin, wire = exchange(
            tls_port if context else port, method, path, body, headers, context=context
        )
        assert (status, media_type) == (200, MEDIA_TYPE), (label, status, media_type, wire)
        flags, answers, extra = dns["decode"](wire, query)
        cases[label] = flags, sorted(answers), extra, origin
        limit = 2048 if query == edns else 512
        assert len(wire) <= limit, (label, len(wire), limit)
        return flags, answers, extra, origin

    with dns["daemon"](binary, config + tls_config, port, mixed, tls_fixtures):
        check_packet("public GET with CORS", "GET", get_query(local), local, headers={"Origin": ORIGIN})
        context = ssl.create_default_context(cafile=certificate)
        check_packet("HTTPS with certificate validation", "POST", MOUNT, local, local, HEADERS, context=context)
        check_packet("POST with wrong bearer", "POST", MOUNT, local, local,
                     dict(HEADERS, Authorization="Bearer incorrect"))
        check_packet("mount trailing slash", "GET", get_query(fake, MOUNT + "/"), fake)
        check_packet("mount descendant", "GET", get_query(upstream_a, MOUNT + "/nested"), upstream_a)
        check_packet("first query parameter", "GET", get_query(local) + "&dns=invalid!", local)
        check_packet("skip malformed query pairs", "GET", MOUNT + "?dns=bad%escape!;raw&" +
                     get_query(local).partition("?")[2], local)
        check_packet("upstream NXDOMAIN", "POST", MOUNT, missing, missing, HEADERS)
        check_packet("maximum POST body", "POST", MOUNT, local, local + bytes(65535), HEADERS)
        flags, answers, extra, _ = check_packet("EDNS capped at 2048", "POST", MOUNT, edns, edns, HEADERS)
        assert flags & 0x0200 and len(answers) == 11 and extra == [(41, 1232, 0x8000, b"")]
        flags, answers, extra, _ = check_packet("unadvertised buffer", "POST", MOUNT, txt, txt, HEADERS)
        assert flags & 0x0200 and len(answers) == 2 and not extra
        no_question = struct.pack("!6H", 0x6789, 0x0110, 1, 0, 0, 0)
        cases["header without question"] = exchange(port, "POST", MOUNT, no_question, HEADERS)
        with_cd = local[:2] + b"\x01\x10" + local[4:]
        check_packet("checking disabled", "POST", MOUNT, with_cd, with_cd, HEADERS)
        original_question = local[12:]
        multiple = local[:4] + b"\x00\x02" + local[6:] + original_question
        check_packet("multiple questions", "POST", MOUNT, local, multiple, HEADERS)
        cases["protected controller version"] = exchange(port, "GET", "/version")[:1]
        cases["unconfigured sibling route"] = exchange(port, "GET", get_query(local, MOUNT + "suffix"))
        cases["invalid content type"] = exchange(port, "POST", MOUNT, local,
                                                 {"Content-Type": MEDIA_TYPE + "; charset=UTF-8"})
        cases["missing content type"] = exchange(port, "POST", MOUNT, local)
        cases["invalid method"] = exchange(port, "PUT", MOUNT)
        cases["HEAD"] = exchange(port, "HEAD", MOUNT)
        cases["CORS preflight"] = exchange(port, "OPTIONS", MOUNT, headers={
            "Origin": ORIGIN, "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type",
        })
        for value in ("", "!", "AAAAA", "AAAA%0A!", "AA==", "AA+_"):
            cases[f"invalid GET wire {value!r}"] = exchange(port, "GET", MOUNT + "?dns=" + value)
        cases["short POST wire"] = exchange(port, "POST", MOUNT, b"\x01", HEADERS)
        cases["invalid name label"] = exchange(port, "POST", MOUNT, local[:12] + b"\x40", HEADERS)
        cases["truncated name label"] = exchange(port, "POST", MOUNT, local[:14], HEADERS)
        cases["incomplete question"] = exchange(port, "POST", MOUNT, local[:-1], HEADERS)

        disabled = config.replace("enable: true", "enable: false").replace(MOUNT, "/other-dns")
        assert dns["request"](port, "PUT", "/configs", {"payload": disabled})[0] == 204
        cases["DNS disabled on original mount"] = exchange(port, "GET", get_query(local))
        cases["DNS disabled before method validation"] = exchange(port, "PUT", MOUNT)
        cases["mount unchanged on reload"] = exchange(port, "GET", get_query(local, "/other-dns"))

        new_hosts = config.replace("192.0.2.14", "192.0.2.15")
        assert dns["request"](port, "PUT", "/configs", {"payload": new_hosts})[0] == 204
        check_packet("running resolver after reload", "GET", get_query(local), local)
    with dns["daemon"](binary, config.replace(MOUNT, MOUNT + "/"), port, mixed):
        cases["configured trailing slash excludes bare route"] = exchange(port, "GET", get_query(local))
        check_packet("configured trailing slash mount", "GET", get_query(local, MOUNT + "/"), local)
    with dns["daemon"](binary, config.replace(MOUNT, "client/dns-query"), port, mixed):
        cases["relative mount disabled"] = exchange(port, "GET", get_query(local))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with loopback_certificate() as (certificate, key), \
         dns["serving"](socketserver.ThreadingUDPServer((LOOPBACK, 0), Upstream)) as port:
        original = record(args.original, port, certificate, key)
        build = record(args.build, port, certificate, key)
    failures = 0
    for name, expected in original.items():
        if build[name] != expected:
            failures += 1
            print(f"FAIL {name}: expected {expected!r}, got {build[name]!r}")
    print(f"Controller DoH parity {len(original) - failures}/{len(original)}")
    return bool(failures)


if __name__ == "__main__":
    raise SystemExit(main())
