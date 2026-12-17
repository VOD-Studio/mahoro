#!/usr/bin/env python3
"""Verify live ASN routing and connection metadata with local MMDB fixtures."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import socketserver
import struct
import time


geoip = runpy.run_path(str(Path(__file__).with_name("geoip-routing-parity.py")))
controller = geoip["controller"]
fallback = geoip["fallback"]
LOOPBACK = controller["LOOPBACK"]
request = controller["request"]
connect = geoip["connect"]


def database(kind, asn=64512):
    def string(value):
        data = value.encode()
        if len(data) < 29:
            return bytes((0x40 | len(data),)) + data
        return bytes((0x5D, len(data) - 29)) + data

    def mapping(values):
        return bytes((0xE0 | len(values),)) + b"".join(
            string(key) + value for key, value in values.items()
        )

    if kind == "GeoLite2-ASN":
        fields = {
            "autonomous_system_number": b"\xc2" + struct.pack("!H", asn),
            "autonomous_system_organization": string("Loopback Fixture"),
        }
    else:
        fields = {"asn": string(f"AS{asn}"), "name": string("Loopback Fixture")}
    data = mapping(fields)
    metadata = mapping({
        "binary_format_major_version": b"\xa1\x02",
        "binary_format_minor_version": b"\xa1\x00",
        "build_epoch": b"\x01\x02\x01",
        "database_type": string(kind),
        "description": mapping({"en": string("ASN fixture")}),
        "ip_version": b"\xa1\x04",
        "languages": b"\x01\x04" + string("en"),
        "node_count": b"\xc1\x01",
        "record_size": b"\xa1\x18",
    })
    return b"\0\0\x11\0\0\x01" + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + metadata


def assert_connection(port, mixed, target, field, rule):
    with controller["proxy_client"](mixed, target, "http"):
        for _ in range(100):
            status, _, snapshot = request(port, "GET", "/connections")
            assert status == 200
            item = next((entry for entry in snapshot["connections"] or [] if entry["rule"] == rule),
                        None)
            if item is not None:
                assert item["rulePayload"] == "64512"
                assert item["metadata"][field] == "64512 Loopback Fixture", item
                return
            time.sleep(0.02)
    raise AssertionError(f"connection through {rule} is missing")


def verify(binary, kind, panel, archive, dns_port):
    port, mixed = controller["free_ports"](2)
    config = f"""
mixed-port: {mixed}
log-level: warning
geox-url:
  asn: http://{LOOPBACK}:{archive.server_port}/asn.mmdb
dns:
  enable: true
  enhanced-mode: redir-host
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{dns_port}]
  default-nameserver: [{LOOPBACK}:{dns_port}]
rules:
  - IP-ASN,64512,DIRECT,no-resolve
  - MATCH,REJECT
"""
    target = panel.server_port
    archive.files = {"/asn.mmdb": database(kind)}
    archive.downloads.clear()
    with controller["daemon"](binary, config, port, mixed) as home:
        assert archive.downloads == {"/asn.mmdb": 1}
        path = next(path for path in home.iterdir() if path.name.lower() == "asn.mmdb")
        assert path.read_bytes() == archive.files["/asn.mmdb"]
        assert connect(mixed, target, LOOPBACK) == 204
        assert connect(mixed, target, "no-resolve.test") != 204
        assert_connection(port, mixed, target, "destinationIPASN", "IPASN")

        resolving = config.replace(",no-resolve", "")
        assert request(port, "PUT", "/configs", {"payload": resolving})[0] == 204
        assert connect(mixed, target, "resolve.test") == 204
        source = resolving.replace("IP-ASN", "SRC-IP-ASN")
        assert request(port, "PUT", "/configs", {"payload": source})[0] == 204
        assert connect(mixed, target, "source.test") == 204
        assert_connection(port, mixed, target, "sourceIPASN", "SrcIPASN")

        unmatched = source.replace("64512", "64513")
        assert request(port, "PUT", "/configs", {"payload": unmatched})[0] == 204
        assert connect(mixed, target, LOOPBACK) != 204
        prefixed = source.replace("64512", "AS64512")
        assert request(port, "PUT", "/configs", {"payload": prefixed})[0] == 204
        assert connect(mixed, target, LOOPBACK) != 204
        assert archive.downloads == {"/asn.mmdb": 1}
    print(f"{binary}: {kind} ASN source, destination, no-resolve and connection metadata passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    panel = ThreadingHTTPServer((LOOPBACK, 0), geoip["site"]["Target"])
    archive = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    archive.downloads = Counter()
    upstream = socketserver.ThreadingUDPServer((LOOPBACK, 0), fallback["dns"]["Upstream"])
    with controller["serving"](panel), controller["serving"](archive), controller["serving"](upstream) as dns_port:
        for binary in (args.original, args.build):
            for kind in ("GeoLite2-ASN", "ipinfo generic_asn_free.mmdb"):
                verify(binary, kind, panel, archive, dns_port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
