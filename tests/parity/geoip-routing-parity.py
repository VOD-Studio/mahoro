#!/usr/bin/env python3
"""Verify live GEOIP and SRC-GEOIP routing against fixture databases."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
import socketserver


site = runpy.run_path(str(Path(__file__).with_name("geosite-routing-parity.py")))
controller = site["controller"]
fallback = site["fallback"]
LOOPBACK = controller["LOOPBACK"]
request = controller["request"]
connect = site["connect"]


def verify(binary, mode, panel, archive, dns_port):
    port, mixed = controller["free_ports"](2)
    config = f"""
mixed-port: {mixed}
log-level: warning
geodata-mode: {str(mode == "dat").lower()}
geox-url:
  geoip: http://{LOOPBACK}:{archive.server_port}/geoip.dat
  mmdb: http://{LOOPBACK}:{archive.server_port}/country.mmdb
dns:
  enable: true
  enhanced-mode: redir-host
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{dns_port}]
  default-nameserver: [{LOOPBACK}:{dns_port}]
rules:
  - GEOIP,cn,REJECT,no-resolve
  - MATCH,DIRECT
"""
    target = panel.server_port
    archive.downloads.clear()
    with controller["daemon"](binary, config, port, mixed):
        assert archive.downloads == {"/geoip.dat" if mode == "dat" else "/country.mmdb": 1}
        assert connect(mixed, target, LOOPBACK) != 204
        assert connect(mixed, target, "direct.test") == 204
        status, _, data = request(port, "GET", "/rules")
        assert status == 200 and data["rules"][0]["size"] == int(mode == "dat"), data
        assert data["rules"][0]["type"] == "GeoIP", data

        resolving = config.replace(",no-resolve", "")
        assert request(port, "PUT", "/configs", {"payload": resolving})[0] == 204
        assert connect(mixed, target, "resolved.test") != 204
        source = config.replace("GEOIP,cn,REJECT,no-resolve", "SRC-GEOIP,cn,REJECT")
        assert request(port, "PUT", "/configs", {"payload": source})[0] == 204
        assert connect(mixed, target, "source.test") != 204
        status, _, data = request(port, "GET", "/rules")
        assert status == 200 and data["rules"][0]["type"] == "SrcGeoIP", data
        if mode == "dat":
            negated = source.replace("SRC-GEOIP,cn", "SRC-GEOIP,!cn")
            assert request(port, "PUT", "/configs", {"payload": negated})[0] == 204
            assert connect(mixed, target, "source.test") == 204

    archive.downloads.clear()
    lan = config.replace("GEOIP,cn,", "GEOIP,lan,")
    with controller["daemon"](binary, lan, port, mixed):
        assert connect(mixed, target, LOOPBACK) != 204
        assert connect(mixed, target, "direct.test") == 204
        assert not archive.downloads
        status, _, data = request(port, "GET", "/rules")
        assert status == 200 and data["rules"][0]["size"] == 0, data
    print(f"{binary}: {mode} GeoIP, source, no-resolve, reload and LAN routing passed")


def fixtures():
    proto_bytes = fallback["proto_bytes"]
    address = proto_bytes(1, socket.inet_aton(LOOPBACK)) + b"\x10\x20"
    geoip = proto_bytes(1, proto_bytes(1, b"CN") + proto_bytes(2, address))
    # Put the fixture's country record in the node's lower half to match loopback.
    reader = fallback["country_db"]()
    country = reader[3:6] + reader[:3] + reader[6:]
    return {"/geoip.dat": geoip, "/country.mmdb": country}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    panel = ThreadingHTTPServer((LOOPBACK, 0), site["Target"])
    archive = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    archive.files = fixtures()
    archive.downloads = Counter()
    upstream = socketserver.ThreadingUDPServer((LOOPBACK, 0), fallback["dns"]["Upstream"])
    with controller["serving"](panel), controller["serving"](archive), controller["serving"](upstream) as dns_port:
        for binary in (args.original, args.build):
            for mode in ("dat", "mmdb"):
                verify(binary, mode, panel, archive, dns_port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
