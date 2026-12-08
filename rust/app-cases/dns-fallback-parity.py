#!/usr/bin/env python3
"""Compare DNS fallback selection and query scheduling using local upstreams."""

import argparse
from collections import Counter
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
from pathlib import Path
import runpy
import socketserver
import struct
import subprocess
import tempfile
import time


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
LOOPBACK = dns["LOOPBACK"]


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        wire, socket = self.request
        end = dns["name_end"](wire, 12)
        name = wire[13:13 + wire[12]].decode()
        qtype, _ = struct.unpack_from("!2H", wire, end)
        server = self.server
        server.queries[name, qtype] += 1
        rcode = 0
        if qtype == 16:
            data = [b"\x04main" if server.primary else b"\x06backup"]
        elif qtype == 5:
            data = [] if server.primary else [b"\x06answer\x04test\0"]
        elif server.primary:
            time.sleep(0.06)
            if name == "broken":
                data, rcode = [], 2
            elif name == "empty":
                data = []
            elif name == "mixed":
                data = [ipaddress.ip_address(ip).packed for ip in ("192.0.2.2", "203.0.113.7")]
            elif qtype == 28:
                data = [ipaddress.ip_address("2001:db8:bad::8").packed]
            else:
                ip = {
                    "filtered": "203.0.113.6",
                    "matched-geo": "192.0.2.2",
                    "outside-geo": "100.64.0.8",
                    "private": "10.0.0.8",
                }.get(name, "192.0.2.2")
                data = [ipaddress.ip_address(ip).packed]
        else:
            ip = "198.51.100.8" if qtype == 1 else "2001:db8:600d::8"
            data = [ipaddress.ip_address(ip).packed]
        header = wire[:2] + struct.pack("!5H", 0x8180 | rcode, 1, len(data), 0, 0)
        records = b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(value)) + value
            for value in data
        )
        socket.sendto(header + wire[12:end + 4] + records, self.client_address)


def server(primary):
    instance = socketserver.UDPServer((LOOPBACK, 0), Upstream)
    instance.primary = primary
    instance.queries = Counter()
    return instance


def config_for(mixed, listen, primary, backup):
    return f"""
mixed-port: {mixed}
ipv6: true
log-level: warning
dns:
  enable: true
  ipv6: true
  listen: {LOOPBACK}:{listen}
  enhanced-mode: redir-host
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{primary}]
  default-nameserver: [{LOOPBACK}:{primary}]
  fallback: [{LOOPBACK}:{backup}]
  fallback-lazy-query: true
  nameserver-policy:
    pinned.test: [{LOOPBACK}:{primary}]
  fallback-filter:
    geoip: false
    domain: ['+.forced.test', pinned.test]
    ipcidr: [203.0.113.0/24, '2001:db8:bad::/48']
"""


def answer(listen, name, qtype=1):
    query = dns["question"](name + ".test", qtype)
    flags, answers, _ = dns["decode"](dns["wait_for_dns"](listen, query), query)
    assert flags & 15 == 0 and len(answers) == 1, (flags, answers)
    rdata = answers[0][-1]
    return rdata[1:].decode() if qtype == 16 else str(ipaddress.ip_address(rdata))


def exercise(binary, main, backup):
    ctl, mixed, listen = dns["free_ports"](3)
    config = config_for(mixed, listen, main.server_address[1], backup.server_address[1])
    main.queries.clear()
    backup.queries.clear()
    request = dns["request"]
    with dns["daemon"](binary, config, ctl, mixed):
        assert answer(listen, "healthy") == "192.0.2.2"
        assert backup.queries["healthy", 1] == 0
        assert answer(listen, "forced") == "198.51.100.8"
        assert answer(listen, "sub.forced") == "198.51.100.8"
        assert main.queries["forced", 1] == main.queries["sub", 1] == 0
        assert answer(listen, "pinned") == "192.0.2.2"
        assert backup.queries["pinned", 1] == 0
        for name in ("filtered", "mixed", "empty", "broken"):
            assert answer(listen, name) == "198.51.100.8"
            assert main.queries[name, 1] and backup.queries[name, 1], name
        assert answer(listen, "filtered6", 28) == "2001:db8:600d::8"
        assert answer(listen, "forced", 16) == "main"
        assert backup.queries["forced", 16] == 0
        cname = dns["question"]("alias.test", 5)
        _, records, _ = dns["decode"](dns["udp_query"](listen, cname), cname)
        assert [record[0] for record in records] == [5]
        assert main.queries["alias", 5] == backup.queries["alias", 5] == 1

        status, _, response = request(ctl, "GET", "/dns/query?name=filtered.test&type=A")
        assert status == 200 and response["Answer"][0]["data"] == "198.51.100.8", response
        assert backup.queries["filtered", 1] == 1
        invalid = config.replace("203.0.113.0/24", "broken-cidr")
        status, _, response = request(ctl, "PUT", "/configs", {"payload": invalid})
        assert status == 400 and "DNS FallbackIP[0] format error" in response["message"], response

        eager = config.replace("fallback-lazy-query: true", "fallback-lazy-query: false")
        assert request(ctl, "PUT", "/configs", {"payload": eager})[0] == 204
        assert answer(listen, "eager") == "192.0.2.2"
        assert backup.queries["eager", 1] == 1
        assert answer(listen, "mixed") == "198.51.100.8"

        synthetic = eager.replace(
            f"  fallback: [{LOOPBACK}:{backup.server_address[1]}]", "  fallback: [rcode://name_error]",
        )
        assert request(ctl, "PUT", "/configs", {"payload": synthetic})[0] == 204
        blocked = dns["question"]("empty.test")
        assert dns["decode"](dns["udp_query"](listen, blocked), blocked)[:2] == (0x8503, [])
    print(f"{binary}: DNS fallback priority, CIDRs and lazy/eager query parity passed")


def varint(value):
    output = bytearray()
    while value >= 128:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def proto_bytes(field, value):
    return varint((field << 3) | 2) + varint(len(value)) + value


def geo_fixtures():
    address = proto_bytes(1, ipaddress.ip_address("192.0.2.0").packed) + b"\x10\x18"
    geoip = proto_bytes(1, proto_bytes(1, b"CN") + proto_bytes(2, address))
    attribute = proto_bytes(1, b"fallback") + b"\x10\x01"
    tagged = b"\x08\x03" + proto_bytes(2, b"site.test") + proto_bytes(3, attribute)
    plain = b"\x08\x03" + proto_bytes(2, b"unmarked.test")
    geosite = proto_bytes(1, proto_bytes(1, b"CN") + proto_bytes(2, tagged) + proto_bytes(2, plain))
    return {"geoip.dat": geoip, "geosite.dat": geosite, "country.MMDB": country_db()}


def country_db():
    # One IPv4 node maps the upper half of the address space to CN.
    def string(value):
        return bytes((0x40 | len(value),)) + value.encode()

    def mapping(values):
        return bytes((0xE0 | len(values),)) + b"".join(
            string(key) + value for key, value in values.items()
        )

    data = mapping({"country": mapping({"iso_code": string("CN")})})
    metadata = mapping({
        "binary_format_major_version": b"\xa1\x02",
        "binary_format_minor_version": b"\xa1\x00",
        "build_epoch": b"\x01\x02\x01",
        "database_type": string("GeoIP2-Country"),
        "description": mapping({"en": string("DNS fallback fixture")}),
        "ip_version": b"\xa1\x04",
        "languages": b"\x01\x04" + string("en"),
        "node_count": b"\xc1\x01",
        "record_size": b"\xa1\x18",
    })
    return b"\0\0\x01\0\0\x11" + bytes(16) + data + b"\xab\xcd\xefMaxMind.com" + metadata


def exercise_geo(binary, main, backup):
    for mode in ("dat", "mmdb", "lan"):
        ctl, mixed, listen = dns["free_ports"](3)
        config = config_for(mixed, listen, main.server_address[1], backup.server_address[1])
        config = config.replace("    geoip: false", "    geoip: true")
        fixtures = {}
        if mode == "lan":
            config += "    geoip-code: lan\n"
        else:
            config = f"geodata-mode: {str(mode == 'dat').lower()}\n" + config
            config += "    geoip-code: CN\n    geosite: ['cn@fallback']\n"
            fixtures = geo_fixtures()
        main.queries.clear()
        backup.queries.clear()
        with dns["daemon"](binary, config, ctl, mixed, fixtures):
            assert answer(listen, "private") == "10.0.0.8"
            expected = "198.51.100.8" if mode == "lan" else "192.0.2.2"
            assert answer(listen, "matched-geo") == expected
            assert answer(listen, "outside-geo") == "198.51.100.8"
            if mode != "lan":
                assert answer(listen, "site") == "198.51.100.8"
                assert main.queries["site", 1] == 0
                assert answer(listen, "unmarked") == "192.0.2.2"
    print(f"{binary}: DNS fallback LAN, GeoIP.dat, MMDB and GeoSite attribute parity passed")


class GeodataSource(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.downloads[self.path] += 1
        if self.path == "/geoip":
            self.send_response(302)
            self.send_header("Location", "/geoip.dat")
            self.end_headers()
            return
        data = self.server.files.get(self.path)
        if data is None:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def exercise_download(binary, main, backup, assets, preserve_failed_file):
    ctl, mixed, listen = dns["free_ports"](3)
    base = config_for(mixed, listen, main.server_address[1], backup.server_address[1])
    port = assets.server_address[1]
    geodata = f"""
geodata-mode: true
geox-url:
  geoip: http://{LOOPBACK}:{port}/geoip
  mmdb: http://{LOOPBACK}:{port}/country.MMDB
  geosite: http://{LOOPBACK}:{port}/geosite.dat
"""
    configured = base.replace("    geoip: false", "    geoip: true\n    geosite: ['cn@fallback']")
    daemon = dns["daemon"]
    assets.downloads.clear()
    with tempfile.TemporaryDirectory(prefix="mahoro-dns-geodata-") as home:
        home = Path(home)
        with daemon(binary, geodata + base, ctl, mixed, home=home):
            assert not assets.downloads
            corrupt = home / "GeoIP.dat"
            corrupt.write_bytes(b"broken database")
            status, _, response = dns["request"](ctl, "PUT", "/configs", {"payload": geodata + configured})
            assert status == 204, response
            assert answer(listen, "site") == "198.51.100.8"
            assert answer(listen, "matched-geo") == "192.0.2.2"
            assert corrupt.read_bytes() == assets.files["/geoip.dat"]
            assert (home / "GeoSite.dat").read_bytes() == assets.files["/geosite.dat"]
            assert set(assets.downloads) == {"/geoip", "/geoip.dat", "/geosite.dat"}
        cached_counts = assets.downloads.copy()
        with daemon(binary, geodata + configured, ctl, mixed, home=home):
            assert answer(listen, "outside-geo") == "198.51.100.8"
            assert assets.downloads == cached_counts

    with tempfile.TemporaryDirectory(prefix="mahoro-dns-geodata-failure-") as home:
        corrupt = Path(home, "GeoIP.dat")
        corrupt.write_bytes(b"broken database")
        with daemon(binary, geodata + base, ctl, mixed, home=home):
            failed = geodata.replace(f":{port}/geoip", f":{port}/missing") + configured
            status, _, response = dns["request"](ctl, "PUT", "/configs", {"payload": failed})
            assert status == 400, response
            assert answer(listen, "healthy") == "192.0.2.2"
            assert assets.downloads["/missing"] == 1
            if preserve_failed_file:
                assert corrupt.read_bytes() == b"broken database"

    geo_mmdb = geodata.replace("geodata-mode: true", "geodata-mode: false")
    with tempfile.TemporaryDirectory(prefix="mahoro-dns-geodata-test-") as directory:
        path = Path(directory, "config.yaml")
        path.write_text(geo_mmdb + configured)
        outcome = subprocess.run(
            [binary, "-d", directory, "-f", str(path), "-t"],
            capture_output=True, text=True, timeout=15,
        )
        assert outcome.returncode == 0, (outcome.stdout, outcome.stderr)
        assert Path(directory, "geoip.metadb").read_bytes() == assets.files["/country.MMDB"]
        assert assets.downloads["/country.MMDB"] == 1
    print(f"{binary}: Geo data download, corruption recovery, reuse and config-test parity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        main, backup = server(primary=True), server(primary=False)
        stack.enter_context(dns["serving"](main))
        stack.enter_context(dns["serving"](backup))
        assets = ThreadingHTTPServer((LOOPBACK, 0), GeodataSource)
        assets.files = {"/" + filename: data for filename, data in geo_fixtures().items()}
        assets.downloads = Counter()
        stack.enter_context(dns["serving"](assets))
        for binary, preserve_failed_file in ((args.original, False), (args.build, True)):
            if binary:
                path = str(Path(binary).resolve())
                exercise(path, main, backup)
                exercise_geo(path, main, backup)
                exercise_download(path, main, backup, assets, preserve_failed_file)


if __name__ == "__main__":
    main()
