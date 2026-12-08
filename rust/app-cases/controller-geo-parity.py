#!/usr/bin/env python3
"""Verify manual Geo data refresh and its effect on running matchers."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
from http.server import ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
import socket
from threading import Event


asn = runpy.run_path(str(Path(__file__).with_name("asn-routing-parity.py")))
controller = asn["controller"]
fallback = asn["fallback"]
LOOPBACK = controller["LOOPBACK"]
ROUTES = ("/configs/geo", "/upgrade/geo")
connect = asn["connect"]
request = controller["request"]
proto_bytes = fallback["proto_bytes"]


class Archive(fallback["GeodataSource"]):
    def do_GET(self):
        if self.path == "/geosite.dat" and self.server.gate.is_set():
            self.server.started.set()
            if not self.server.resume.wait(timeout=4):
                return
        self.server.downloads[self.path] += 1
        data = self.server.files.get(self.path)
        if data is None:
            self.send_error(404)
            return
        etag = '"' + hashlib.sha256(data).hexdigest() + '"'
        if self.headers.get("If-None-Match") == etag:
            self.server.unchanged[self.path] += 1
            self.send_response(304)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", etag)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def site_database(suffix):
    def domain(name):
        return proto_bytes(2, b"\x08\x03" + proto_bytes(2, name.encode()))

    def site(name, *domains):
        return proto_bytes(1, proto_bytes(1, name.encode()) + b"".join(map(domain, domains)))

    return site("CN", f"site-{suffix}.test", f"fallback-{suffix}.test") + site(
        "POLICY", f"policy-{suffix}.test"
    )


def fixture(mode, new):
    suffix = "new" if new else "old"
    asn_id = 64513 if new else 64512
    result = {"GeoSite.dat": site_database(suffix), "ASN.mmdb": asn["database"]("GeoLite2-ASN", asn_id)}
    if mode == "dat":
        ip = socket.inet_aton("192.0.2.1" if new else LOOPBACK)
        cidr = proto_bytes(1, ip) + b"\x10\x20"
        country = proto_bytes(1, b"CN") + proto_bytes(2, cidr)
        if not new:
            dns_answer = proto_bytes(1, socket.inet_aton("100.64.0.8")) + b"\x10\x20"
            country += proto_bytes(2, dns_answer)
        result["GeoIP.dat"] = proto_bytes(1, country)
    else:
        mmdb = fallback["country_db"]()
        result["Country.mmdb"] = mmdb if new else mmdb[3:6] + mmdb[:3] + mmdb[6:]
    return result


def check_routing(mixed, target, listen, new, asn_blocked):
    expected = {"site-old": not new, "site-new": new, "ip": not new, "asn": asn_blocked}
    for host, blocked in expected.items():
        assert (connect(mixed, target, f"{host}.test") != 204) == blocked, (host, new)
    suffix = "new" if new else "old"
    assert fallback["answer"](listen, f"fallback-{suffix}") == "198.51.100.8"
    assert fallback["answer"](listen, f"policy-{suffix}") == "198.51.100.8"


def verify(binary, mode, path, panel, archive, primary, backup, env):
    ctl, mixed, listen = controller["free_ports"](3)
    config = f"""
mixed-port: {mixed}
log-level: warning
geodata-mode: {str(mode == "dat").lower()}
geox-url:
  asn: http://{LOOPBACK}:{archive.server_port}/asn.mmdb
  geoip: http://{LOOPBACK}:{archive.server_port}/geoip.dat
  mmdb: http://{LOOPBACK}:{archive.server_port}/country.mmdb
  geosite: http://{LOOPBACK}:{archive.server_port}/geosite.dat
hosts:
  site-old.test: {LOOPBACK}
  site-new.test: {LOOPBACK}
  ip.test: {LOOPBACK}
  asn.test: {LOOPBACK}
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  enhanced-mode: redir-host
  nameserver: [{LOOPBACK}:{primary}]
  default-nameserver: [{LOOPBACK}:{primary}]
  nameserver-policy:
    'geosite:policy': [{LOOPBACK}:{backup}]
  fallback: [{LOOPBACK}:{backup}]
  fallback-lazy-query: true
  fallback-filter:
    geoip: false
    geosite: [cn]
rules:
  - AND,((DOMAIN,site-old.test),(GEOSITE,cn)),REJECT
  - AND,((DOMAIN,site-new.test),(GEOSITE,cn)),REJECT
  - AND,((DOMAIN,ip.test),(SRC-GEOIP,cn)),REJECT
  - AND,((DOMAIN,asn.test),(SRC-IP-ASN,64512)),REJECT
  - MATCH,DIRECT
"""
    old, new = fixture(mode, False), fixture(mode, True)
    archive.files = {"/" + name.lower(): contents for name, contents in new.items()}
    archive.downloads.clear()
    other_path = next(route for route in ROUTES if route != path)
    target = panel.server_port
    with controller["daemon"](binary, config, ctl, mixed, old, env=env) as home:
        for route in ROUTES:
            assert request(ctl, "POST", route, auth=None)[0] == 401
            assert request(ctl, "GET", route)[0] == 405
        assert not archive.downloads
        check_routing(mixed, target, listen, False, True)
        archive.gate.set()
        archive.started.clear()
        archive.resume.clear()
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(request, ctl, "POST", path)
            try:
                assert archive.started.wait(3), first.result()
                assert request(ctl, "POST", other_path)[::2] == (
                    500, {"message": "GEO database is updating, skip"}
                )
            finally:
                archive.resume.set()
                archive.gate.clear()
            assert first.result()[0] == 204
        assert archive.downloads == {"/" + name.lower(): 1 for name in new}
        assert all((home / name).read_bytes() == data for name, data in new.items())
        check_routing(mixed, target, listen, True, False)

        archive.unchanged.clear()
        modified = {name: (home / name).stat().st_mtime_ns for name in new}
        assert request(ctl, "POST", path)[0] == 204
        assert archive.unchanged == {"/" + name.lower(): 1 for name in new}
        assert all((home / name).stat().st_mtime_ns == time for name, time in modified.items())

        archive.files["/geosite.dat"] = b"broken database"
        archive.files["/asn.mmdb"] = old["ASN.mmdb"]
        status, _, error = request(ctl, "POST", path)
        assert status == 500 and error["message"].startswith("invalid GeoSite database file:")
        assert all((home / name).read_bytes() == data for name, data in
                   dict(new, **{"ASN.mmdb": old["ASN.mmdb"]}).items())
        check_routing(mixed, target, listen, True, True)

        # Activation survives reloads that no longer reference the database.
        assert request(ctl, "PUT", "/configs", {"payload": config.split("hosts:", 1)[0]})[0] == 204
        archive.files = {"/" + name.lower(): contents for name, contents in new.items()}
        archive.downloads.clear()
        assert request(ctl, "POST", path)[0] == 204
        assert archive.downloads == {"/" + name.lower(): 1 for name in new}

    dns_only = config[:config.index("  nameserver-policy:")] + f"""
  fallback: [{LOOPBACK}:{backup}]
  fallback-lazy-query: true
  fallback-filter:
    geoip: true
"""
    archive.downloads.clear()
    with controller["daemon"](binary, dns_only, ctl, mixed, old, env=env):
        assert fallback["answer"](listen, "outside-geo") == "100.64.0.8"
        assert request(ctl, "POST", path)[0] == 204
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        assert fallback["answer"](listen, "outside-geo") == "198.51.100.8"
        assert archive.downloads == {"/geoip.dat" if mode == "dat" else "/country.mmdb": 1}

    archive.downloads.clear()
    with controller["daemon"](binary, f"mixed-port: {mixed}\n", ctl, mixed, old, env=env):
        assert request(ctl, "POST", path)[0] == 204
        assert not archive.downloads
    print(f"{binary}: {path} ({mode}) update, shared lock, live matchers and rollback passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    panel = ThreadingHTTPServer((LOOPBACK, 0), asn["geoip"]["site"]["Target"])
    archive = ThreadingHTTPServer((LOOPBACK, 0), Archive)
    archive.downloads = Counter()
    archive.unchanged = Counter()
    archive.gate, archive.started, archive.resume = Event(), Event(), Event()
    serve = controller["serving"]
    with serve(panel), serve(archive), serve(fallback["server"](True)) as primary, \
         serve(fallback["server"](False)) as backup:
        for binary in (args.original, args.build):
            if not binary:
                continue
            with TemporaryDirectory(prefix="mahoro-geo-controller-") as directory:
                fallback_log = Path(directory, "fallback.log")
                env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}
                for mode in ("dat", "mmdb"):
                    for path in ROUTES:
                        verify(binary, mode, path, panel, archive, primary, backup, env)
                assert not fallback_log.exists() or not fallback_log.read_bytes(), binary
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
