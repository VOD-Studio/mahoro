#!/usr/bin/env python3
"""Check GeoSite rules in the daemon's live proxy routing path."""

import argparse
from collections import Counter
import http.client
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import subprocess
import tempfile


fallback = runpy.run_path(str(Path(__file__).with_name("dns-fallback-parity.py")))
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
LOOPBACK = controller["LOOPBACK"]
request = controller["request"]


class Target(controller["Target"]):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()


def connect(port, target_port, host):
    client = http.client.HTTPConnection(LOOPBACK, port, timeout=3)
    try:
        client.request("GET", f"http://{host}:{target_port}/")
        return client.getresponse().status
    except (ConnectionResetError, http.client.RemoteDisconnected):
        return None
    finally:
        client.close()


def check_rules(binary, main, panel, archive):
    port, mixed = controller["free_ports"](2)
    body = f"""
mixed-port: {mixed}
log-level: warning
hosts:
  site.test: {LOOPBACK}
  unmarked.test: {LOOPBACK}
  missing.test: {LOOPBACK}
  nested.test: {LOOPBACK}
  subrule.test: {LOOPBACK}
geosite-matcher: {main}
geox-url:
  geosite: http://{LOOPBACK}:{archive.server_port}/geosite.dat
sub-rules:
  child:
    - GEOSITE,cn@nested,REJECT
rules:
  - GEOSITE,cn@fallback,REJECT
  - AND,((GEOSITE,cn@nested),(DOMAIN,nested.test)),REJECT
  - SUB-RULE,(DOMAIN,subrule.test),child
  - MATCH,DIRECT
"""
    port_file = archive.files["/geosite.dat"]
    archive.downloads.clear()
    with controller["daemon"](binary, body, port, mixed) as home:
        database = next(path for path in home.iterdir() if path.name.lower() == "geosite.dat")
        assert database.read_bytes() == port_file
        assert archive.downloads["/geosite.dat"] == 1
        target = panel.server_port
        for host in ("site.test", "nested.test", "subrule.test"):
            assert connect(mixed, target, host) != 204, host
        for host in ("unmarked.test", "missing.test"):
            assert connect(mixed, target, host) == 204, host
        status, _, rules = request(port, "GET", "/rules")
        assert status == 200 and rules["rules"][0]["payload"] == "cn@fallback"
        assert rules["rules"][0]["size"] == 1
        assert request(port, "PATCH", "/rules/disable", {"0": True})[0] == 204
        assert connect(mixed, target, "site.test") == 204
        assert connect(mixed, target, "subrule.test") != 204

        invalid = body.replace("cn@fallback", "nonexistent-list")
        status, _, response = request(port, "PUT", "/configs", {"payload": invalid})
        assert status == 400 and "nonexistent-list" in response["message"]
        assert connect(mixed, target, "site.test") == 204

    with tempfile.TemporaryDirectory(prefix="mahoro-geosite-test-") as directory:
        config = Path(directory, "config.yaml")
        config.write_text(body)
        archive.downloads.clear()
        checked = subprocess.run(
            [binary, "-d", directory, "-f", str(config), "-t"], capture_output=True, text=True,
        )
        assert checked.returncode == 0 and "test is successful" in checked.stdout, checked
        assert archive.downloads["/geosite.dat"] == 1
    print(f"{binary}: GeoSite routing, rule nesting, download, toggle and rollback ({main}) passed")


def fixture():
    proto_bytes = fallback["proto_bytes"]
    domains = []
    for name, tag in (("site", "fallback"), ("unmarked", ""), ("nested", "nested"), ("subrule", "nested")):
        domain = b"\x08\x03" + proto_bytes(2, f"{name}.test".encode())
        if tag:
            domain += proto_bytes(3, proto_bytes(1, tag.encode()) + b"\x10\x01")
        domains.append(proto_bytes(2, domain))
    return proto_bytes(1, proto_bytes(1, b"CN") + b"".join(domains))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    panel = ThreadingHTTPServer((LOOPBACK, 0), Target)
    archive = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    archive.files = {"/geosite.dat": fixture()}
    archive.downloads = Counter()
    with controller["serving"](panel), controller["serving"](archive):
        for binary in (args.original, args.build):
            for matcher in ("succinct", "mph"):
                check_rules(binary, matcher, panel, archive)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
