#!/usr/bin/env python3
"""Verify automatic Geo updates against local fixtures and file timestamps."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import runpy
import tempfile
from threading import Event
import time


geo = runpy.run_path(str(Path(__file__).with_name("controller-geo-parity.py")))
controller = geo["controller"]
fallback = geo["fallback"]
LOOPBACK = controller["LOOPBACK"]
request = controller["request"]
connect = geo["connect"]


class Archive(fallback["GeodataSource"]):
    def do_GET(self):
        self.server.hit.set()
        super().do_GET()


def verify(binary, mode, panel, archive):
    ctl, mixed = controller["free_ports"](2)
    enabled = "false" if mode == "disabled" else "true"
    interval = -1 if mode == "invalid" else 1
    config = f"""
mixed-port: {mixed}
log-level: warning
geo-auto-update: {enabled}
geo-update-interval: {interval}
geox-url:
  geosite: http://{LOOPBACK}:{archive.server_port}/geosite.dat
hosts:
  site-old.test: {LOOPBACK}
  site-new.test: {LOOPBACK}
rules:
  - GEOSITE,cn,REJECT
  - MATCH,DIRECT
"""
    before, after = geo["site_database"]("old"), geo["site_database"]("new")
    archive.files = {"/geosite.dat": b"invalid" if mode == "invalid-data" else after}
    archive.downloads.clear()
    archive.hit.clear()
    with tempfile.TemporaryDirectory(prefix="mahoro-geo-scheduler-") as directory:
        home = Path(directory)
        if mode == "absent":
            config = config[:config.index("rules:")] + "rules:\n  - MATCH,DIRECT\n"
        else:
            database = home / "GeoSite.dat"
            database.write_bytes(before)
            now = time.time()
            mtime = now if mode == "fresh" else now - 7200
            os.utime(database, (mtime, mtime))

        with controller["daemon"](binary, config, ctl, mixed, home=home):
            if mode in ("stale", "invalid-data"):
                assert archive.hit.wait(3), "automatic download was not started"
                if mode == "stale":
                    for _ in range(150):
                        if connect(mixed, panel.server_port, "site-old.test") == 204:
                            break
                        time.sleep(0.02)
                    else:
                        raise AssertionError("rules were not refreshed by the automatic update")
                    assert connect(mixed, panel.server_port, "site-new.test") != 204
                    assert database.read_bytes() == after
                else:
                    assert connect(mixed, panel.server_port, "site-old.test") != 204
                    assert connect(mixed, panel.server_port, "site-new.test") == 204
                    assert database.read_bytes() == before
                assert archive.downloads == {"/geosite.dat": 1}
            else:
                assert not archive.hit.wait(0.15)
                if mode != "absent":
                    assert connect(mixed, panel.server_port, "site-old.test") != 204
                    assert database.read_bytes() == before
            assert request(ctl, "GET", "/configs")[0] == 200
    print(f"{binary}: automatic Geo update ({mode}) passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    panel = ThreadingHTTPServer((LOOPBACK, 0), geo["asn"]["geoip"]["site"]["Target"])
    archive = ThreadingHTTPServer((LOOPBACK, 0), Archive)
    archive.hit = Event()
    archive.downloads = Counter()
    with controller["serving"](panel), controller["serving"](archive):
        for binary in (args.original, args.build):
            for mode in ("stale", "fresh", "disabled", "invalid", "absent", "invalid-data"):
                verify(binary, mode, panel, archive)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
