#!/usr/bin/env python3
"""Check Geo data used only by classical rule providers."""

import argparse
from collections import Counter
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import subprocess
import tempfile
import time


geo = runpy.run_path(str(Path(__file__).with_name("controller-geo-parity.py")))
controller = geo["controller"]
fallback = geo["fallback"]
LOOPBACK = controller["LOOPBACK"]
request = controller["request"]
connect = geo["connect"]


def await_rules(port, count, name="geodata"):
    for _ in range(150):
        status, _, value = request(port, "GET", "/providers/rules")
        if status == 200 and value["providers"][name]["ruleCount"] == count:
            return
        time.sleep(0.02)
    raise AssertionError(f"provider has {value!r}, expected {count} rules")


def verify(binary, source, panel, archive, primary, backup, deferred=False):
    ctl, mixed, listen = controller["free_ports"](3)
    address = f"http://{LOOPBACK}:{archive.server_port}"
    rules = [
        "GEOSITE,cn",
        "AND,((DOMAIN,ip.test),(SRC-GEOIP,cn))",
        "AND,((DOMAIN,asn.test),(SRC-IP-ASN,64512))",
        "GEOSITE,does-not-exist",
    ]
    payload = "".join(f'      - "{rule}"\n' for rule in rules)
    provider = {
        "inline": "    payload:\n" + payload,
        "file": "    path: class.yaml\n",
        "http": f"    url: {address}/class.yaml\n",
    }[source]
    initial = geo["fixture"]("dat", False)
    set_file = ("payload:\n" + payload).encode()
    archive.files = {"/" + name.lower(): data for name, data in initial.items()}
    initial_payload = b"payload:\n  - DOMAIN,ignored.test\n" if deferred else set_file
    archive.files["/class.yaml"] = initial_payload
    multiple = source == "http" and not deferred
    if multiple:
        archive.files["/class-alt.yaml"] = set_file
        provider += f"  auxiliary:\n    type: http\n    behavior: classical\n    url: {address}/class-alt.yaml\n"
    fixture = {"class.yaml": initial_payload} if source == "file" else {}
    archive.downloads.clear()

    config = f"""
mixed-port: {mixed}
log-level: warning
geodata-mode: true
geox-url:
  geoip: {address}/geoip.dat
  geosite: {address}/geosite.dat
  asn: {address}/asn.mmdb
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
    'rule-set:geodata': [{LOOPBACK}:{backup}]
rule-providers:
  geodata:
    type: {source}
    behavior: classical
{provider}rules:
  - RULE-SET,geodata,REJECT
  - MATCH,DIRECT
"""
    with controller["daemon"](binary, config, ctl, mixed, fixture) as home:
        if deferred:
            await_rules(ctl, 1)
            files = {path.name.lower() for path in home.iterdir()}
            assert not files.intersection(name.lower() for name in initial)
            assert connect(mixed, panel.server_port, "site-old.test") == 204
            if source == "file":
                path = home / "class.yaml"
                replacement = home / "pending.yaml"
                replacement.write_bytes(set_file)
                replacement.replace(path)
            else:
                archive.files["/class.yaml"] = set_file
                assert request(ctl, "PUT", "/providers/rules/geodata")[0] == 204
        await_rules(ctl, 3)
        if multiple:
            await_rules(ctl, 3, "auxiliary")
        for name in initial:
            assert archive.downloads["/" + name.lower()] == 1, archive.downloads
        target = panel.server_port
        for host in ("site-old", "ip", "asn"):
            assert connect(mixed, target, f"{host}.test") != 204, host
        assert connect(mixed, target, "site-new.test") == 204
        assert fallback["answer"](listen, "fallback-old") == "198.51.100.8"

        updated = geo["fixture"]("dat", True)
        archive.files.update({"/" + name.lower(): data for name, data in updated.items()})
        assert request(ctl, "POST", "/upgrade/geo")[0] == 204
        for host in ("site-old", "ip", "asn"):
            assert connect(mixed, target, f"{host}.test") == 204, host
        assert connect(mixed, target, "site-new.test") != 204
        assert fallback["answer"](listen, "fallback-new") == "198.51.100.8"

    if source == "inline":
        with tempfile.TemporaryDirectory(prefix="mahoro-geo-provider-test-") as directory:
            config_path = Path(directory, "config.yaml")
            config_path.write_text(config)
            archive.downloads.clear()
            checked = subprocess.run(
                [binary, "-d", directory, "-f", str(config_path), "-t"],
                capture_output=True, text=True, timeout=7,
            )
            assert checked.returncode == 0 and "test is successful" in checked.stdout, checked
            assert archive.downloads == {"/" + name.lower(): 1 for name in initial}
    when = "first refresh" if deferred else "startup"
    print(f"{binary}: {source} classical provider Geo data at {when} and refresh passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    panel = ThreadingHTTPServer((LOOPBACK, 0), geo["asn"]["geoip"]["site"]["Target"])
    archive = ThreadingHTTPServer((LOOPBACK, 0), fallback["GeodataSource"])
    archive.downloads = Counter()
    serve = controller["serving"]
    with serve(panel), serve(archive), serve(fallback["server"](True)) as primary, \
         serve(fallback["server"](False)) as backup:
        for binary in (args.original, args.build):
            for source in ("inline", "file", "http"):
                verify(binary, source, panel, archive, primary, backup)
            for source in ("file", "http"):
                verify(binary, source, panel, archive, primary, backup, deferred=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
