#!/usr/bin/env python3
"""Compare EasyTier MagicDNS replies and reloads with pinned Mihomo on a private overlay."""

import argparse
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse


CASES = Path(__file__).resolve().parent
overlay = runpy.run_path(str(CASES / "easytier-parity.py"))
listener = runpy.run_path(str(CASES / "dns-listener-parity.py"))
ROOT = overlay["ROOT"]
LOOPBACK = overlay["LOOPBACK"]
daemon = overlay["daemon"]
free_ports = overlay["free_ports"]
request = overlay["request"]
until = overlay["until"]


def server_config(mixed, peer, port):
    config = json.loads(overlay["server_config"](mixed, peer))
    config.update(dns_config(port, "easytier://et"))
    return json.dumps(config)


def client_config(mixed, peer, port, relay, *, provider=False, hostname="node-b", upstream="ET://MiXeD"):
    config = json.loads(overlay["client_config"](mixed, peer, relay))
    name = "猫" if provider else "MiXeD"
    config["proxies"][0].update({"name": name, "hostname": hostname, "tld-dns-zone": "LAB.NET."})
    config["rules"] = ["MATCH,DIRECT"]
    if provider:
        config["proxy-providers"] = {"source": {"type": "inline", "payload": [config["proxies"].pop(0)]}}
    config.update(dns_config(port, upstream))
    return json.dumps(config)


def dns_config(port, upstream):
    return {"ipv6": True, "dns": {
        "enable": True, "ipv6": True, "enhanced-mode": "redir-host", "listen": f"{LOOPBACK}:{port}",
        "default-nameserver": [f"{LOOPBACK}:1"], "nameserver": [upstream],
    }}


def query(ctl, name, kind):
    encoded = urllib.parse.urlencode({"name": name, "type": kind})
    status, _, body = request(ctl, "GET", f"/dns/query?{encoded}")
    return status, body


def answer(ctl, name, kind, rcode, data=None, *, fresh=True):
    status, body = query(ctl, name, kind)
    assert status == 200 and body["Status"] == rcode, (name, kind, status, body)
    assert body["RD"] and body["RA"], body
    records = body.get("Answer", [])
    assert [record["data"] for record in records] == ([] if data is None else [data]), body
    if fresh:
        assert all(record["TTL"] == 60 for record in records), body
    return body


def ready_answer(ctl, name, address):
    body = until(time.monotonic() + 25, lambda: answer(ctl, name, "A", 0, address, fresh=False))
    if body["Answer"][0]["TTL"] != 60:
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        return answer(ctl, name, "A", 0, address)
    return body


def wire_answer(port, tcp):
    wire = listener["question"]("node-b", identifier=0x1200 + tcp)
    if tcp:
        with socket.create_connection((LOOPBACK, port), timeout=3) as stream:
            reply = listener["tcp_query"](stream, wire)
    else:
        reply = listener["udp_query"](port, wire)
    flags, records, extra = listener["decode"](reply, wire)
    assert flags & 0xF == 0 and not extra, (flags, extra)
    assert len(records) == 1 and records[0][:2] == (1, 1), records
    assert records[0][3] == socket.inet_aton("10.144.0.2"), records
    return flags, records[0][:2]


def exchange(original, binary):
    a_ctl, a_mixed, a_dns, listen, r_ctl, relay, b_ctl, b_mixed, b_dns = free_ports(9)
    with daemon(original, server_config(a_mixed, listen, a_dns), a_ctl, a_mixed):
        ready_answer(a_ctl, "node-a", "10.144.0.1")
        with daemon(original, overlay["relay_config"](relay), r_ctl, relay):
            with daemon(binary, client_config(b_mixed, listen, b_dns, relay), b_ctl, b_mixed) as home:
                assert not Path(home, "easytier", "MiXeD", "instance_id").exists()
                report = [ready_answer(b_ctl, "NoDe-B.LAB.NET", "10.144.0.2")]
                assert Path(home, "easytier", "MiXeD", "instance_id").is_file()
                report.append(ready_answer(b_ctl, "node-a.lab.net", "10.144.0.1"))
                report.append(answer(b_ctl, "2.0.144.10.IN-ADDR.ARPA", "PTR", 0, "node-b.lab.net."))
                report.append(answer(b_ctl, "1.0.144.10.in-addr.arpa", "PTR", 0, "node-a.lab.net."))
                report.append(answer(b_ctl, "node-b.lab.net", "AAAA", 0))
                report.append(answer(b_ctl, "node-b.lab.net", "MX", 0))
                report.append(answer(b_ctl, "unknown.lab.net", "A", 3))
                report.append(answer(b_ctl, "0.0.144.10.in-addr.arpa", "PTR", 3))
                report.append(answer(b_ctl, "node-b.lab.net", "PTR", 3))
                report.extend((wire_answer(b_dns, False), wire_answer(b_dns, True)))

                _, _, connections = request(r_ctl, "GET", "/connections")
                assert connections["uploadTotal"] > 0 and connections["downloadTotal"] > 0, connections

                for missing in ("missing", "up", "mixed"):
                    config = client_config(b_mixed, listen, b_dns, relay, upstream=f"et://{missing}")
                    assert request(b_ctl, "PUT", "/configs", {"payload": config})[0] == 204
                    status, body = query(b_ctl, "node-b", "A")
                    assert status == 500 and body["message"].endswith(f'proxy "{missing}" does not provide EasyTier DNS'), (status, body)
                    report.append(body)

                config = client_config(b_mixed, listen, b_dns, relay, provider=True, hostname="node-c",
                                       upstream="et://%E7%8C%AB/path?ignored=true#DIRECT")
                assert request(b_ctl, "PUT", "/configs", {"payload": config})[0] == 204
                report.append(ready_answer(b_ctl, "node-c.lab.net", "10.144.0.2"))
                report.append(answer(b_ctl, "node-b.lab.net", "A", 3))
    return report


def validate(binary):
    for uri, expected in (("easytier://", "missing EasyTier proxy name"), ("et:///not-a-host", "missing EasyTier proxy name")):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home, "config.yaml")
            path.write_text(json.dumps(dns_config(free_ports(1)[0], uri)))
            result = subprocess.run([binary, "-t", "-d", home, "-f", path], capture_output=True, text=True, timeout=15)
            assert result.returncode == 1 and f"DNS NameServer[0] format error: {expected}" in result.stdout + result.stderr, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    original = args.original.resolve()
    validate(original)
    expected = exchange(original, original)
    print(f"{original}: {len(expected)} DNS checks and 2 configuration errors")
    with tempfile.TemporaryDirectory() as scratch:
        fallback = Path(scratch, "fallback.jsonl")
        os.environ["RUST_ANYTHING_FALLBACK_LOG"] = str(fallback)
        for binary in (args.build, args.front_door):
            if binary is not None:
                binary = binary.resolve()
                validate(binary)
                actual = exchange(original, binary)
                for index, (reference, result) in enumerate(zip(expected, actual, strict=True), 1):
                    assert result == reference, (binary, index, result, reference)
                print(f"{binary}: {len(actual)}/{len(expected)} DNS checks, 2/2 configuration errors")
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    child = "import runpy, sys; runpy.run_path(sys.argv.pop(1))['main']()"
    raise SystemExit(subprocess.call([
        "unshare", "--user", "--map-root-user", "--net",
        sys.executable, "-u", "-c", child, str(Path(__file__).resolve()), *sys.argv[1:],
    ]))
