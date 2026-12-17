#!/usr/bin/env python3
"""Compare host-dependent IPv6 FakeIP and TUN config with live mihomo."""

import argparse
import ipaddress
from pathlib import Path
import runpy
import socketserver
import tempfile

CASES = Path(__file__).resolve().parent
ctl = runpy.run_path(str(CASES / "controller-parity.py"))
dns = runpy.run_path(str(CASES / "dns-listener-parity.py"))
LOOPBACK = ctl["LOOPBACK"]
DEFAULT_TUN = "fdfe:dcba:9876::1/126"
CUSTOM_TUN = "fd00:9876::1/64"
FAKEIP_V6 = ipaddress.ip_network("fd00:198:18::/96")


def assert_service(control, listen, *, ipv6, addresses, pool, real=False):
    status, _, config = ctl["request"](control, "GET", "/configs")
    assert status == 200 and config["ipv6"] == ipv6, config
    if addresses:
        assert config["tun"]["inet6-address"] == addresses, config["tun"]
    else:
        assert "inet6-address" not in config["tun"], config["tun"]

    for host, kind in (("lease.test", 1), ("lease.test", 28), ("upstream.test", 28)):
        query = dns["question"](host, kind)
        response = dns["wait_for_dns"](listen, query)
        flags, records, _ = dns["decode"](response, query)
        assert flags == 0x8580, response
        if kind == 1:
            assert len(records) == 1 and records[0][:3] == (1, 1, 42), records
            assert ipaddress.ip_address(records[0][3]) in ipaddress.ip_network("198.18.0.0/16"), records
        elif host == "upstream.test" and real:
            assert len(records) == 1 and records[0][:2] == (28, 1), records
            assert ipaddress.ip_address(records[0][3]) == ipaddress.ip_address("2001:db8::8"), records
        elif host == "lease.test" and pool:
            assert len(records) == 1 and records[0][:3] == (28, 1, 42), records
            assert ipaddress.ip_address(records[0][3]) in FAKEIP_V6, records
        else:
            assert records == [], records


def exercise(binary, upstream, system_ipv6, override):
    control, mixed, listen = ctl["free_ports"](3)
    config = f"""mixed-port: {mixed}
ipv6: true
log-level: warning
dns:
  enable: true
  listen: {LOOPBACK}:{listen}
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range6: fd00:198:18::1/96
  fake-ip-filter: [upstream.test]
  fake-ip-ttl: 42
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
  default-nameserver: [{LOOPBACK}:{upstream}]
"""
    available = system_ipv6 or override in ("1", "TRUE", "True", "T", "t", "true")
    request = ctl["request"]
    with tempfile.TemporaryDirectory(prefix="mahoro-ipv6-config-") as temporary:
        fallback = Path(temporary, "fallback.log")
        env = {"SKIP_SYSTEM_IPV6_CHECK": override, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with ctl["daemon"](binary, config, control, mixed, env=env):
            expected = [DEFAULT_TUN] if available else []
            assert_service(control, listen, ipv6=True, addresses=expected, pool=available, real=True)
            assert request(control, "PATCH", "/configs", {"log-level": "silent"})[0] == 204
            assert_service(control, listen, ipv6=True, addresses=expected, pool=available, real=True)

            custom = config + f"tun:\n  inet6-address: ['{CUSTOM_TUN}']\n"
            disabled = custom.replace("\nipv6: true", "\nipv6: false")
            assert request(control, "PUT", "/configs", {"payload": disabled})[0] == 204
            assert_service(control, listen, ipv6=False, addresses=[], pool=False)

            assert request(control, "PUT", "/configs", {"payload": custom})[0] == 204
            expected = [CUSTOM_TUN] if available else []
            assert_service(control, listen, ipv6=True, addresses=expected, pool=available, real=True)

            empty = custom.replace(f"['{CUSTOM_TUN}']", "[]")
            assert request(control, "PUT", "/configs", {"payload": empty})[0] == 204
            assert_service(control, listen, ipv6=True, addresses=[], pool=available, real=True)

            invalid = empty.replace("fd00:198:18::1/96", "invalid-prefix")
            status, _, _ = request(control, "PUT", "/configs", {"payload": invalid})
            assert status == (400 if available else 204), status
            assert_service(control, listen, ipv6=True, addresses=[], pool=available, real=True)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: IPv6 unicast={system_ipv6}, override={override!r} startup, PATCH and reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--system-ipv6", action="store_true",
                        help="the test namespace has a global-unicast IPv6 interface address")
    args = parser.parse_args()
    with ctl["serving"](socketserver.UDPServer((LOOPBACK, 0), dns["Upstream"])) as upstream:
        for binary in (args.original, args.build, args.front_door):
            if binary:
                for override in ("", "TrUe", "TRUE", "1"):
                    exercise(str(Path(binary).resolve()), upstream, args.system_ipv6, override)


if __name__ == "__main__":
    main()
