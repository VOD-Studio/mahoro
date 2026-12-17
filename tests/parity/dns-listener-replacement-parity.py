#!/usr/bin/env python3
"""Check DNS socket replacement, per-network service ports and handoff to proxy listeners."""

import argparse
import json
from pathlib import Path
import runpy
import socket
import tempfile
import time


CASES = Path(__file__).resolve().parent
dns = runpy.run_path(str(CASES / "dns-listener-parity.py"))
service_ports = runpy.run_path(str(CASES / "tunnel-inbound-parity.py"))["service_ports"]
can_bind = runpy.run_path(str(CASES / "proxy-udp-reuse-parity.py"))["can_bind"]
local = dns["LOOPBACK"]


def exercise(binary, fallback):
    ctl, mixed, first, second, blocked = dns["free_ports"](5)
    base = {
        "mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,REJECT"],
        "hosts": {"local.test": "192.0.2.14"},
    }
    wire = dns["question"]("local.test")
    checks = []

    def settings(address=None, **extra):
        options = {
            "enable": address is not None, "listen": address or "", "use-system-hosts": False,
            "nameserver": [local], "default-nameserver": [local],
        }
        return json.dumps(base | {"dns": options} | extra)

    def reload(address=None, *, force=False, **extra):
        path = "/configs?force=true" if force else "/configs"
        status, _, result = dns["request"](ctl, "PUT", path, {"payload": settings(address, **extra)})
        assert status == 204, (binary, status, result)

    def check(reply):
        flags, answers, _ = dns["decode"](reply, wire)
        assert flags == 0x8580 and answers == [(1, 1, 10, socket.inet_aton("192.0.2.14"))], answers

    def verify_tcp(tcp):
        deadline = time.monotonic() + 3
        while True:
            try:
                client = socket.create_connection((local, tcp), timeout=2)
            except ConnectionRefusedError:
                assert time.monotonic() < deadline, (binary, "missing DNS TCP listener", tcp)
                time.sleep(0.02)
            else:
                with client:
                    check(dns["tcp_query"](client, wire))
                break

    def verify_dns(tcp, udp):
        check(dns["wait_for_dns"](udp, wire))
        verify_tcp(tcp)
        checks.append(("dns", tcp, udp))
        assert not can_bind(udp, None)
        for option in (socket.SO_REUSEADDR, socket.SO_REUSEPORT):
            assert can_bind(udp, option), (binary, "missing DNS UDP reuse", option)

    def verify_socks(port):
        with socket.create_connection((local, port), timeout=2) as client:
            client.sendall(b"\x05\x01\x00")
            assert dns["read"](client, 2) == b"\x05\x00"
        assert not can_bind(port, None), (binary, "missing SOCKS UDP", port)
        checks.append(("socks", port))

    def wait_for_failure(home, network):
        # The reference binds UDP and TCP in separate goroutines.
        deadline = time.monotonic() + 3
        while f"Start DNS server({network}) error" not in (home / "process.log").read_text():
            assert time.monotonic() < deadline, (binary, "missing DNS bind failure", network)
            time.sleep(0.02)

    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with dns["daemon"](binary, settings(f"{local}:{first}"), ctl, mixed, env=env) as home:
        verify_dns(first, first)
        named = {"name": "named", "type": "socks", "listen": local, "port": first, "udp": True}
        reload(f"localhost:{second}", listeners=[named])
        verify_socks(first)
        verify_dns(second, second)
        reload(force=True, **{"socks-port": second})
        dns["assert_retired"](first)
        verify_socks(second)
        reload(force=True)
        dns["assert_retired"](second)

        # A failed protocol bind is not retried until the configured text changes.
        address = f"{local}:{blocked}"
        with socket.create_server((local, blocked)):
            reload(address)
            check(dns["wait_for_dns"](blocked, wire))
            wait_for_failure(home, "TCP")
        reload(address)
        with socket.create_server((local, blocked)):
            check(dns["wait_for_dns"](blocked, wire))
        reload(f"localhost:{blocked}")
        verify_dns(blocked, blocked)
        reload()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocker:
            blocker.bind((local, blocked))
            reload(address)
            verify_tcp(blocked)
            wait_for_failure(home, "UDP")
        reload(address)
        assert can_bind(blocked, None), (binary, "retried unchanged DNS UDP")
        verify_tcp(blocked)
        reload(f"localhost:{blocked}")
        verify_dns(blocked, blocked)
        reload(f"LOCALHOST:{blocked}")
        dns["assert_retired"](blocked)

        for name, tcp, udp in service_ports():
            reload(f"{local}:{name}")
            verify_dns(tcp, udp)
            reload()
            with socket.socket() as client:
                client.settimeout(1)
                assert client.connect_ex((local, tcp)) != 0, (binary, "DNS TCP stayed open", tcp)
            assert can_bind(udp, None), (binary, "DNS UDP stayed open", udp)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(checks)} DNS and SOCKS TCP/UDP bind, reuse and reload checks", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-dns-handoff-") as directory:
        for value in filter(None, (args.original, args.build, args.front_door)):
            exercise(str(Path(value).resolve(strict=True)), Path(directory, "fallback.log"))


if __name__ == "__main__":
    main()
