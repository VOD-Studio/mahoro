#!/usr/bin/env python3
"""Exercise automatic Linux firewall setup, forwarding, reload, and cleanup."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import socket
import struct
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
tproxy = runpy.run_path(str(Path(__file__).with_name("named-tproxy-parity.py")))
tunnel = tproxy["tunnel"]
dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
daemon, free_ports, request, tcp_echo, connection = (
    tunnel[name] for name in ("daemon", "free_ports", "request", "tcp_echo", "connection")
)
LOOPBACK = tunnel["LOOPBACK"]
ORIGIN = tproxy["ORIGIN_ADDRS"][0]


def read_command(*args):
    return subprocess.check_output(args, text=True).strip()


def firewall_snapshot():
    rules = []
    for rule in read_command("iptables-save").splitlines():
        rule = re.sub(r' -m comment --comment "?mahoro-tproxy-\d+"?', "", rule)
        if rule.startswith("-A") or rule.startswith(":mihomo_"):
            rules.append(rule)
    policy = read_command("ip", "-f", "inet", "rule", "show", "fwmark", "0x2d0", "lookup", "0x2d0")
    routes = json.loads(read_command("ip", "-j", "-f", "inet", "route", "show", "table", "all"))
    local = [route for route in routes if str(route.get("table")) == "720"]
    return rules, policy, local


def await_rules(port, dns_port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        rules, policy, local = firewall_snapshot()
        routed = any(route.get("type") == "local" and route.get("dev") == "proxy0" for route in local)
        complete = any(rule.endswith("-j mihomo_output") for rule in rules) and bool(policy) and routed
        tcp_rule = f"-j TPROXY --on-port {port} "
        has_proxy = any(tcp_rule in rule for rule in rules)
        has_dns = any(rule.endswith("-j mihomo_dns_output") for rule in rules)
        if complete and has_proxy and has_dns == (dns_port is not None):
            return rules
        time.sleep(0.05)
    raise AssertionError((rules, policy, local))


def normalize(rules, port, dns_port):
    return [
        rule.replace(f"--on-port {port} ", "--on-port <proxy> ")
        .replace(f"--to-ports {dns_port}", "--to-ports <dns>")
        for rule in rules
    ]


def verify_tcp_and_udp(ctl, ports, proxy_port):
    with socket.create_connection((ORIGIN, ports["tcp4"]), timeout=3) as client:
        tcp_echo(client, b"\x04", b"automatic firewall TCP")
        entry = connection(ctl, client, "tcp", "TProxy")
        assert entry["metadata"]["inboundPort"] == str(proxy_port), entry
        assert entry["metadata"]["inboundName"] == "DEFAULT-TPROXY", entry
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        target = (ORIGIN, ports["udp4"])
        client.connect(target)
        tproxy["udp_echo"](client, target, 4, b"automatic firewall UDP")
        entry = connection(ctl, client, "udp", "TProxy")
        assert entry["metadata"]["inboundPort"] == str(proxy_port), entry


def verify_dns():
    query = dns["question"]("firewall.test")
    target = (ORIGIN, 53)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(target)
        client.send(query)
        answer = client.recv(4096)
        assert answer[:2] == query[:2] and answer[-4:] == socket.inet_aton("192.0.2.14"), answer
    with socket.create_connection(target, timeout=3) as client:
        client.sendall(struct.pack("!H", len(query)) + query)
        size = struct.unpack("!H", tunnel["read"](client, 2))[0]
        answer = tunnel["read"](client, size)
        assert answer[:2] == query[:2] and answer[-4:] == socket.inet_aton("192.0.2.14"), answer


def config(mixed, tproxy_port, dns_port, *, redirect=True, interface="proxy0", mark=0, enabled=True):
    return f"""mixed-port: {mixed}
tproxy-port: {tproxy_port}
allow-lan: true
mode: rule
log-level: warning
find-process-mode: off
routing-mark: {mark}
hosts:
  firewall.test: 192.0.2.14
dns:
  enable: true
  listen: "{LOOPBACK}:{dns_port}"
  nameserver: ["{LOOPBACK}:9"]
  default-nameserver: ["{LOOPBACK}:9"]
iptables:
  enable: {str(enabled).lower()}
  inbound-interface: "{interface}"
  dns-redirect: {str(redirect).lower()}
  bypass: ["198.18.0.3/32"]
rules: ["MATCH,DIRECT"]
"""


def record(binary, ports, env, *, verify_rollback):
    ctl, mixed, tproxy_port, dns_port, next_port, next_dns = free_ports(6)
    initial = config(mixed, tproxy_port, dns_port)
    stopped = firewall_snapshot()
    with daemon(str(binary), initial, ctl, mixed, env=env):
        first = await_rules(tproxy_port, dns_port)
        assert request(ctl, "GET", "/configs")[2]["routing-mark"] == 2158
        assert read_command("sysctl", "-n", "net.ipv4.ip_forward") == "1"
        verify_tcp_and_udp(ctl, ports, tproxy_port)
        verify_dns()

        if verify_rollback:
            changed = request(ctl, "PATCH", "/configs", {"tproxy-port": next_port})
            assert changed[0] == 204, changed
            await_rules(next_port, dns_port)
            verify_tcp_and_udp(ctl, ports, next_port)
            verify_dns()

        next_config = config(mixed, next_port, next_dns, redirect=False, mark=4242)
        change = request(ctl, "PUT", "/configs?force=true", {"payload": next_config})
        assert change[0] == 204, change
        second = await_rules(next_port, None)
        assert request(ctl, "GET", "/configs")[2]["routing-mark"] == 4242
        verify_tcp_and_udp(ctl, ports, next_port)

        if verify_rollback:
            bad = config(mixed, tproxy_port, dns_port, interface="no-such-device")
            change = request(ctl, "PUT", "/configs?force=true", {"payload": bad})
            assert change[0] == 400 and "no-such-device" in change[2]["message"], change
            assert firewall_snapshot()[0] == second
            assert request(ctl, "GET", "/configs")[2]["tproxy-port"] == next_port
            verify_tcp_and_udp(ctl, ports, next_port)

            read_command("iptables", "-t", "nat", "-N", "mihomo_dns_output")
            read_command("iptables", "-t", "nat", "-A", "mihomo_dns_output", "-j", "RETURN")
            try:
                seeded = firewall_snapshot()
                conflict = request(ctl, "PUT", "/configs?force=true", {"payload": initial})
                assert conflict[0] == 400 and "mihomo_dns_output" in conflict[2]["message"], conflict
                assert firewall_snapshot() == seeded
                verify_tcp_and_udp(ctl, ports, next_port)
            finally:
                read_command("iptables", "-t", "nat", "-D", "mihomo_dns_output", "-j", "RETURN")
                read_command("iptables", "-t", "nat", "-X", "mihomo_dns_output")

        disable = config(mixed, next_port, next_dns, enabled=False)
        change = request(ctl, "PUT", "/configs?force=true", {"payload": disable})
        assert change[0] == 204, change
        assert firewall_snapshot() == stopped
        assert request(ctl, "GET", "/configs")[2]["routing-mark"] == 0

        change = request(ctl, "PUT", "/configs?force=true", {"payload": initial})
        assert change[0] == 204, change
        await_rules(tproxy_port, dns_port)
    assert firewall_snapshot() == stopped
    print(f"{binary}: automatic TPROXY, DNS redirect, reload and cleanup passed", flush=True)

    with tempfile.TemporaryDirectory(prefix="mahoro-iptables-invalid-") as directory:
        path = Path(directory) / "config.yaml"
        path.write_text(config(0, 0, dns_port))
        result = subprocess.run([binary, "-d", directory, "-f", path], capture_output=True,
                                text=True, timeout=10, env={**os.environ, **env})
        assert result.returncode == 2 and "tproxy-port must be greater than zero" in result.stdout + result.stderr, result
    return normalize(first, tproxy_port, dns_port), normalize(second, next_port, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    with tproxy["isolated_origins"]() as ports, tempfile.TemporaryDirectory(prefix="mahoro-iptables-") as directory:
        read_command("iptables", "-t", "mangle", "-N", "foreign-chain")
        read_command("iptables", "-t", "mangle", "-A", "foreign-chain", "-j", "RETURN")
        fallback = Path(directory) / "fallback.jsonl"
        expected = record(args.original.resolve(), ports, {}, verify_rollback=False)
        for binary in (args.build, args.front_door):
            if binary:
                env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
                actual = record(binary.resolve(), ports, env, verify_rollback=True)
                for original, migrated in zip(expected, actual, strict=True):
                    assert migrated == original, (original, migrated)
                assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    child = """import runpy, sys
script = sys.argv.pop(1)
runpy.run_path(script)["main"]()
"""
    result = subprocess.run([
        "unshare", "--user", "--map-root-user", "--net",
        sys.executable, "-c", child, str(Path(__file__).resolve()), *sys.argv[1:],
    ])
    raise SystemExit(result.returncode)
