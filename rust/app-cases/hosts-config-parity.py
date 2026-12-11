#!/usr/bin/env python3
"""Replay configured hosts validation and traffic in a private Linux network."""

import argparse
from contextlib import ExitStack
import ipaddress
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile


fixtures = runpy.run_path(str(Path(__file__).with_name("hosts-routing-parity.py")))
controller, dns = fixtures["controller"], fixtures["dns"]
LOOPBACK, HOST, ALIAS = (fixtures[name] for name in ("LOOPBACK", "HOST", "ALIAS"))
ADDRESSES = fixtures["ADDRESSES"]
LAN_V4, LAN_V6 = "192.0.2.19", "fd00:1212::19"
BAD_TYPE = "value format error, must be string or array"
BAD_VALUE = "is not a valid value"
CYCLE = "there is a cycle in domain name mapping"


def validation(binary, *, pinned):
    cases = [
        ("null", 0, ""),
        ("{valid.test: 123}", 1, BAD_TYPE),
        ("{valid.test: true}", 1, BAD_TYPE),
        ("{valid.test: {alias: target.test}}", 1, BAD_TYPE),
        ("{valid.test: null}", 2 if pinned else 1, "panic:" if pinned else BAD_TYPE),
        ("{valid.test: []}", 1, "[] " + BAD_VALUE),
        ("{valid.test: [123]}", 1, "[%!!(MISSING)s(int=123)] " + BAD_VALUE),
        ("{valid.test: [true]}", 1, "[%!!(MISSING)s(bool=true)] " + BAD_VALUE),
        ("{valid.test: [null]}", 1, "[<nil>] " + BAD_VALUE),
        ("{valid.test: [1000000.0, false]}", 1, "[%!!(MISSING)s(float64=1e+06) %!!(MISSING)s(bool=false)] " + BAD_VALUE),
        ("{valid.test: [{key: true}]}", 1, "[map[key:%!!(MISSING)s(bool=true)]] " + BAD_VALUE),
        ("{valid.test: 'a/b'}", 1, "a/b " + BAD_VALUE),
        ("{valid.test: [127.0.0.1, 123]}", 1, "[127.0.0.1 %!!(MISSING)s(int=123)] " + BAD_VALUE),
        ("{valid.test: [127.0.0.1, target.test]}", 1, BAD_VALUE),
        ("{a.test: b.test, b.test: a.test}", 1, CYCLE),
        ("{a.test: b.test, b.test: c.test, c.test: a.test}", 1, CYCLE),
        ("{a.test: a.test}", 0, ""),
        ("{valid.test: [123.45]}", 0, ""),
        ("{valid.test: [['target.test']]}", 0, ""),
        ("{valid.test: ' 127.0.0.1 '}", 0, ""),
        ("{valid.test: [fe80::19%lo, '::ffff:127.0.0.1']}", 0, ""),
        ("{valid.test.: 127.0.0.1}", 0, "trailing dot is not allowed"),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-hosts-config-test-") as work:
        config = Path(work, "config.yaml")
        fallback = Path(work, "fallback.jsonl")
        env = {**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        configs = [(f"hosts: {body}\n", status, diagnostic)
                   for body, status, diagnostic in cases]
        transport = "proxies: [{name: extra, type: direct}]\n"
        configs.extend([
            (transport + "hosts: {valid.test: 127.0.0.1}\n", 0, ""),
            (transport + "hosts: {valid.test: 123}\n", 1, BAD_TYPE),
        ])
        for body, status, diagnostic in configs:
            config.write_text(body)
            result = subprocess.run(
                [binary, "-t", "-f", str(config), "-d", work],
                text=True, capture_output=True, timeout=6, env=env,
            )
            output = result.stdout + result.stderr
            assert result.returncode == status and diagnostic in output, (body, output)
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    print(f"{binary}: {len(configs)} configured-hosts grammar and diagnostic cases passed", flush=True)


def records(port, host, kind):
    wire = dns["question"](host, kind)
    flags, answers, _ = dns["decode"](dns["wait_for_dns"](port, wire), wire)
    assert flags & 0x400 and flags & 0xF == 0, (host, kind, flags, answers)
    assert all((rr, klass, ttl) == (kind, 1, 10) for rr, klass, ttl, _ in answers), answers
    return [data for _, _, _, data in answers]


def address_records(port, host, kind):
    return [str(ipaddress.ip_address(data)) for data in records(port, host, kind)]


def traffic(binary, tcp, udp, upstream):
    control, mixed, port = controller["free_ports"](3)
    config = f"""
mixed-port: {mixed}
log-level: warning
ipv6: true
hosts:
  {HOST}: ['::ffff:{ADDRESSES[0]}', '{ADDRESSES[1]}']
  {ALIAS}: ['..{HOST}..']
  case.alias.test: ['..Case.Target.Invalid..']
  unicode.alias.test: ['中文.CaSe.Invalid']
  number.alias.test: [123.45]
  lan-scalar.test: lan
  lan-list.test: [lan]
  scoped.test: 'fe80::19%lo'
dns:
  enable: true
  ipv6: true
  listen: {LOOPBACK}:{port}
  enhanced-mode: redir-host
  use-hosts: true
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
rules:
  - DOMAIN,{ALIAS},REJECT
  - DOMAIN,{HOST},DIRECT
  - MATCH,REJECT
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-hosts-fallback-") as work:
        fallback = Path(work, "fallback.jsonl")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with controller["daemon"](binary, config, control, mixed, env=env):
            assert controller["request"](control, "PUT", "/configs", {"payload": config})[0] == 204
            assert address_records(port, "localhost", 1) == [LOOPBACK]
            for host in (HOST, ALIAS):
                assert address_records(port, host, 1) == list(ADDRESSES)
                assert address_records(port, host, 28) == []
            case_alias = records(port, "case.alias.test", 5)
            assert case_alias == [b"\x04Case\x06Target\x07Invalid\0"], case_alias
            assert records(port, "unicode.alias.test", 5) == [b"\x06" + "中文".encode() + b"\x04CaSe\x07Invalid\0"]
            assert records(port, "number.alias.test", 5) == [b"\x03123\x0245\0"]
            for host in ("lan-scalar.test", "lan-list.test"):
                assert address_records(port, host, 1) == [LAN_V4]
                assert address_records(port, host, 28) == [LAN_V6]
            assert address_records(port, "scoped.test", 28) == ["fe80::19"]
            fixtures["assert_rotation"](lambda: fixtures["tcp_destination"](mixed, control, tcp))
            fixtures["assert_rotation"](lambda: fixtures["udp_destination"](mixed, udp))
            invalid = config.replace(f"{ALIAS}: ['..{HOST}..']", f"{ALIAS}: [true]")
            status, _, error = controller["request"](control, "PUT", "/configs", {"payload": invalid})
            assert status == 400 and BAD_VALUE in error["message"], error
            assert address_records(port, ALIAS, 1) == list(ADDRESSES)
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    print(f"{binary}: aliases, ordered IPs, LAN filtering, scoped AAAA and TCP/UDP routing passed", flush=True)


def namespace():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    for address in (f"{LAN_V4}/32", "169.254.0.19/32", f"{LAN_V6}/128", "fe80::29/128"):
        suffix = ["nodad"] if ":" in address else []
        subprocess.run(["ip", "address", "add", address, "dev", "lo", *suffix], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        subprocess.run(
            ["unshare", "--user", "--map-root-user", "--net",
             sys.executable, __file__, "--isolated", *sys.argv[1:]], check=True,
        )
        return

    namespace()
    with ExitStack() as stack:
        serving = controller["serving"]
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), fixtures["TcpTarget"])))
        stack.enter_context(serving(socketserver.ThreadingTCPServer((ADDRESSES[1], tcp), fixtures["TcpTarget"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), fixtures["UdpTarget"])))
        stack.enter_context(serving(socketserver.UDPServer((ADDRESSES[1], udp), fixtures["UdpTarget"])))
        upstream = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), dns["Upstream"])))
        binaries = (args.original,) if args.reference_only else (args.original, args.build, args.front_door)
        for binary in filter(None, binaries):
            validation(binary, pinned=binary == args.original)
            traffic(binary, tcp, udp, upstream)


if __name__ == "__main__":
    main()
