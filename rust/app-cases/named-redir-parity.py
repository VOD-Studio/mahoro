#!/usr/bin/env python3
"""Compare Linux REDIR listeners with real IPv4 and IPv6 netfilter redirects."""

import argparse
import contextlib
import json
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
LOOPBACK = tunnel["LOOPBACK"]
daemon, free_ports, request, serving, tcp_echo, connection, closed = (
    tunnel[name] for name in ("daemon", "free_ports", "request", "serving", "tcp_echo", "connection", "closed")
)


class TcpEchoV6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


def nft(rule):
    subprocess.run(["nft", "-f", "-"], input=rule + "\n", text=True, check=True)


@contextlib.contextmanager
def redirect(target, listener_port):
    host, port = target[:2]
    ipv6 = ":" in host
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    protocol = "ip6" if ipv6 else "ip"
    with socket.socket(family) as client:
        client.settimeout(3)
        client.bind((host if ipv6 else "127.0.0.2", 0))
        source = client.getsockname()[1]
        nft(f"add rule inet mahoro_redir output {protocol} daddr {host} "
            f"tcp sport {source} tcp dport {port} redirect to :{listener_port}")
        try:
            client.connect((host, port))
            yield client
        finally:
            nft("flush chain inet mahoro_redir output")


def active(ctl, client, target, listener_port, name, chain, rule, *, special_rule="", proxy=""):
    host, port = target[:2]
    snapshot = connection(ctl, client, "tcp", "Redir")
    metadata = snapshot["metadata"]
    assert metadata["destinationIP"] == host and metadata["destinationPort"] == str(port), snapshot
    assert metadata["sourceIP"] == client.getsockname()[0], snapshot
    assert metadata["inboundIP"] == host and metadata["inboundPort"] == str(listener_port), snapshot
    assert metadata["inboundName"] == name and metadata["inboundUser"] == "", snapshot
    assert metadata["specialRules"] == special_rule and metadata["specialProxy"] == proxy, snapshot
    assert snapshot["chains"] == [chain] and snapshot["rule"] == rule, snapshot


def exercise(binary, target_v4, target_v6, env):
    ctl, mixed, port4, port6, replacement = free_ports(5)
    base = f"""mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
lan-disallowed-ips: ["127.0.0.2/32"]
authentication: ["unused:password"]
proxies:
  - {{name: ByRule, type: direct}}
  - {{name: Forced, type: direct}}
rules:
  - MATCH,REJECT
sub-rules:
  selected:
    - IN-TYPE,REDIR,ByRule
    - MATCH,REJECT
  deny: ["MATCH,REJECT"]
"""
    listeners = [
        {"type": "redir", "name": "Redir4", "port": port4, "rule": "selected"},
        {"type": "redir", "name": "Redir6", "listen": "::1", "port": port6, "rule": "deny", "proxy": "Forced"},
    ]

    def config(entries):
        return base + "listeners: " + json.dumps(entries) + "\n"

    with daemon(str(binary), config(listeners), ctl, mixed, env=env) as home:
        check = tunnel["check_config"]
        check(str(binary), home, config(listeners), env=env)
        malformed = config([listeners[0] | {"routing-mark": "invalid"}])
        error = "listener 0: cannot parse 'routing-mark' as int: strconv.ParseInt: parsing \"invalid\": invalid syntax"
        check(str(binary), home, malformed, json.dumps(error)[1:-1], env=env)
        invalid = request(ctl, "PUT", "/configs", {"payload": malformed})
        assert invalid[0] == 400 and invalid[2] == {"message": error}, invalid
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((LOOPBACK, port4))

        with redirect(target_v6, port6) as client:
            tcp_echo(client, b"6", b"IPv6 forwarded to original port")
            active(ctl, client, target_v6, port6, "Redir6", "Forced", "", special_rule="deny", proxy="Forced")
        with redirect(target_v4, port4) as existing:
            tcp_echo(existing, b"4", b"IPv4 forwarded to original port")
            active(ctl, existing, target_v4, port4, "Redir4", "ByRule", "InType", special_rule="selected")
            updated = [listeners[0] | {"port": replacement, "listen": LOOPBACK, "proxy": "Forced"}]
            result = request(ctl, "PUT", "/configs", {"payload": config(updated)})
            assert result[0] == 204, result
            closed(port4)
            tcp_echo(existing, b"4", b"original connection survives reload")
            with redirect(target_v4, replacement) as client:
                tcp_echo(client, b"4", b"connection through replacement listener")
                active(ctl, client, target_v4, replacement, "Redir4", "Forced", "",
                       special_rule="selected", proxy="Forced")
    print(f"{binary}: named REDIR IPv4 and IPv6, rule overrides, and live reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    subprocess.run(["ip", "link", "set", "dev", "lo", "up"], check=True)
    nft("add table inet mahoro_redir\n"
        "add chain inet mahoro_redir output { type nat hook output priority dstnat; }")
    tcp4 = socketserver.ThreadingTCPServer((LOOPBACK, 0), tunnel["TcpEcho"])
    tcp6 = TcpEchoV6(("::1", 0), tunnel["TcpEcho"])
    tcp4.daemon_threads = tcp6.daemon_threads = True
    tcp4.tag, tcp6.tag = b"4", b"6"
    with tempfile.TemporaryDirectory(prefix="mahoro-named-redir-") as directory, serving(tcp4), serving(tcp6):
        fallback = Path(directory) / "fallback.jsonl"
        binaries = [args.original, args.build]
        if args.front_door:
            binaries.append(args.front_door)
        for binary in binaries:
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
            exercise(binary.resolve(), tcp4.server_address, tcp6.server_address, env)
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
