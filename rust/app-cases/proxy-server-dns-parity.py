#!/usr/bin/env python3
"""Replay proxy-server DNS selection for SOCKS5 TCP and UDP."""

import argparse
from collections import Counter
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile
import time


direct = runpy.run_path(str(Path(__file__).with_name("direct-dns-parity.py")))
policy_cases = runpy.run_path(str(Path(__file__).with_name("dns-policy-parity.py")))
daemon, free_ports, request, serving = (
    direct[name] for name in ("daemon", "free_ports", "request", "serving")
)
LOOPBACK, PROXY, POLICY = "127.0.0.1", "127.0.0.2", "127.0.0.3"
target, read = direct["target"], direct["read"]


class SocksRelay(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(4)
        version, methods = read(stream, 2)
        assert version == 5 and 0 in read(stream, methods)
        stream.sendall(b"\x05\x00")
        version, command, reserved = read(stream, 3)
        assert version == 5 and reserved == 0
        direct["redir"]["read_address"](stream)
        stream.sendall(b"\x05\x00\x00" + target("0.0.0.0", self.server.server_address[1]))
        if command == 1:
            stream.sendall(socket.inet_aton(stream.getsockname()[0]))
        else:
            assert command == 3
            stream.recv(1)


class UdpRelay(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        assert data[:4] == b"\0\0\0\x01", data.hex()
        sock.sendto(data[:10] + socket.inet_aton(sock.getsockname()[0]) + data[10:], self.client_address)


def expect_udp(mixed, address):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        datagram = b"\0\0\0" + target("192.0.2.10", 20000)
        sock.sendto(datagram + b"probe", (LOOPBACK, mixed))
        reply, source = sock.recvfrom(8192)
        assert reply == datagram + socket.inet_aton(address) + b"probe", reply.hex()
        assert source == (LOOPBACK, mixed), source


def exercise(binary, port, upstreams, assets, env):
    ctl, mixed = free_ports(2)
    main, proxy, policy = upstreams
    main.answer, proxy.answer, policy.answer = LOOPBACK, PROXY, POLICY
    assets.downloads.clear()
    nodes = {
        "plain": "plain.relay.test", "domain": "mapped.relay.test", "second": "second.relay.test",
        "geo": "geo.relay.test", "rule": "rule.relay.test", "later": "later.relay.test",
        "static": "hosts.relay.test", "literal": LOOPBACK,
    }
    definitions = "\n".join(
        f"  - {{name: {name}, type: socks5, server: {host}, port: {port}, udp: true}}"
        for name, host in nodes.items()
    )
    config = f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
geox-url:
  geosite: http://{LOOPBACK}:{assets.server_address[1]}/sites.dat
hosts:
  hosts.relay.test: {LOOPBACK}
proxies:
{definitions}
proxy-groups:
  - {{name: Pick, type: select, proxies: [{', '.join(nodes)}]}}
rules: ['MATCH,Pick']
rule-providers:
  Relays:
    type: file
    behavior: domain
    format: text
    path: ./relays.txt
dns:
  enable: true
  use-system-hosts: false
  enhanced-mode: fake-ip
  nameserver: [{LOOPBACK}:{main.server_address[1]}]
"""
    policy_anchor = f"""policy-anchor: &policy
  'mapped.relay.test,second.relay.test': {LOOPBACK}:{proxy.server_address[1]}
  'mapped.relay.test,second.relay.test': [{LOOPBACK}:{policy.server_address[1]}]
  'GeoSite:cn@policy': {LOOPBACK}:{policy.server_address[1]}
  'Rule-Set:Relays': {LOOPBACK}:{policy.server_address[1]}
"""
    policy_lines = "  proxy-server-nameserver-policy: *policy\n"
    with_policy = config + f"  proxy-server-nameserver: [{LOOPBACK}:{proxy.server_address[1]}]\n" + policy_lines
    with_policy = policy_anchor + with_policy

    def verify(name, address, udp=False):
        assert request(ctl, "PUT", "/proxies/Pick", {"name": name})[0] == 204
        direct["expect_tcp"](mixed, "192.0.2.10", 20000, address)
        if udp:
            expect_udp(mixed, address)

    with daemon(binary, with_policy, ctl, mixed, {"relays.txt": b"rule.relay.test\n"}, env=env) as home:
        assert assets.downloads["/sites.dat"] == 1
        assert (home / "GeoSite.dat").read_bytes() == assets.files["/sites.dat"]
        for name, addr in (
            ("plain", PROXY), ("domain", POLICY), ("second", POLICY), ("geo", POLICY),
            ("rule", POLICY), ("static", LOOPBACK), ("literal", LOOPBACK),
        ):
            verify(name, addr, udp=True)
        result = request(ctl, "GET", "/dns/query?name=mapped.relay.test&type=A")
        assert result[0] == 200 and result[2]["Answer"][0]["data"] == LOOPBACK, result

        updated = home / "updated.txt"
        updated.write_text("later.relay.test\n")
        updated.replace(home / "relays.txt")
        assert request(ctl, "PUT", "/providers/rules/Relays")[0] == 204
        verify("rule", POLICY)
        verify("later", POLICY)
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204
        verify("rule", PROXY, udp=True)

        validate = policy_cases["check_config"]
        validate(binary, home, with_policy, env=env)
        for invalid, error in (
            (policy_anchor + config + policy_lines, "disallow empty `proxy-server-nameserver` when `proxy-server-nameserver-policy` is set"),
            (config + "  respect-rules: true\n", "if “respect-rules” is turned on, “proxy-server-nameserver” cannot be empty"),
            (config + "  proxy-server-nameserver: [rcode://unknown]\n", "unsupported RCode type: unknown"),
            (with_policy.replace("mapped.relay.test,second.relay.test", "bad..test"), "dns.proxy-server-nameserver-policy[0]"),
            (with_policy.replace("Rule-Set:Relays", "Rule-Set:Missing"), "not found rule-set: Missing"),
        ):
            status, _, result = request(ctl, "PUT", "/configs", {"payload": invalid})
            assert status == 400 and error in result["message"], (status, result)
            validate(binary, home, invalid, error, env=env)
        verify("geo", POLICY)

        assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
        verify("geo", LOOPBACK, udp=True)
    print(f"{binary}: proxy server DNS, policy selectors, cache and reload passed")


def exercise_shadowsocks(binary, original, upstreams, env):
    ctl, mixed, relay_ctl, relay_mixed, relay_port = free_ports(5)
    main, proxy, _ = upstreams
    main.answer, proxy.answer = LOOPBACK, PROXY
    relay = f"""
mixed-port: {relay_mixed}
mode: direct
log-level: warning
listeners:
  - name: peer
    type: shadowsocks
    listen: {PROXY}
    port: {relay_port}
    udp: true
    cipher: aes-128-gcm
    password: local-test
"""
    config = f"""
mixed-port: {mixed}
log-level: warning
proxies:
  - name: peer
    type: ss
    udp: true
    server: ss.relay.test
    port: {relay_port}
    cipher: aes-128-gcm
    password: local-test
rules: ['MATCH,peer']
dns:
  enable: true
  nameserver: [{LOOPBACK}:{main.server_address[1]}]
  proxy-server-nameserver: [{LOOPBACK}:{proxy.server_address[1]}]
"""
    echo = socketserver.UDPServer((LOOPBACK, 0), direct["socks"]["Echo"])
    with serving(echo) as port, daemon(original, relay, relay_ctl, relay_mixed), daemon(binary, config, ctl, mixed, env=env):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.3)
            deadline = time.monotonic() + 5
            while True:
                try:
                    direct["socks"]["exchange"](sock, mixed, target(LOOPBACK, port), b"Shadowsocks endpoint")
                    break
                except TimeoutError:
                    if time.monotonic() >= deadline:
                        raise
    print(f"{binary}: Shadowsocks UDP proxy server DNS passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        work = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-proxy-dns-"))
        fallback = Path(work, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), SocksRelay)))
        for addr in (LOOPBACK, PROXY, POLICY):
            if addr != LOOPBACK:
                stack.enter_context(serving(socketserver.ThreadingTCPServer((addr, port), SocksRelay)))
            stack.enter_context(serving(socketserver.UDPServer((addr, port), UdpRelay)))
        upstreams = [socketserver.UDPServer((LOOPBACK, 0), direct["Upstream"]) for _ in range(3)]
        for upstream in upstreams:
            stack.enter_context(serving(upstream))
        assets = ThreadingHTTPServer((LOOPBACK, 0), policy_cases["fallback"]["GeodataSource"])
        assets.files = {"/sites.dat": policy_cases["geosite"]("CN", ("geo.relay.test",), tagged=("geo.relay.test",))}
        assets.downloads = Counter()
        stack.enter_context(serving(assets))
        for binary in (args.original, args.build, args.front_door):
            if binary:
                binary = str(Path(binary).resolve())
                exercise(binary, port, upstreams, assets, env)
                original = str(Path(args.original or "reference/mihomo/bin/mihomo").resolve())
                exercise_shadowsocks(binary, original, upstreams, env)
        if args.front_door:
            assert not fallback.exists() or fallback.stat().st_size == 0


if __name__ == "__main__":
    main()
