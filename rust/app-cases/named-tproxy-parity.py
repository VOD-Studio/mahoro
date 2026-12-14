#!/usr/bin/env python3
"""Compare Linux TPROXY over live TCP and UDP with an origin in another network namespace."""

import argparse
import hashlib
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
tunnel = runpy.run_path(str(Path(__file__).with_name("tunnel-inbound-parity.py")))
redir = runpy.run_path(str(Path(__file__).with_name("named-redir-parity.py")))
daemon, free_ports, request, serving, tcp_echo, connection, closed = (
    tunnel[name] for name in ("daemon", "free_ports", "request", "serving", "tcp_echo", "connection", "closed")
)
LOOPBACK = tunnel["LOOPBACK"]
PROXY_ADDRS = ("198.18.0.1", "fd00:27e::1")
ORIGIN_ADDRS = ("198.18.0.2", "fd00:27e::2")
FAMILIES = (socket.AF_INET, socket.AF_INET6)
MARK = "0x87"
TABLE = "187"
WINDOW_PROBE = b"UDP receive window:"


def packet_digest(packet):
    return struct.pack("!I", len(packet)) + hashlib.sha256(packet).digest()


class UdpEcho(tunnel["UdpEcho"]):
    def handle(self):
        data, sock = self.request
        if data.startswith(WINDOW_PROBE):
            source = struct.pack("!H", self.client_address[1])
            sock.sendto(self.server.tag + source + packet_digest(data), self.client_address)
        else:
            super().handle()


def python_entry(function, launcher):
    code = """import runpy, sys
script = sys.argv.pop(1)
function = sys.argv.pop(1)
runpy.run_path(script)[function]()
"""
    return [*launcher, sys.executable, "-c", code, str(Path(__file__).resolve()), function]


def hold_namespace():
    print("ready", flush=True)
    sys.stdin.read()


def echo_origins():
    ports = {}
    with ExitStack() as stack:
        for version, family, host in zip((4, 6), FAMILIES, ORIGIN_ADDRS, strict=True):
            for protocol, parent, handler in (
                ("tcp", socketserver.ThreadingTCPServer, tunnel["TcpEcho"]),
                ("udp", socketserver.ThreadingUDPServer, UdpEcho),
            ):
                server_type = type("EchoServer", (parent,), {"address_family": family, "max_packet_size": 65535})
                server = server_type((host, 0), handler)
                server.daemon_threads = True
                server.tag = bytes([version])
                ports[f"{protocol}{version}"] = stack.enter_context(serving(server))
        print(json.dumps(ports), flush=True)
        sys.stdin.read()


@contextmanager
def isolated_origins():
    def command(args, prefix=()):
        subprocess.run([*prefix, "ip", *args], check=True)

    with subprocess.Popen(
        python_entry("hold_namespace", ("unshare", "--net")),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as namespace:
        assert namespace.stdout.readline() == "ready\n"
        peer = ("nsenter", f"--net=/proc/{namespace.pid}/ns/net")
        command(["link", "set", "lo", "up"])
        command(["link", "add", "proxy0", "type", "veth", "peer", "name", "origin0"])
        command(["link", "set", "origin0", "netns", str(namespace.pid)])
        command(["link", "set", "proxy0", "up"])
        command(["link", "set", "lo", "up"], peer)
        command(["link", "set", "origin0", "up"], peer)
        for version, proxy, origin in zip((4, 6), PROXY_ADDRS, ORIGIN_ADDRS, strict=True):
            flag = f"-{version}"
            subnet = "24" if version == 4 else "64"
            options = [] if version == 4 else ["nodad"]
            command([flag, "addr", "add", f"{proxy}/{subnet}", "dev", "proxy0", *options])
            command([flag, "addr", "add", f"{origin}/{subnet}", "dev", "origin0", *options], peer)
            command([flag, "rule", "add", "fwmark", MARK, "lookup", TABLE])
            command([flag, "route", "add", "local", origin, "dev", "lo", "table", TABLE])
        redir["nft"]("add table inet mahoro_tproxy\n"
                     "add chain inet mahoro_tproxy output { type route hook output priority mangle; }\n"
                     "add chain inet mahoro_tproxy input_hook { type filter hook prerouting priority mangle; }\n"
                     "add chain inet mahoro_tproxy nat_hook { type nat hook output priority dstnat; }")
        with subprocess.Popen(
            python_entry("echo_origins", peer),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as origins:
            yield json.loads(origins.stdout.readline())


@contextmanager
def intercepted(protocol, version, destination, listener_port, tos=0, *, redirect_tcp=False):
    family = socket.AF_INET if version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.bind((PROXY_ADDRS[version == 6], 0))
        if tos:
            if version == 6:
                client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_TCLASS, tos)
            else:
                client.setsockopt(socket.IPPROTO_IP, socket.IP_TOS, tos)
        source_port = client.getsockname()[1]
        host, port = destination
        family_match = "ip6" if version == 6 else "ip"
        match = f"{family_match} daddr {host} {protocol} sport {source_port} {protocol} dport {port}"
        if redirect_tcp:
            assert protocol == "tcp"
            redir["nft"](f"add rule inet mahoro_tproxy nat_hook {match} redirect to :{listener_port}")
        else:
            redir["nft"](
                f"add rule inet mahoro_tproxy output {match} meta mark set {MARK}\n"
                f"add rule inet mahoro_tproxy input_hook iifname \"lo\" meta mark {MARK} "
                f"{match} tproxy {family_match} to :{listener_port} accept"
            )
        client.connect(destination)
        yield client


def check_route(ctl, client, target, port, network, name, chain, rule, dscp=0, *,
                inbound_type="TProxy", inbound_ip=None):
    entry = connection(ctl, client, network, inbound_type)
    metadata = entry["metadata"]
    assert (metadata["destinationIP"], metadata["destinationPort"]) == (target[0], str(target[1])), entry
    assert metadata["sourceIP"] == client.getsockname()[0], entry
    assert metadata["inboundName"] == name and metadata["inboundPort"] == str(port), entry
    assert metadata["inboundIP"] == (inbound_ip or ("::1" if name == "V6" else "::")), entry
    assert metadata["inboundUser"] == "" and metadata["dscp"] == dscp, entry
    assert entry["chains"] == [chain] and entry["rule"] == rule, entry


def udp_echo(client, target, version, payload):
    client.send(payload)
    echoed, remote = client.recvfrom(4096)
    assert remote[:2] == target, remote
    assert echoed[:1] == bytes([version]) and echoed[3:] == payload, echoed
    return struct.unpack("!H", echoed[1:3])[0]


def check_udp_window(client, target, version, limit):
    suffix = bytes(range(251)) * (65000 // 251 + 1)
    source_port = None
    for size in (limit + 1, limit - 1, limit, 65000):
        packet = WINDOW_PROBE + suffix[:size - len(WINDOW_PROBE)]
        client.send(packet)
        echoed, remote = client.recvfrom(128)
        assert remote[:2] == target
        if source_port is None:
            source_port = struct.unpack("!H", echoed[1:3])[0]
        assert echoed[:3] == bytes([version]) + struct.pack("!H", source_port), (
            version, size, source_port, client.getsockname(), echoed.hex(),
        )
        assert echoed[3:] == packet_digest(packet[:limit]), (version, size, limit, echoed.hex())
    return source_port


def exercise(binary, ports, env, receive_limit):
    ctl, mixed, proxy4, proxy6, tcp_only, replacement = free_ports(6)
    base = f"""mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
ipv6: true
authentication: ["unused:password"]
proxies:
  - {{name: ByRule, type: direct}}
  - {{name: Forced, type: direct}}
rules:
  - MATCH,REJECT
sub-rules:
  selected:
    - IN-TYPE,TPROXY,ByRule
    - MATCH,REJECT
  deny: ["MATCH,REJECT"]
"""
    listeners = [
        {"type": "tproxy", "name": "Local", "port": proxy4, "rule": "selected"},
        {"type": "tproxy", "name": "V6", "listen": "::1", "port": proxy6, "udp": True,
         "rule": "deny", "proxy": "Forced"},
        {"type": "tproxy", "name": "TcpOnly", "listen": LOOPBACK, "port": tcp_only, "udp": False},
    ]

    def config(entries):
        return base + "listeners: " + json.dumps(entries) + "\n"

    def destination(protocol, version):
        return ORIGIN_ADDRS[version == 6], ports[f"{protocol}{version}"]

    with daemon(str(binary), config(listeners), ctl, mixed, env=env) as home, ExitStack() as clients:
        check = tunnel["check_config"]
        check(str(binary), home, config(listeners), env=env)
        invalid = config([listeners[0] | {"udp": "on"}])
        message = "listener 0: 'udp' expected type 'bool', got unconvertible type 'string'"
        check(str(binary), home, invalid, message, env=env)
        reply = request(ctl, "PUT", "/configs", {"payload": invalid})
        assert reply[0] == 400 and reply[2] == {"message": message}, reply
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind((LOOPBACK, tcp_only))

        tcp, udp, udp_source = {}, {}, {}
        for version, port, name, chain, rule in (
            (4, proxy4, "Local", "ByRule", "InType"),
            (6, proxy6, "V6", "Forced", ""),
        ):
            target = destination("tcp", version)
            tcp[version] = clients.enter_context(intercepted("tcp", version, target, port))
            tcp_echo(tcp[version], bytes([version]), b"original address for TCP")
            check_route(ctl, tcp[version], target, port, "tcp", name, chain, rule)

            target = destination("udp", version)
            udp[version] = clients.enter_context(intercepted("udp", version, target, port, tos=184))
            udp_source[version] = check_udp_window(udp[version], target, version, receive_limit)
            assert udp_echo(udp[version], target, version, b"transparent UDP response") == udp_source[version]
            check_route(ctl, udp[version], target, port, "udp", name, chain, rule, dscp=46)
            assert udp_echo(udp[version], target, version, b"reused UDP session") == udp_source[version]
            assert udp_echo(udp[version], target, version, b"") == udp_source[version]

        # Go binds the default "0.0.0.0" on a dual-stack socket, but chooses
        # original-destination control messages from the configured address.
        target = destination("tcp", 6)
        with intercepted("tcp", 6, target, proxy4) as client:
            tcp_echo(client, b"\x06", b"IPv6 TCP on the IPv4 wildcard")
            check_route(ctl, client, target, proxy4, "tcp", "Local", "ByRule", "InType")
        with intercepted("udp", 6, destination("udp", 6), proxy4) as client:
            client.settimeout(0.5)
            client.send(b"IPv6 destination control is disabled")
            try:
                packet = client.recv(4096)
            except TimeoutError:
                pass
            else:
                raise AssertionError(f"IPv4 wildcard forwarded IPv6 UDP: {packet!r}")

        updated = [listeners[0] | {"port": replacement, "proxy": "Forced"}, listeners[1]]
        result = request(ctl, "PUT", "/configs", {"payload": config(updated)})
        assert result[0] == 204, result
        closed(proxy4)
        tcp_echo(tcp[4], b"\x04", b"accepted TCP survived listener reload")
        assert udp_echo(udp[4], destination("udp", 4), 4, b"established UDP survived reload") == udp_source[4]
        with intercepted("tcp", 4, destination("tcp", 4), replacement) as client:
            tcp_echo(client, b"\x04", b"replacement TPROXY socket")
            check_route(ctl, client, destination("tcp", 4), replacement, "tcp", "Local", "Forced", "")
        with intercepted("udp", 4, destination("udp", 4), replacement) as client:
            udp_echo(client, destination("udp", 4), 4, b"replacement UDP socket")
            check_route(ctl, client, destination("udp", 4), replacement, "udp", "Local", "Forced", "")
    print(f"{binary}: TPROXY TCP, UDP source addresses, DSCP, session reuse and reload passed", flush=True)


def exercise_default(binary, ports, env, kind, receive_limit):
    ctl, mixed, port, occupied, replacement = free_ports(5)
    port_key = kind + "-port"
    is_redir = kind == "redir"
    inbound_name = "DEFAULT-REDIR" if is_redir else "DEFAULT-TPROXY"
    base = f"""mixed-port: {mixed}
allow-lan: true
bind-address: "*"
mode: rule
log-level: warning
find-process-mode: off
ipv6: true
rules: ["IN-NAME,DEFAULT-REDIR,DIRECT", "IN-NAME,DEFAULT-TPROXY,DIRECT", "MATCH,REJECT"]
"""

    def target(protocol, version):
        return ORIGIN_ADDRS[version == 6], ports[f"{protocol}{version}"]

    def connect_tcp(version, listen_port):
        return intercepted("tcp", version, target("tcp", version), listen_port, redirect_tcp=is_redir)

    config = base + f"{port_key}: {port}\n"
    with daemon(str(binary), config, ctl, mixed, env=env) as home, ExitStack() as clients:
        tunnel["check_config"](str(binary), home, config, env=env)
        assert request(ctl, "GET", "/configs")[2][port_key] == port
        for version in (4, 6):
            tcp = clients.enter_context(connect_tcp(version, port))
            tcp_echo(tcp, bytes([version]), b"default transparent TCP")
            check_route(
                ctl, tcp, target("tcp", version), port, "tcp", inbound_name, "DIRECT", "InName",
                inbound_type="Redir" if is_redir else "TProxy",
                inbound_ip=("::1" if version == 6 else LOOPBACK) if is_redir else "::",
            )
            udp = clients.enter_context(intercepted("udp", version, target("udp", version), port))
            source_port = check_udp_window(udp, target("udp", version), version, receive_limit)
            assert udp_echo(udp, target("udp", version), version, b"default transparent UDP") == source_port
            check_route(ctl, udp, target("udp", version), port, "udp", "DEFAULT-TPROXY", "DIRECT", "InName")

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
            holder.bind((LOOPBACK, occupied))
            patch = request(ctl, "PATCH", "/configs", {port_key: occupied})
            assert patch[0] == 204, patch
            closed(port)
            with connect_tcp(4, occupied) as client:
                tcp_echo(client, b"\x04", b"optional UDP bind failure leaves TCP working")

        assert request(ctl, "PATCH", "/configs", {port_key: replacement})[0] == 204
        closed(occupied)
        tcp_echo(tcp, b"\x06", b"old TCP survives PATCH")
        udp_echo(udp, target("udp", 6), 6, b"old UDP survives PATCH")
        with intercepted("udp", 4, target("udp", 4), replacement) as client:
            udp_echo(client, target("udp", 4), 4, b"replacement default UDP")
            check_route(ctl, client, target("udp", 4), replacement, "udp", "DEFAULT-TPROXY", "DIRECT", "InName")
        reload = request(ctl, "PUT", "/configs", {"payload": base + f"{port_key}: 0\n"})
        assert reload[0] == 204 and request(ctl, "GET", "/configs")[2][port_key] == replacement, reload
        with socket.create_server((LOOPBACK, occupied)), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as available:
            rejected = request(ctl, "PATCH", "/configs", {port_key: occupied})
            assert rejected[0] == 204, rejected
            assert request(ctl, "GET", "/configs")[2][port_key] == 0
            closed(replacement)
            available.bind((LOOPBACK, occupied))
        assert request(ctl, "PATCH", "/configs", {port_key: replacement})[0] == 204
        assert request(ctl, "PATCH", "/configs", {port_key: 0})[0] == 204
        closed(replacement)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as available:
            available.bind((LOOPBACK, replacement))

    ctl, new_mixed, occupied = free_ports(3)
    startup = base.replace(f"mixed-port: {mixed}\n", f"mixed-port: {new_mixed}\n", 1) + f"{port_key}: {occupied}\n"
    with socket.create_server((LOOPBACK, occupied)), daemon(str(binary), startup, ctl, new_mixed, env=env):
        assert request(ctl, "GET", "/configs")[2][port_key] == 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as available:
            available.bind((LOOPBACK, occupied))
    print(f"{binary}: top-level {port_key} TCP/UDP, bind conflicts, and PATCH passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--receive-limit", type=int, choices=(8192, 16384), default=16384)
    parser.add_argument("--top-level", nargs="?", const="tproxy", choices=("tproxy", "redir"),
                        help="exercise tproxy-port or redir-port instead of named listeners")
    args = parser.parse_args()
    binaries = [args.original, args.build]
    if args.front_door:
        binaries.append(args.front_door)
    with isolated_origins() as ports, tempfile.TemporaryDirectory(prefix="mahoro-tproxy-") as directory:
        fallback = Path(directory) / "fallback.jsonl"
        for binary in binaries:
            env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)} if binary == args.front_door else {}
            if args.top_level:
                exercise_default(binary.resolve(), ports, env, args.top_level, args.receive_limit)
            else:
                exercise(binary.resolve(), ports, env, args.receive_limit)
            assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
            redir["nft"]("flush chain inet mahoro_tproxy output\n"
                         "flush chain inet mahoro_tproxy input_hook\n"
                         "flush chain inet mahoro_tproxy nat_hook")


if __name__ == "__main__":
    command = python_entry("main", ("unshare", "--user", "--map-root-user", "--net"))
    raise SystemExit(subprocess.run([*command, *sys.argv[1:]]).returncode)
