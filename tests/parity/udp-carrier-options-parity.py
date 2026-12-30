#!/usr/bin/env python3
"""Exercise proxy server family and socket options in a private Linux network namespace."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import struct
import subprocess
import sys


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
ctl = socks["controller"]
LOOPBACK = ctl["LOOPBACK"]
# Use global-unicast addresses on lo. Mihomo skips socket options on loopback IPs.
V4, V6 = "10.241.73.2", "fd71:1234::2"
GLOBAL, NODE, HOP = 0x6351, 0x6352, 0x6353
SS = {"type": "ss", "cipher": "none", "password": "local", "udp": True}
SSR = SS | {"type": "ssr", "protocol": "origin", "obfs": "plain"}
SNELL = {"type": "snell", "version": 3, "psk": "carrier-test", "udp": True}
CASES = (
    ("dual", None, "4"), ("dual", "ipv4", "4"), ("dual", "ipv6", "6"),
    ("dual", "ipv4-prefer", "4"), ("dual", "ipv6-prefer", "6"),
    ("only6", "ipv4-prefer", "6"), ("only4", "ipv6-prefer", "4"),
    ("only6", "ipv4", ""), ("only4", "ipv6", ""),
)


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        wire, sock = self.request
        end = dns["name_end"](wire, 12)
        kind, cls = struct.unpack_from("!HH", wire, end)
        assert cls == 1 and kind in (1, 28)
        label = wire[13:13 + wire[12]].decode().lower()
        self.server.queries.add((label, kind))
        answer = b""
        if not label.startswith("only6" if kind == 1 else "only4"):
            data = socket.inet_aton(V4) if kind == 1 else socket.inet_pton(socket.AF_INET6, V6)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, bool(answer), 0, 0)
        sock.sendto(header + wire[12:end + 4] + answer, self.client_address)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


def listeners(options, port, prefix):
    if options["type"] == "ss":
        options = options | {"type": "shadowsocks"}
    return [options | {"name": prefix + family, "listen": ip, "port": port}
            for family, ip in (("4", V4), ("6", V6))]


def relay(stack, original, endpoints):
    controller, mixed = ctl["free_ports"](2)
    body = {"mixed-port": mixed, "ipv6": True, "log-level": "warning", "mode": "direct",
            "find-process-mode": "off", "listeners": endpoints}
    stack.enter_context(ctl["daemon"](original, json.dumps(body), controller, mixed))
    return controller


def traps(stack, stream):
    # A strict miss must not even connect. Watch both sockets, not just the absence
    # of a reply, which would also be consistent with a failed protocol handshake.
    pair = []
    for family, address in ((socket.AF_INET, V4), (socket.AF_INET6, V6)):
        sock = stack.enter_context(socket.socket(family, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM))
        sock.bind((address, pair[0].getsockname()[1] if pair else 0))
        if stream:
            sock.listen()
        pair.append(sock)
    return pair


def socket_options(network, source_port, server_port):
    # inet_diag exposes both SO_BINDTODEVICE and SO_MARK, including on an
    # unconnected UDP socket. Match the peer's observed port, not egress via lo.
    query = ["ss", "-Hnae", "-u" if network == "udp" else "-t", "sport", "=", f":{source_port}"]
    if network == "tcp":
        query.extend(["dport", "=", f":{server_port}"])
    rows = subprocess.check_output(query, text=True, timeout=5).splitlines()
    assert len(rows) == 1, (network, source_port, rows)
    fields = rows[0].split()
    iface = fields[3].rsplit(":", 1)[0].partition("%")[2]
    mark = next((int(f[7:], 0) for f in fields if f.startswith("fwmark:")), 0)
    return iface, mark


def inbound(controller, before, port):
    # A preferred-family dial may race two SYNs. Only the stream that carried
    # the request creates a relay entry for the literal inner destination.
    entries = [row["metadata"] for row in socks["snapshot"](controller)["connections"] or []
               if row["id"] not in before and row["metadata"]["destinationPort"] == str(port)]
    assert len(entries) == 1, entries
    return entries[0]


def probe(stack, mixed, controller, node, network, destination, trap, hop):
    payload = node["name"].encode()
    if trap:
        client = socks["start_client"](stack)
        target = socks["target"](LOOPBACK, destination)
        client.sendto(b"\0\0\0" + target + payload, (LOOPBACK, mixed))
        ready = select.select([*trap, client], [], [], 0.25)[0]
        assert not ready, f"unexpected traffic: {[s.getsockname() for s in ready]}"
        return None
    before = {row["id"] for row in socks["snapshot"](controller)["connections"] or []}
    if network == "udp":
        client = socks["start_client"](stack)
        socks["exchange"](client, mixed, socks["target"](LOOPBACK, destination), payload)
    else:
        client = stack.enter_context(ctl["proxy_client"](mixed, destination, "socks5"))
        client.sendall(payload)
        assert ctl["read_exact"](client, len(payload)) == payload
    received = inbound(controller, before, node["port"] if hop else destination)
    carrier = "udp" if network == "udp" and node["type"] != "snell" else "tcp"
    iface, mark = socket_options(carrier, received["sourcePort"], hop["port"] if hop else node["port"])
    return received["inboundName"][-1], iface, mark


def verify(binary, original):
    failures = []
    with ExitStack() as stack:
        resolver = socketserver.UDPServer((LOOPBACK, 0), Resolver)
        resolver.queries = set()
        ns = f'{LOOPBACK}:{stack.enter_context(ctl["serving"](resolver))}'
        udp = stack.enter_context(ctl["serving"](socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        tcp = stack.enter_context(ctl["serving"](socketserver.ThreadingTCPServer((LOOPBACK, 0), Echo)))
        ss, snell, front, controller, mixed = ctl["free_ports"](5)
        server = relay(stack, original, listeners(SS, ss, "SS") + listeners(SNELL, snell, "Snell"))
        upstream = relay(stack, original, listeners(SS, front, "Hop"))
        tests = []
        for options in (SS, SSR, SNELL):
            stream = options == SNELL
            for dns_mode, version, expected in CASES:
                name = f'{dns_mode}-{options["type"]}-{version or "default"}'
                node = options | {"name": name, "server": name + ".test", "port": snell if stream else ss}
                if version:
                    node.update({"ip-version": version, "interface-name": "lo", "routing-mark": NODE})
                trap = None
                if not expected:
                    trap = traps(stack, stream)
                    node["port"] = trap[0].getsockname()[1]
                elif not version and stream:
                    expected = "46"  # Both families are primary for default TCP dials.
                tests.append((node, expected, trap))
        hop = SS | {"name": "Hop", "server": "dual-hop.test", "port": front,
                    "ip-version": "ipv6", "interface-name": "lo", "routing-mark": HOP}
        for options, port in ((SS, ss), (SNELL, snell)):
            # Only the named hop owns a physical socket. The terminal options
            # would send it to the wrong family, device and mark if inherited.
            node = options | {"name": "chained-" + options["type"], "server": V4, "port": port,
                              "dialer-proxy": "Hop", "ip-version": "ipv4",
                              "interface-name": "missing0", "routing-mark": NODE}
            tests.append((node, "6", None))
        nodes = [node for node, _, _ in tests]
        group = {"type": "select", "name": "Choose", "proxies": [node["name"] for node in nodes]}
        body = json.dumps({
            "mixed-port": mixed, "ipv6": True, "log-level": "warning", "find-process-mode": "off",
            "routing-mark": GLOBAL, "tcp-concurrent": False,
            "dns": {"enable": True, "ipv6": True, "use-hosts": False, "use-system-hosts": False,
                    "nameserver": [ns], "proxy-server-nameserver": [ns]},
            "proxies": [hop, *nodes], "proxy-groups": [group], "rules": ["MATCH,Choose"],
        })
        stack.enter_context(ctl["daemon"](binary, body, controller, mixed))
        assert ctl["request"](controller, "PUT", "/configs", {"payload": body})[0] == 204
        for node, families, trap in tests:
            name = node["name"]
            chained = "dialer-proxy" in node
            assert ctl["request"](controller, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            physical = hop if chained else node
            host = physical["server"].split(".")[0]
            mark = physical.get("routing-mark", GLOBAL)
            iface = physical.get("interface-name", "")
            flows = [("udp", udp)]
            if not trap and physical.get("ip-version") == "ipv6":
                flows.extend((("udp", udp), ("tcp", tcp)))
            for index, (network, destination) in enumerate(flows):
                label = f"{name} {network}" + (" #2" if index == 1 else "")
                try:
                    actual = probe(stack, mixed, upstream if chained else server, node, network,
                                   destination, trap, hop if chained else None)
                    if trap:
                        kind = 1 if node["ip-version"] == "ipv4" else 28
                        assert (host, kind) in resolver.queries, f"missing DNS query: {host} type={kind}"
                        observed = "no-send"
                    else:
                        family, device, value = actual
                        observed = f"IPv{family} via {device or 'unbound'} mark={value:#x}"
                        assert family in families and (device, value) == (iface, mark), (
                            f"{observed}; expected family={families} via {iface or 'unbound'} mark={mark:#x}"
                        )
                except (AssertionError, OSError) as error:
                    observed = f"FAIL: {error!r}"
                    failures.append(label)
                print(f"{binary}: {label}: {observed}", flush=True)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        return subprocess.call([
            "unshare", "-Urn", "sh", "-ec",
            f'ip link set lo up; ip addr add {V4}/32 dev lo; ip -6 addr add {V6}/128 dev lo nodad; exec "$@"',
            "carrier-options", sys.executable, __file__, "--isolated", *sys.argv[1:],
        ])
    for binary in (args.original, args.build):
        if binary:
            failures = verify(binary, args.original)
            if failures:
                print(f"{binary}: mismatches: {failures}", file=sys.stderr)
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
