#!/usr/bin/env python3
"""Compare client AAAA, DIRECT destinations and proxy server DNS independently."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import struct

CASES = Path(__file__).resolve().parent
DNS = runpy.run_path(str(CASES / "dns-listener-parity.py"))
SOCKS = runpy.run_path(str(CASES / "socks-udp-parity.py"))
V4, V6 = "127.0.0.1", "::1"
HEADER = b"\0\0\0"
target = SOCKS["target"]


class DualStack(socketserver.BaseRequestHandler):
    v4, v6 = V4, V6

    def handle(self):
        wire, sock = self.request
        end = DNS["name_end"](wire, 12)
        kind, cls = struct.unpack_from("!HH", wire, end)
        assert cls == 1 and kind in (1, 28)
        first = wire[13:13 + wire[12]].lower()
        data = socket.inet_aton(self.v4) if kind == 1 else socket.inet_pton(socket.AF_INET6, self.v6)
        self.server.queries.append((first.decode(), kind))
        answer = b""
        if not first.startswith(b"only6") or kind != 1:
            if not first.startswith(b"only4") or kind != 28:
                answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(data)) + data
        header = wire[:2] + struct.pack("!5H", 0x8180, 1, int(bool(answer)), 0, 0)
        sock.sendto(header + wire[12:end + 4] + answer, self.client_address)


def udp_pair(stack):
    v4 = SOCKS["start_client"](stack)
    v6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
    v6.bind((V6, v4.getsockname()[1]))
    v6.settimeout(2)
    return {V4: v4, V6: v6}


def check_client(listen, host, expected):
    wire = DNS["question"](host, 28)
    for tcp in (False, True):
        if tcp:
            with socket.create_connection((V4, listen), timeout=2) as client:
                reply = DNS["tcp_query"](client, wire)
        else:
            reply = DNS["wait_for_dns"](listen, wire)
        flags, answers, _ = DNS["decode"](reply, wire)
        assert not flags & 15 and [a[3] for a in answers] == ([socket.inet_pton(socket.AF_INET6, V6)] if expected else []), (host, tcp, answers)


def check_payload(stack, peers, mixed, host, port, expected, *, relay=False):
    client = SOCKS["start_client"](stack)
    payload = f"{host}:{port}".encode()
    client.sendto(HEADER + target(host, port) + payload, (V4, mixed))
    ready = select.select(list(peers.values()), [], [], 1 if expected else 0.2)[0]
    assert ready == ([peers[expected]] if expected else []), (host, port, expected, ready)
    if expected:
        data, source = ready[0].recvfrom(512)
        address = target(host if relay else expected, port)
        assert data == (address if relay else b"") + payload, data
        ready[0].sendto(data, source)
        assert client.recvfrom(512) == (HEADER + address + payload, (V4, mixed))


def exercise(binary):
    with ExitStack() as stack:
        upstream = socketserver.UDPServer((V4, 0), DualStack)
        upstream.queries = []
        ns = f'{V4}:{stack.enter_context(DNS["serving"](upstream))}'
        peers, strict, relay = (udp_pair(stack) for _ in range(3))
        port = peers[V4].getsockname()[1]
        strict_port = strict[V4].getsockname()[1]
        ctl, mixed, listen = SOCKS["free_ports"](3)
        config = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "dns": {"enable": True, "listen": f"{V4}:{listen}", "use-hosts": False,
                    "enhanced-mode": "redir-host", "nameserver": [ns], "proxy-server-nameserver": [ns]},
            "proxies": [
                {"name": "Preferred", "type": "direct", "ip-version": "ipv6-prefer"},
                {"name": "Strict", "type": "direct", "ip-version": "ipv6"},
                {"name": "Relay", "type": "ss", "cipher": "none", "udp": True,
                 "port": relay[V4].getsockname()[1], "password": "local"},
            ],
            "rules": [f"DST-PORT,{port},Preferred", f"DST-PORT,{strict_port},Strict", "MATCH,Relay"],
        }
        for index, (global_v6, client_v6) in enumerate(((True, False), (False, False), (False, True), (True, True))):
            config["ipv6"], config["dns"]["ipv6"] = global_v6, client_v6
            config["proxies"][2]["server"] = f"only6-relay-{index}.test"
            if not index:
                stack.enter_context(SOCKS["daemon"](binary, json.dumps(config), ctl, mixed))
            else:
                assert SOCKS["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            upstream.queries.clear()
            serve = global_v6 and client_v6
            check_client(listen, f"client-{index}.test", serve)
            check_payload(stack, peers, mixed, f"dual-{index}.test", port, V6 if global_v6 else V4)
            check_payload(stack, peers, mixed, f"only6-app-{index}.test", port, V6 if global_v6 else None)
            check_payload(stack, strict, mixed, f"strict-{index}.test", strict_port, V6 if global_v6 else None)
            check_payload(stack, relay, mixed, "192.0.2.1", 443, V6 if global_v6 else None, relay=True)
            # An internal cache hit must not bypass the public UDP/TCP policy.
            check_client(listen, f"dual-{index}.test", serve)
            assert ((f"client-{index}", 28) in upstream.queries) == serve, upstream.queries
            for label in ("dual", "only6-app", "strict", "only6-relay"):
                assert ((f"{label}-{index}", 28) in upstream.queries) == global_v6, upstream.queries
            print(f"{binary}: ipv6={global_v6}, dns.ipv6={client_v6}: client, DIRECT and proxy passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    for program in (args.original, args.build):
        if program:
            exercise(str(Path(program).resolve()))
