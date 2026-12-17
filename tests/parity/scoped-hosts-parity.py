#!/usr/bin/env python3
"""Replay IPv6 Hosts scopes across two transient Linux network namespaces."""
import argparse
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
dns = runpy.run_path(str(CASES / "dns-listener-parity.py"))
SOURCE = "scope-src"
ALTERNATE = "scope-alt"
REMOTE = "fe80::222"
HELLO = b"scope-echo"


class Tcp6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


class Udp6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.server.tag + self.request.recv(256))


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(self.server.tag + data, self.client_address)


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def peer(interface, tag, ports):
    print("ready to move interface", flush=True)
    assert sys.stdin.readline() == "start\n"
    ip("link", "set", "lo", "up")
    ip("link", "set", interface, "addrgenmode", "none")
    ip("link", "set", interface, "up")
    ip("-6", "address", "add", REMOTE + "/64", "dev", interface, "nodad")
    index = socket.if_nametoindex(interface)
    with ExitStack() as stack:
        listeners = [Tcp6((REMOTE, ports[0], 0, index), TcpEcho),
                     Udp6((REMOTE, ports[1], 0, index), UdpEcho)]
        for server in listeners:
            server.tag = tag.encode()
        ports = [stack.enter_context(socks["serving"](server)) for server in listeners]
        print(json.dumps(ports), flush=True)
        sys.stdin.read()


def tcp(ingress, host, port):
    with socket.create_connection(("127.0.0.1", ingress), timeout=2) as stream:
        stream.sendall(b"\x05\x01\0")
        assert socks["read"](stream, 2) == b"\x05\0"
        stream.sendall(b"\x05\x01\0" + socks["target"](host, port))
        assert socks["read"](stream, 10)[:2] == b"\x05\0"
        stream.sendall(HELLO)
        echo = socks["read"](stream, len(HELLO) + 1)
        assert echo[1:] == HELLO, echo
        return echo[:1].decode()


def udp(client, ingress, host, port, payload):
    client.sendto(b"\0\0\0" + socks["target"](host, port) + payload, ("127.0.0.1", ingress))
    packet, peer = client.recvfrom(512)
    assert peer == ("127.0.0.1", ingress), peer
    header = b"\0\0\0" + socks["target"](REMOTE, port)
    assert packet[:-len(payload) - 1] == header and packet.endswith(payload), packet.hex()
    return packet[len(header):len(header) + 1].decode()


def verify(binary, tcp_port, udp_port):
    ctl, mixed, listener = socks["free_ports"](3)
    index = socket.if_nametoindex(ALTERNATE)
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
ipv6: true
hosts:
  named.scope.test: '{REMOTE}%{SOURCE}'
  numeric.scope.test: '{REMOTE}%{index}'
  missing.scope.test: '{REMOTE}'
dns:
  enable: true
  ipv6: true
  listen: 127.0.0.1:{listener}
  use-hosts: true
  use-system-hosts: false
  nameserver: [127.0.0.1:9]
rule-providers:
  unmatched-sources:
    type: inline
    behavior: ipcidr
    payload: ["203.0.113.44/32"]
rules:
  - "RULE-SET,unmatched-sources,REJECT,src"
  - "MATCH,DIRECT"
"""
    result = {"tcp": [], "udp": []}
    scoped = ("named.scope.test", "numeric.scope.test")
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-scoped-hosts-"))
        fallback = Path(directory, "fallback.jsonl")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(socks["daemon"](binary, config, ctl, mixed, env=env))
        assert socks["request"](ctl, "PUT", "/configs", {"payload": config})[0] == 204
        for host in (*scoped, "missing.scope.test"):
            req = dns["question"](host, 28)
            _, answers, _ = dns["decode"](dns["wait_for_dns"](listener, req), req)
            assert [str(socket.inet_ntop(socket.AF_INET6, data)) for _, _, _, data in answers] == [REMOTE]
        for host in scoped:
            result["tcp"].append(tcp(mixed, host, tcp_port))
        # The second destination goes through the established association, and
        # the third packet checks that the first destination retained its scope.
        client = socks["start_client"](stack)
        result["udp"].append(udp(client, mixed, scoped[0], udp_port, b"packet-0"))
        initial = socks["connection"](ctl, client)
        for sequence, host in enumerate((scoped[1], scoped[0]), start=1):
            result["udp"].append(udp(client, mixed, host, udp_port, f"packet-{sequence}".encode()))
        entry = socks["connection"](ctl, client)
        assert entry["id"] == initial["id"] and entry["metadata"]["network"] == "udp", entry
        alternate = socks["start_client"](stack)
        assert udp(alternate, mixed, scoped[1], udp_port, b"numeric-tracker") == "B"
        alternate_entry = socks["connection"](ctl, alternate)
        for row, sock, zone in ((entry, client, SOURCE), (alternate_entry, alternate, str(index))):
            metadata = row["metadata"]
            assert metadata["destinationIP"] == f"{REMOTE}%{zone}", metadata
            assert metadata["sourceIP"] == "127.0.0.1", metadata
            assert metadata["sourcePort"] == str(sock.getsockname()[1]), metadata
            assert metadata["remoteDestination"] == "", metadata
        controller = socks["controller"]
        with controller["websocket"](ctl, "/connections?interval=50", auth=controller["BEARER"]) as receive:
            rows = {row["id"]: row["metadata"] for row in receive()["connections"]}
            for rest in (entry, alternate_entry):
                assert rows[rest["id"]] == rest["metadata"], rows
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    print(f"{binary}: scoped TCP/UDP, plain AAAA, and scoped REST/WS metadata: {result}", flush=True)
    return result


@contextmanager
def link(source, interface, local, tag, ports=(0, 0)):
    ip("link", "add", source, "type", "veth", "peer", "name", interface)
    with subprocess.Popen(["unshare", "--net", sys.executable, __file__, "--peer",
                           interface, tag, *map(str, ports)],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as process:
        def read():
            assert select.select([process.stdout], [], [], 5)[0], "peer unavailable"
            return process.stdout.readline()
        try:
            assert read() == "ready to move interface\n"
            ip("link", "set", interface, "netns", str(process.pid))
            ip("link", "set", source, "addrgenmode", "none")
            ip("link", "set", source, "up")
            ip("-6", "address", "add", local + "/64", "dev", source, "nodad")
            process.stdin.write("start\n")
            process.stdin.flush()
            yield json.loads(read())
        finally:
            process.stdin.close()
            process.wait(timeout=5)


def isolated(binaries):
    ip("link", "set", "lo", "up")
    with link(SOURCE, "scope-first", "fe80::111", "A") as ports:
        with link(ALTERNATE, "scope-second", "fe80::333", "B", ports):
            expected = {"tcp": ["A", "B"], "udp": ["A", "B", "A"]}
            for binary in binaries:
                assert verify(binary, *ports) == expected, binary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    parser.add_argument("--peer", nargs=4, help=argparse.SUPPRESS)
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.peer:
        interface, tag, *ports = args.peer
        peer(interface, tag, list(map(int, ports)))
    elif args.isolated:
        binaries = (args.original,) if args.reference_only else (args.original, args.build, args.front_door)
        isolated(list(filter(None, binaries)))
    else:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net",
                        sys.executable, __file__, "--isolated", *sys.argv[1:]], check=True)


if __name__ == "__main__":
    main()
