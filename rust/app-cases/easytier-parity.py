#!/usr/bin/env python3
"""Run EasyTier overlays between Mihomo and Mahoro inside a private network namespace.

Node A advertises 10.200.0.0/24 as a proxy network and node B reaches TCP and UDP echo servers
there through its EasyTier outbound. Every pairing must give the same replies, proxy listing,
validation errors and persisted instance identity as two reference Mihomo nodes.
"""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import re
import runpy
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse


CASES = Path(__file__).resolve().parent
ROOT = CASES.parent.parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
daemon = controller["daemon"]
free_ports = controller["free_ports"]
request = controller["request"]
serving = controller["serving"]
LOOPBACK = controller["LOOPBACK"]
TARGET = "10.200.0.1"
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n")


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(65535)
        self.request.sendall(b"tcp:" + data)


class UdpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(b"udp:" + data, self.client_address)


def config(mixed, node, extra=(), **options):
    easytier = {
        "name": "et", "type": "easytier", "network-name": "mahoro-parity",
        "network-secret": "parity-secret", "hostname": node, "udp": True, **options,
    }
    return json.dumps({
        "mixed-port": mixed, "log-level": "debug", "mode": "rule",
        "proxies": [easytier, *extra], "rules": ["MATCH,et"],
    })


def relay_config(mixed):
    return json.dumps({"mixed-port": mixed, "mode": "rule", "rules": ["MATCH,DIRECT"]})


def server_config(mixed, listen):
    return config(mixed, "node-a", ipv4="10.144.0.1/24",
                  listeners=[f"tcp://{LOOPBACK}:{listen}"], **{"proxy-networks": ["10.200.0.0/24"]})


def client_config(mixed, listen, relay=None):
    options = {"no-listener": True}
    extra = ()
    if relay is not None:
        options["dialer-proxy"] = "up"
        extra = ({"name": "up", "type": "socks5", "server": LOOPBACK, "port": relay, "udp": True},)
    return config(mixed, "node-b", extra, ipv4="10.144.0.2/24",
                  peers=[f"tcp://{LOOPBACK}:{listen}"], **options)


def socks_tcp(mixed, port, payload):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert client.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(TARGET) + struct.pack("!H", port))
        header = client.recv(4, socket.MSG_WAITALL)
        if header[:2] != b"\x05\x00":
            raise ConnectionError(f"SOCKS reply {header.hex()}")
        client.recv(6 if header[3] == 1 else 18, socket.MSG_WAITALL)
        client.sendall(payload)
        reply = client.recv(len(b"tcp:") + len(payload), socket.MSG_WAITALL)
        if not reply:
            raise ConnectionError("EasyTier stream closed before echoing")
        return reply


def socks_udp(mixed, port, payload):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as control, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        control.sendall(b"\x05\x01\x00")
        assert control.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
        control.sendall(b"\x05\x03\x00\x01" + bytes(4) + bytes(2))
        reply = control.recv(10, socket.MSG_WAITALL)
        assert reply[:2] == b"\x05\x00", reply.hex()
        relay = (socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:10])[0])
        client.bind((LOOPBACK, 0))
        client.settimeout(3)
        header = b"\0\0\0\x01" + socket.inet_aton(TARGET) + struct.pack("!H", port)
        client.sendto(header + payload, relay)
        data, _ = client.recvfrom(65535)
        assert data.startswith(header), data.hex()
        return data[len(header):]


def until(deadline, action):
    while True:
        try:
            return action()
        except (OSError, ConnectionError, AssertionError):
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def kick(controller_port, http_port):
    # The outbound starts lazily, so ask the controller to dial through the server node once.
    url = urllib.parse.quote(f"http://{TARGET}:{http_port}/", safe="")
    request(controller_port, "GET", f"/proxies/et/delay?timeout=2000&url={url}")


def listing(controller_port):
    status, _, body = request(controller_port, "GET", "/proxies/et")
    assert status == 200, body
    return {key: value for key, value in body.items() if key not in ("history", "id", "extra", "alive")}


def identity(home):
    path = Path(home, "easytier", "et", "instance_id")
    contents = path.read_text()
    assert UUID.fullmatch(contents), contents
    return contents, stat.S_IMODE(path.stat().st_mode)


def exchange(server, client, ports, relay_binary=None):
    a_ctl, a_mixed, b_ctl, b_mixed, listen, tcp_port, udp_port = ports
    with ExitStack() as stack:
        relay = None
        if relay_binary is not None:
            r_ctl, relay = free_ports(2)
            stack.enter_context(daemon(relay_binary, relay_config(relay), r_ctl, relay))
        a_home = stack.enter_context(daemon(server, server_config(a_mixed, listen), a_ctl, a_mixed))
        kick(a_ctl, tcp_port)
        b_home = stack.enter_context(
            daemon(client, client_config(b_mixed, listen, relay), b_ctl, b_mixed))
        deadline = time.monotonic() + 40
        tcp = until(deadline, lambda: socks_tcp(b_mixed, tcp_port, b"hello"))
        udp = until(deadline, lambda: socks_udp(b_mixed, udp_port, b"world"))
        first_id, mode = identity(b_home)
        assert identity(a_home)[1] == mode
        result = {"tcp": tcp, "udp": udp, "listing": listing(b_ctl), "mode": oct(mode)}
        if relay_binary is not None:
            _, _, relayed = request(r_ctl, "GET", "/connections")
            # The peer session to node A is the only underlay traffic the relay can carry.
            result["relayed"] = relayed["uploadTotal"] > 0 and relayed["downloadTotal"] > 0
    return result, first_id


def restart_keeps_identity(binary, ports, home):
    _, _, b_ctl, b_mixed, listen, tcp_port, _ = ports
    before = identity(home)[0]
    with daemon(binary, client_config(b_mixed, listen), b_ctl, b_mixed, home=home):
        reply = until(time.monotonic() + 40, lambda: socks_tcp(b_mixed, tcp_port, b"again"))
        assert reply == b"tcp:again", reply
    return identity(home)[0] == before


INVALID = {
    "missing-network": {},
    "no-peers": {"network-name": "n"},
    "conflict": {"network-name": "n", "no-listener": True, "listeners": ["tcp://0.0.0.0:11010"]},
    "bad-peer": {"network-name": "n", "peers": ["tcp://h:x"]},
    "public-only": {"network-name": "n", "peers": ["tcp://h:1"], "local-public-key": "AAAA"},
    "pinned-insecure": {"network-name": "n", "secure-mode": False,
                        "peers": ["tcp://h:1?peer-public-key=CCCC"]},
}


def validation(binary):
    results = {}
    for case, options in INVALID.items():
        with tempfile.TemporaryDirectory(prefix="mahoro-easytier-check-") as home:
            path = Path(home, "config.yaml")
            path.write_text(json.dumps({"proxies": [{"name": "et", "type": "easytier", **options}]}))
            run = subprocess.run([binary, "-t", "-d", home, "-f", path], capture_output=True,
                                 text=True, timeout=20)
            output = run.stdout + run.stderr
            message = re.search(r'level=error msg="((?:[^"\\]|\\.)*)"', output)
            results[case] = (run.returncode, message and message.group(1))
    return results


@contextmanager
def echo_servers():
    with ExitStack() as stack:
        tcp = socketserver.ThreadingTCPServer((TARGET, 0), TcpEcho)
        udp = socketserver.ThreadingUDPServer((TARGET, 0), UdpEcho)
        yield stack.enter_context(serving(tcp)), stack.enter_context(serving(udp))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", f"{TARGET}/32", "dev", "lo"], check=True)
    original = args.original.resolve()
    candidates = [path.resolve() for path in (args.build, args.front_door) if path]
    expected_checks = validation(original)
    for binary in candidates:
        assert validation(binary) == expected_checks, (binary, validation(binary), expected_checks)
    print("validation:", json.dumps(expected_checks))
    with echo_servers() as (tcp_port, udp_port), tempfile.TemporaryDirectory() as scratch:
        fallback = Path(scratch, "fallback.jsonl")
        os.environ["RUST_ANYTHING_FALLBACK_LOG"] = str(fallback)

        def run(server, client):
            ports = free_ports(5) + (tcp_port, udp_port)
            return exchange(server, client, ports)

        def label(path):
            return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)

        expected, _ = run(original, original)
        assert (expected["tcp"], expected["udp"]) == (b"tcp:hello", b"udp:world"), expected
        print("reference:", expected)
        relayed, _ = exchange(original, original, free_ports(5) + (tcp_port, udp_port), original)
        assert relayed["relayed"], relayed
        print("reference through dialer-proxy:", relayed)
        for binary in candidates:
            for server, client in ((original, binary), (binary, original), (binary, binary)):
                actual, _ = run(server, client)
                assert actual == expected, (label(server), label(client), actual, expected)
                print(f"{label(server)} -> {label(client)}: ok")
            actual, _ = exchange(original, binary, free_ports(5) + (tcp_port, udp_port), original)
            assert actual == relayed, (label(binary), actual, relayed)
            print(f"{label(original)} -> {label(binary)} through dialer-proxy: ok")
            ports = free_ports(5) + (tcp_port, udp_port)
            with tempfile.TemporaryDirectory(prefix="mahoro-easytier-home-") as home:
                with daemon(original, server_config(ports[1], ports[4]), ports[0], ports[1]):
                    kick(ports[0], tcp_port)
                    with daemon(binary, client_config(ports[3], ports[4]), ports[2], ports[3], home=home):
                        until(time.monotonic() + 40, lambda: socks_tcp(ports[3], tcp_port, b"id"))
                    assert restart_keeps_identity(binary, ports, home), binary
            print(f"{label(binary)}: instance_id persisted")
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
