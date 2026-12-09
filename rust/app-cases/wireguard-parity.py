#!/usr/bin/env python3
"""Exercise native WireGuard against peers built from Mihomo's pinned Go dependencies."""

import argparse
from contextlib import ExitStack, contextmanager, nullcontext
import json
import os
from pathlib import Path
import runpy
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parent.parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
LOOPBACK = socks["LOOPBACK"]
daemon = socks["daemon"]
free_ports = socks["free_ports"]
read = socks["read"]
request = socks["request"]
serving = socks["serving"]
target = socks["target"]


@contextmanager
def peer(binary, v4, v6, client_public=None, log=None):
    args = [str(binary), v4, v6] + ([client_public] if client_public else [])
    with (log.open("w") if log else nullcontext()) as stderr, subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, text=True) as process:
        try:
            assert select.select([process.stdout], [], [], 5)[0], "WireGuard peer startup timed out"
            yield json.loads(process.stdout.readline())
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


class WireGuardRelay(socketserver.BaseRequestHandler):
    def handle(self):
        data, udp = self.request
        state = self.server
        if not state.forwarding:
            return
        if self.client_address in state.peers:
            client = state.peers[self.client_address]
            if client is not None:
                udp.sendto(b"\0\0\0" + target(*self.client_address) + data, client)
            return
        for peer in state.peers:
            header = b"\0\0\0" + target(*peer)
            if data.startswith(header):
                state.peers[peer] = self.client_address
                state.forwarded += 1
                udp.sendto(data[len(header):], peer)
                return


@contextmanager
def relay(*peers):
    udp = relay_socket(peers)
    retired = threading.Event()
    control = relay_control(udp, retired)
    with serving(udp), serving(control):
        try:
            yield udp, dict(name="upstream", type="socks5", server=LOOPBACK,
                            port=control.server_address[1], udp=True, username="user", password="pass")
        finally:
            retired.set()


def relay_socket(peers):
    udp = socketserver.UDPServer((LOOPBACK, 0), WireGuardRelay)
    udp.peers = dict.fromkeys(peers)
    udp.forwarded = 0
    udp.forwarding = True
    return udp


def node(peer):
    return {"server": LOOPBACK, "port": peer["port"], "public-key": peer["public"],
            "pre-shared-key": peer["psk"]}


def config(mixed, first, second=None, upstream=None, ip_stack=None):
    wg = {"name": "wg", "type": "wireguard", "private-key": first["private"],
          "ip": "10.173.0.2/32", "ipv6": "fd73::2/128", "udp": True, "mtu": 1408,
          "persistent-keepalive": 1}
    proxies = [wg]
    if second:
        wg["peers"] = [dict(node(first), **{"allowed-ips": ["10.173.0.1/32"]}),
                       dict(node(second), **{"allowed-ips": ["fd73::3/128"]})]
    else:
        wg.update(node(first))
    if upstream:
        wg["dialer-proxy"] = upstream["name"]
        proxies.append(upstream)
    if ip_stack is not None:
        wg["ip-stack"] = ip_stack
    return json.dumps({"mixed-port": mixed, "ipv6": True, "proxies": proxies,
                       "log-level": "debug", "rules": ["MATCH,wg"]})


@contextmanager
def connect_tcp(mixed, service):
    with socket.create_connection((LOOPBACK, mixed), timeout=7) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + target(service["ip"], service["tcp"]))
        reply = read(stream, 4)
        assert reply[:3] == b"\x05\x00\x00", f"SOCKS connect failed: {reply.hex()}"
        read(stream, {1: 4, 4: 16}[reply[3]] + 2)
        yield stream


def check_tcp(mixed, service):
    with connect_tcp(mixed, service) as stream:
        for data in (b"wireguard", bytes(range(256)) * 256, b"echo again"):
            stream.sendall(data)
            assert read(stream, len(data)) == data


def check_udp(mixed, services):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(7)
        for service in [*services, services[0]]:
            payload = bytes(range(240)) * 5
            packet = b"\0\0\0" + target(service["ip"], service["udp"]) + payload
            response = b"\0\0\0" + target(service.get("answer", service["ip"]), service["udp"]) + payload
            client.sendto(packet, (LOOPBACK, mixed))
            assert client.recvfrom(4096) == (response, (LOOPBACK, mixed))


def verify(binary, first, fallback_log, second=None, upstream=None, ip_stack=None):
    mixed, controller_port = free_ports(2)
    if ip_stack:
        name = f"congestion {ip_stack['congestion-controller']} ({ip_stack.get('mode', 'auto')})"
    else:
        name = "multi-peer" if second else "SOCKS5 upstream" if upstream else "single peer"
    print(f"{binary.name}: testing {name}", flush=True)
    services = [first["echo"][0], second["echo"][1]] if second else first["echo"]
    with daemon(str(binary), config(mixed, first, second, upstream, ip_stack), controller_port, mixed,
                env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}):
        status, _, description = request(controller_port, "GET", "/proxies/wg")
        assert status == 200 and description["type"] == "WireGuard" and description["udp"] is True
        for service in services:
            check_tcp(mixed, service)
        check_udp(mixed, services)
    assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
    print(f"{binary.name}: {name} IPv4/IPv6 TCP and UDP passed", flush=True)


def verify_congestion(binary, fixture, fallback_log):
    with peer(fixture, "10.173.0.1", "fd73::1") as first:
        for options in ({"mode": "auto", "congestion-controller": "reno"},
                        {"mode": "MiPs", "congestion-controller": "CuBiC"},
                        {"mode": "mips", "congestion-controller": "bbr"},
                        {"congestion-controller": "bbr3"},
                        {"mode": "gvisor", "congestion-controller": "bbr"}):
            verify(binary, first, fallback_log, ip_stack=options)
        with tempfile.TemporaryDirectory(prefix="mahoro-wg-config-") as home:
            path = Path(home, "config.yaml")
            path.write_text(config(0, first, ip_stack={"congestion-controller": "unknown"}))
            result = subprocess.run([str(binary), "-d", home, "-f", str(path), "-t"],
                                    capture_output=True, text=True, timeout=5)
            diagnostic = (result.stdout + result.stderr).replace(r'\"', '"')
            assert result.returncode != 0 and 'invalid IP stack congestion controller "unknown"' in diagnostic, diagnostic


def verify_bbr_v1_trace(directory):
    pinned = subprocess.check_output(
        ["go", "-C", str(ROOT / "reference/mihomo"), "list", "-mod=readonly", "-m", "-f", "{{.Dir}}",
         "github.com/metacubex/mipstack"], text=True).strip()
    module = shutil.copytree(pinned, Path(directory, "mipstack"))
    test = "wireguard-bbr-v1-trace_test.go"
    overlay = Path(directory, "bbr-overlay.json")
    overlay.write_text(json.dumps({"Replace": {str(module / test): str(CASES / "fixtures" / test)}}))
    trace = ROOT / "crates/mahoro-tun/tests/fixtures/bbr-v1-trace.txt"
    subprocess.run(["go", "-C", str(module), "test", "-mod=readonly", "-overlay", str(overlay),
                    "-run", "^TestMahoroWireGuardBbrV1Trace$", "-count=2", "-v", "."],
                   env=dict(os.environ, MAHORO_BBR_V1_TRACE=str(trace)), check=True)


class EndpointForwarder(socketserver.BaseRequestHandler):
    def handle(self):
        data, udp = self.request
        state = self.server
        if self.client_address == state.peer:
            if state.client is not None:
                udp.sendto(data, state.client)
        else:
            state.client = self.client_address
            state.forwarded += 1
            udp.sendto(data, state.peer)


ENDPOINT_HOST = "wireguard.endpoint.test"
ENDPOINT_QNAME = b"".join(bytes([len(label)]) + label.encode("ascii")
                          for label in ENDPOINT_HOST.split(".")) + b"\0"


class EndpointDns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, udp = self.request
        end = packet.index(b"\0", 12) + 5
        question = packet[12:end]
        assert question[:-4].lower() == ENDPOINT_QNAME, question.hex()
        answer = b""
        address = self.server.answer
        flags = 0x8183 if address is None else 0x8180
        if address is not None and question[-4:-2] == b"\0\x01":
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(address)
        self.server.queries += 1
        response = packet[:2] + struct.pack("!5H", flags, 1, bool(answer), 0, 0) + question + answer
        udp.sendto(response, self.client_address)


def verify_refresh(binary, fixture, fallback_log, use_relay):
    with ExitStack() as stack:
        first = stack.enter_context(peer(fixture, "10.173.0.1", "fd73::1"))
        addresses = ["127.0.0.2", "127.0.0.3"]
        forwarders = []
        port = 0
        for addr in addresses:
            server = socketserver.UDPServer((addr, port), EndpointForwarder)
            server.peer = (LOOPBACK, first["port"])
            server.client = None
            server.forwarded = 0
            port = stack.enter_context(serving(server))
            forwarders.append(server)
        upstream = None
        if use_relay:
            _, upstream = stack.enter_context(relay(*[(addr, port) for addr in addresses]))
        dns = socketserver.UDPServer((LOOPBACK, 0), EndpointDns)
        dns.answer = addresses[0]
        dns.queries = 0
        dns_port = stack.enter_context(serving(dns))
        nameserver = f"{LOOPBACK}:{dns_port}"
        mixed, controller_port = free_ports(2)
        body = json.loads(config(mixed, first, upstream=upstream))
        body["dns"] = {"enable": True, "nameserver": [nameserver], "proxy-server-nameserver": [nameserver]}
        body["proxies"][0].update(server=ENDPOINT_HOST, port=port,
                                  **{"ip-version": "ipv4", "refresh-server-ip-interval": 1})
        stack.enter_context(daemon(str(binary), json.dumps(body), controller_port, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}))
        service = first["echo"][0]
        with connect_tcp(mixed, service) as established:
            payload = b"existing WireGuard connection"
            established.sendall(payload)
            assert read(established, len(payload)) == payload
            assert forwarders[0].forwarded > 0 and forwarders[1].forwarded == 0
            assert dns.queries > 0
            dns.answer = addresses[1]
            for _ in range(5):
                time.sleep(1.15)
                check_tcp(mixed, service)
                if forwarders[1].forwarded:
                    break
            assert forwarders[1].forwarded > 0, "DNS refresh did not move WireGuard traffic"
            established.sendall(payload)
            assert read(established, len(payload)) == payload

            dns.answer = None
            previous_queries = dns.queries
            time.sleep(1.15)
            check_tcp(mixed, service)
            assert dns.queries > previous_queries, "endpoint DNS failure was not exercised"
            check_udp(mixed, [service])
        assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
        print(f"{binary.name}: endpoint refreshed with {'SOCKS5 relay' if use_relay else 'direct UDP'}", flush=True)


class WireGuardRelayControl(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.associate()
        except (BrokenPipeError, ConnectionResetError):
            return

    def associate(self):
        control = self.request
        control.settimeout(3)
        with control.makefile("rb") as reader:
            greeting = reader.read(2)
            if len(greeting) < 2:
                return
            version, count = greeting
            methods = reader.read(count)
            if len(methods) < count:
                return
            assert version == 5 and 2 in methods
            control.sendall(b"\x05\x02")
            credentials = reader.read(11)
            if len(credentials) < 11:
                return
            assert credentials == b"\x01\x04user\x04pass"
            control.sendall(b"\x01\x00")
            command = reader.read(10)
            if len(command) < 10:
                return
            assert command == b"\x05\x03\x00" + target("0.0.0.0", 0)
        with self.server.lock:
            binding = self.server.binding
            if binding is None:
                self.server.refused.append(time.monotonic())
        if binding is None:
            # Closing before the response exercises failed dials on both implementations.
            return
        port, retired = binding
        control.sendall(b"\x05\x00\x00" + target("0.0.0.0", port))
        retired.wait()


def relay_control(udp, retired):
    control = socketserver.ThreadingTCPServer((LOOPBACK, 0), WireGuardRelayControl)
    control.lock = threading.Lock()
    control.binding = (udp.server_address[1], retired)
    control.refused = []
    return control


def verify_reconnect(binary, fixture, fallback_log):
    with ExitStack() as stack:
        first = stack.enter_context(peer(fixture, "10.173.0.1", "fd73::1"))
        upstream_address = (LOOPBACK, first["port"])
        old = relay_socket([upstream_address])
        replacement = relay_socket([upstream_address])
        stack.enter_context(serving(old))
        stack.enter_context(serving(replacement))
        old_retired = threading.Event()
        new_retired = threading.Event()
        control = relay_control(old, old_retired)
        control_port = stack.enter_context(serving(control))
        stack.callback(old_retired.set)
        stack.callback(new_retired.set)
        upstream = dict(name="upstream", type="socks5", server=LOOPBACK, port=control_port,
                        udp=True, username="user", password="pass")
        mixed, controller_port = free_ports(2)
        body = json.loads(config(mixed, first, upstream=upstream))
        body["log-level"] = "error"
        stack.enter_context(daemon(str(binary), json.dumps(body), controller_port, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}))
        service = first["echo"][0]
        with connect_tcp(mixed, service) as stream:
            payload = b"same WireGuard stream after UDP relay reopens"
            stream.sendall(payload)
            assert read(stream, len(payload)) == payload
            assert old.forwarded > 0
            with control.lock:
                control.binding = None
            old.forwarding = False
            old_retired.set()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with control.lock:
                    if len(control.refused) >= 16:
                        assert control.refused[15] - control.refused[10] >= 0.03, control.refused
                        control.binding = (replacement.server_address[1], new_retired)
                        break
                time.sleep(0.005)
            else:
                raise AssertionError(f"expected relay reconnect after EOF, got {len(control.refused)} attempts")

            stream.sendall(payload)
            assert read(stream, len(payload)) == payload
            assert replacement.forwarded > 0
            check_tcp(mixed, service)
            check_udp(mixed, [service])
        assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
        print(f"{binary.name}: WireGuard recovered after sustained SOCKS5 UDP relay failures", flush=True)


class GlobalDns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, udp = self.request
        end = packet.index(b"\0", 12) + 5
        self.server.questions.append(packet[12:end])
        denied = packet[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + packet[12:end]
        udp.sendto(denied, self.client_address)


def verify_remote_dns(binary, fixture, fallback_log, protocol):
    with ExitStack() as stack:
        peer_log = fixture.with_name("peer-dns.log")
        first = stack.enter_context(peer(fixture, "10.173.0.1", "fd73::1", log=peer_log))
        global_dns = socketserver.UDPServer((LOOPBACK, 0), GlobalDns)
        global_dns.questions = []
        global_port = stack.enter_context(serving(global_dns))
        endpoint_dns = socketserver.UDPServer((LOOPBACK, 0), EndpointDns)
        endpoint_dns.answer = LOOPBACK
        endpoint_dns.queries = 0
        endpoint_port = stack.enter_context(serving(endpoint_dns))
        mixed, controller_port = free_ports(2)
        body = json.loads(config(mixed, first))
        body["log-level"] = "info"
        body["ipv6"] = protocol != "tcp"
        body["dns"] = {"enable": True, "nameserver": [f"{LOOPBACK}:{global_port}"],
                       "proxy-server-nameserver": [f"{LOOPBACK}:{endpoint_port}"]}
        # An explicit nameserver tag must yield to the WireGuard adapter.
        nameserver = f"{protocol}://10.173.0.1:{first['dns']}#DIRECT"
        if protocol == "tls":
            body["hosts"] = {"resolver.wg.test": "10.173.0.1"}
            body["tls"] = {"custom-certifactes": [first["certificate"]]}
            nameserver = f"tls://resolver.wg.test:{first['dot']}#DIRECT"
        body["proxies"][0].update(server=ENDPOINT_HOST, udp=(protocol == "udp"),
                                  dns=[nameserver], **{"remote-dns-resolve": True})
        stack.enter_context(daemon(str(binary), json.dumps(body), controller_port, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}))
        v4, v6 = first["echo"]
        service_v4 = dict(v4, ip="ipv4.wg.test", answer=v4["ip"])
        service_v6 = dict(v6, ip="ipv6.wg.test", answer=v6["ip"])
        check_tcp(mixed, v4)
        assert not peer_log.read_text(), "IP destination triggered remote DNS"
        if protocol == "tcp":
            check_tcp(mixed, service_v4)
            assert request(controller_port, "PATCH", "/configs", {"ipv6": True})[0] == 204
        if protocol == "udp":
            # Start a single UDP association, then resolve a second domain over the same outbound.
            check_udp(mixed, [service_v4, service_v6])
            check_tcp(mixed, dict(v4, ip="truncated.wg.test"))
        check_tcp(mixed, service_v4)
        check_tcp(mixed, service_v6)
        check_tcp(mixed, service_v4)
        if protocol == "udp":
            assert request(controller_port, "PATCH", "/configs", {"ipv6": False})[0] == 204
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                client.settimeout(0.5)
                datagram = b"\0\0\0" + target(service_v6["ip"], service_v6["udp"]) + b"IPv6 is disabled"
                socks["no_reply"](client, mixed, datagram)
            check_udp(mixed, [service_v4])
            assert request(controller_port, "PATCH", "/configs", {"ipv6": True})[0] == 204
            check_udp(mixed, [service_v6])
        requests = peer_log.read_text().splitlines()
        for domain, qtype in (("ipv4.wg.test", 1), ("ipv6.wg.test", 28)):
            assert requests.count(f"dns {protocol} {domain}. {qtype}") == 1, requests
        if protocol == "udp":
            assert "dns udp truncated.wg.test. 1" in requests, requests
            assert "dns tcp truncated.wg.test. 1" in requests, requests
        assert endpoint_dns.queries, "outer endpoint bypassed proxy-server-nameserver"
        assert not global_dns.questions, "tunneled names reached the global resolver"
        assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
        print(f"{binary.name}: in-tunnel DNS over {protocol.upper()} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--only-dns", action="store_true", help="only run in-tunnel DNS cases")
    selection.add_argument("--only-congestion", action="store_true", help="only run congestion control cases")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-wireguard-") as directory:
        fixture = Path(directory, "peer")
        fallback_log = Path(directory, "fallback.log")
        subprocess.run(["go", "-C", str(ROOT / "reference/mihomo"), "build", "-mod=readonly",
                        "-tags", "with_gvisor", "-o", str(fixture),
                        str(CASES / "fixtures/wireguard-peer.go")], check=True)
        if not args.only_dns:
            verify_bbr_v1_trace(directory)
        for binary in (Path(path).resolve() for path in (args.original, args.build, args.front_door) if path):
            if args.only_congestion:
                verify_congestion(binary, fixture, fallback_log)
                continue
            if not args.only_dns:
                with peer(fixture, "10.173.0.1", "fd73::1") as first:
                    verify(binary, first, fallback_log)
                    with peer(fixture, "10.173.0.3", "fd73::3", first["client-public"]) as second:
                        verify(binary, first, fallback_log, second=second)
                    with relay((LOOPBACK, first["port"])) as (udp, upstream):
                        verify(binary, first, fallback_log, upstream=upstream)
                        assert udp.forwarded > 0, "peer traffic bypassed the named upstream"
                for use_relay in (False, True):
                    verify_refresh(binary, fixture, fallback_log, use_relay)
                verify_reconnect(binary, fixture, fallback_log)
                verify_congestion(binary, fixture, fallback_log)
            for protocol in ("udp", "tcp", "tls"):
                verify_remote_dns(binary, fixture, fallback_log, protocol)


if __name__ == "__main__":
    main()
