#!/usr/bin/env python3
"""Replay the shared Mihomo protocol and benchmark socket workloads on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
from queue import Queue
from random import Random
import runpy
import socketserver
from tempfile import TemporaryDirectory


CASES = Path(__file__).resolve().parent
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
controller = socks["controller"]
read, start_client, target = (socks[name] for name in ("read", "start_client", "target"))
daemon, free_ports, proxy_client, request, serving, LOOPBACK = (
    controller[name]
    for name in ("daemon", "free_ports", "proxy_client", "request", "serving", "LOOPBACK")
)
loopback_certificate = runpy.run_path(str(CASES / "proxy-provider-parity.py"))["loopback_certificate"]
wait_port_ready = runpy.run_path(str(CASES / "reality-parity.py"))["wait_port_ready"]

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
PRIME = b"skip protocol handshake"


def payloads(seed, count, size):
    random = Random(seed)
    return tuple(bytes([index]) + random.randbytes(size - 1) for index in range(count))


TCP_UP, TCP_DOWN = payloads(1, 100, 64 * 1024), payloads(2, 100, 64 * 1024)
UDP_UP, UDP_DOWN = payloads(3, 50, 1024), payloads(4, 50, 1024)
BENCH_UP, BENCH_DOWN = payloads(5, 2, 16 * 1024)


def send_chunks(sock, chunks):
    for chunk in chunks:
        sock.sendall(chunk)


def verify_chunks(sock, chunks):
    for index, chunk in enumerate(chunks):
        assert read(sock, len(chunk)) == chunk, f"TCP chunk {index} differed"


class TcpTarget(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(10)
        prefix = read(stream, 4)
        if prefix == b"ping":
            stream.sendall(b"pong")
        elif prefix == b"bulk":
            verify_chunks(stream, TCP_UP)
            send_chunks(stream, TCP_DOWN)
        else:
            assert prefix + read(stream, len(PRIME) - len(prefix)) == PRIME
            iterations = self.server.iterations
            with ThreadPoolExecutor(max_workers=1) as worker:
                send = worker.submit(send_chunks, stream, (BENCH_DOWN,) * iterations)
                verify_chunks(stream, (BENCH_UP,) * iterations)
                send.result()
            self.server.benchmarks.put(self.client_address)
            assert stream.recv(1) == b""


class UdpTarget(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        if packet == b"ping":
            sock.sendto(b"pong", self.client_address)
            return
        index = packet[0]
        assert index < len(UDP_UP) and packet == UDP_UP[index], packet[:16]
        seen = self.server.uploads.setdefault(self.client_address, set())
        assert index not in seen, index
        seen.add(index)
        if len(seen) == len(UDP_UP):
            for chunk in UDP_DOWN:
                sock.sendto(chunk, self.client_address)
            del self.server.uploads[self.client_address]


def udp_workload(mixed, port):
    address = (LOOPBACK, mixed)
    header = b"\0\0\0" + target(LOOPBACK, port)
    with ExitStack() as stack:
        client = start_client(stack, seconds=5)

        def receive():
            answer, source = client.recvfrom(2048)
            assert source == address and answer.startswith(header), (source, answer[:10])
            return answer[len(header):]

        client.sendto(header + b"ping", address)
        assert receive() == b"pong"
        for chunk in UDP_UP:
            client.sendto(header + chunk, address)
        assert {receive() for _ in UDP_DOWN} == set(UDP_DOWN)


def tracked_route(ctl, stream, route, port):
    status, _, body = request(ctl, "GET", "/connections")
    assert status == 200, body
    source = str(stream.getsockname()[1])
    tracked, = (row for row in body["connections"] or []
                if row["metadata"]["sourcePort"] == source
                and row["metadata"]["destinationPort"] == str(port))
    assert tracked["chains"] == [route, "Choose"], tracked


def config(mixed, **options):
    return json.dumps({"mixed-port": mixed, "find-process-mode": "off", "mode": "rule",
                       "log-level": "warning", **options})


def relay_config(ports):
    ss, trojan, vmess, snell = ports
    password = "FzcLbKs2dY9mhL"
    nodes = [
        {"name": "SS", "type": "ss", "port": ss, "cipher": "aes-256-gcm",
         "password": password, "udp": True},
        {"name": "Trojan", "type": "trojan", "port": trojan, "password": "password",
         "sni": "example.org", "skip-cert-verify": True, "udp": True},
        {"name": "VMess", "type": "vmess", "port": vmess, "uuid": UUID,
         "cipher": "auto", "alterId": 0, "udp": True},
        {"name": "Snell", "type": "snell", "port": snell, "psk": "password",
         "version": 1, "obfs-opts": {"mode": "http"}},
    ]
    listeners = [
        {"type": "shadowsocks", "port": ss, "cipher": "aes-256-gcm", "password": password, "udp": True},
        {"type": "trojan", "port": trojan, "users": [{"username": "fixture", "password": "password"}],
         "certificate": "cert.pem", "private-key": "key.pem"},
        {"type": "vmess", "port": vmess, "users": [{"username": "fixture", "uuid": UUID}]},
        {"type": "snell", "port": snell, "psk": "password", "version": 1,
         "obfs-opts": {"mode": "http", "host": "example.org"}},
    ]
    return ([node | {"server": LOOPBACK} for node in nodes],
            [listener | {"name": node["name"], "listen": LOOPBACK}
             for node, listener in zip(nodes, listeners, strict=True)])


def verify(binary, original, tcp, udp_port, cert, key):
    ctl, mixed, relay_ctl, relay_mixed, *ports = free_ports(8)
    nodes, listeners = relay_config(ports)
    names = ["DIRECT", *(node["name"] for node in nodes)]
    relay = config(relay_mixed, listeners=listeners, rules=["MATCH,DIRECT"])
    client = config(mixed, proxies=nodes, rules=["MATCH,Choose"], **{
        "proxy-groups": [{"name": "Choose", "type": "select", "proxies": names}],
    })
    files = {"cert.pem": cert.read_bytes(), "key.pem": key.read_bytes()}
    with TemporaryDirectory(prefix="mahoro-socket-workload-") as home:
        fallback = Path(home, "fallback")
        with (daemon(original, relay, relay_ctl, relay_mixed, files),
              daemon(binary, client, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)})):
            exercise_routes(binary, ctl, mixed, ports, names, tcp, udp_port)
        assert not fallback.exists() or not fallback.read_bytes(), fallback


def exercise_routes(binary, ctl, mixed, ports, names, tcp, udp_port):
    tcp_port = tcp.server_address[1]
    # Controller readiness alone gives no guarantee that a data listener accepts TCP.
    for port in (mixed, *ports):
        wait_port_ready(port)

    for name in names:
        status, _, body = request(ctl, "PUT", "/proxies/Choose", {"name": name})
        assert status == 204, body

        with proxy_client(mixed, tcp_port, "socks5") as stream:
            stream.sendall(b"ping")
            assert read(stream, 4) == b"pong"

        with proxy_client(mixed, tcp_port, "socks5") as stream:
            stream.sendall(b"bulk")
            send_chunks(stream, TCP_UP)
            verify_chunks(stream, TCP_DOWN)

        with proxy_client(mixed, tcp_port, "socks5") as stream:
            stream.sendall(PRIME)
            send_chunks(stream, (BENCH_UP,) * tcp.iterations)
            verify_chunks(stream, (BENCH_DOWN,) * tcp.iterations)
            tcp.benchmarks.get(timeout=5)
            tracked_route(ctl, stream, name, tcp_port)

        udp_supported = name != "Snell"
        if udp_supported:
            udp_workload(mixed, udp_port)
        detail = ", 50 datagrams in each direction" if udp_supported else ""
        print(f"{binary} {name}: TCP ping/pong, 100 x 64 KiB integrity{detail}, "
              f"{tcp.iterations} x 16 KiB benchmark workload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--iterations", type=int, default=128)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")

    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        cert, key = stack.enter_context(loopback_certificate("example.org"))
        tcp = socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpTarget)
        tcp.iterations = args.iterations
        tcp.benchmarks = Queue()
        stack.enter_context(serving(tcp))
        udp = socketserver.UDPServer((LOOPBACK, 0), UdpTarget)
        udp.uploads = {}
        udp_port = stack.enter_context(serving(udp))
        for binary in (original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), original, tcp, udp_port, cert, key)


if __name__ == "__main__":
    main()
