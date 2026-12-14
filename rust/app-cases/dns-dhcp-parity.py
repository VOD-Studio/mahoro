#!/usr/bin/env python3
"""Check per-interface DHCP DNS discovery between two private Linux networks."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import struct
import subprocess
import sys
from threading import Condition, Thread
import time


doq = runpy.run_path(str(Path(__file__).with_name("dns-quic-parity.py").resolve()))
routing = doq["tls"]["retry"]["routing"]
daemon, free_ports, request, replace, expect_answer, expect_error = (
    doq[name] for name in ("daemon", "free_ports", "request", "replace", "expect_answer", "expect_error")
)
CLIENT_IFACE, SERVER_IFACE = "dhcp-client", "dhcp-server"
ALT_IFACE, ALT_PEER = "dhcp-alt", "dhcp-alt-peer"
CLIENT_MAC = bytes.fromhex("020000000002")
CLIENT, SERVER, BAD_DNS = "198.51.100.2", "198.51.100.1", "198.51.100.3"
CLIENT_REFRESHED = "198.51.100.4"
ALT_CLIENT, ALT_SERVER = "203.0.113.2", "203.0.113.1"
LIMITED_BROADCAST = "255.255.255.255"
ANSWER = "192.0.2.129"
MAGIC = bytes.fromhex("63825363")


def event(kind, **values):
    print(json.dumps(dict(event=kind, **values)), flush=True)


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def namespace():
    return str(Path("/proc/self/ns/net").readlink())


def broadcast_route(interface):
    ip("route", "replace", "broadcast", f"{LIMITED_BROADCAST}/32", "dev", interface)


class Dhcp(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        assert self.client_address[1] == 68, self.client_address
        # The transaction ID is the only variable part of the pinned Discover.
        mac = b"" if self.server.mode == "no-mac" else CLIENT_MAC
        expected = bytearray(300)
        expected[:12] = bytes((1, 1, len(mac), 0)) + packet[4:8] + b"\x00\x00\x80\x00"
        expected[28:28 + len(mac)] = mac
        expected[236:250] = MAGIC + b"\x35\x01\x01\x37\x04\x01\x03\x0f\x06\xff"
        assert packet == expected, packet.hex()
        event("discover", address=self.client_address[0])
        response = bytearray(300)
        response[0:3] = bytes((2, 1, len(mac)))
        response[4:8] = packet[4:8]
        response[10:12] = b"\x80\x00"
        response[16:20] = socket.inet_aton(CLIENT)
        response[28:28 + len(mac)] = mac
        response[236:240] = MAGIC
        fields = b"\x35\x01\x02\x36\x04" + socket.inet_aton(SERVER)
        response[240:240 + len(fields) + 1] = fields + b"\xff"
        wrong_xid = bytearray(response)
        wrong_xid[4] ^= 0x80
        wrong_type = bytearray(response)
        wrong_type[242] = 5
        sockaddr = (LIMITED_BROADCAST, 68)
        sock.sendto(wrong_xid, sockaddr)
        sock.sendto(wrong_type, sockaddr)
        # These otherwise matching Offers omit usable DNS. Accepting either
        # would fail discovery before the well-formed Offer arrives.
        bad_cookie = bytearray(response)
        bad_cookie[236] ^= 1
        sock.sendto(bad_cookie, sockaddr)
        sock.sendto(response[:240] + fields, sockaddr)  # missing END
        sock.sendto(response[:240] + fields + b"\x06\x04\x00", sockaddr)
        if self.server.mode == "invalid-dns":
            fields += b"\x06\x05" + socket.inet_aton(SERVER) + b"\x00"
        elif self.server.mode not in ("omit", "no-mac"):
            # The DNS option can be concatenated across multiple option fields.
            servers = socket.inet_aton(BAD_DNS) + socket.inet_aton(SERVER)
            fields += b"\x06\x03" + servers[:3] + b"\x06\x05" + servers[3:]
        fields += b"\xff"
        response[240:240 + len(fields)] = fields
        sock.sendto(response, sockaddr)


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        label = packet[13:13 + packet[12]].decode()
        address = self.server.server_address[0]
        event("dns", address=address, label=label)
        if address == BAD_DNS:
            end = routing["dns"]["name_end"](packet, 12) + 4
            reply = packet[:2] + struct.pack("!5H", 0x8182, 1, 0, 0, 0) + packet[12:end]
        else:
            reply = bytearray(routing["response"](packet, ANSWER))
            if label == "tcp-retry":
                reply[2] |= 2
        sock.sendto(reply, self.client_address)


class TcpDns(socketserver.BaseRequestHandler):
    def handle(self):
        length, = struct.unpack("!H", routing["read"](self.request, 2))
        packet = routing["read"](self.request, length)
        event("tcp", label=packet[13:13 + packet[12]].decode())
        reply = routing["response"](packet, ANSWER)
        self.request.sendall(struct.pack("!H", len(reply)) + reply)


def mock_server(parent, dhcp_handler=Dhcp, dns_handler=Dns, dns_tcp_handler=TcpDns):
    assert namespace() != parent, "DHCP server must run in a separate network namespace"
    event("namespace")
    assert sys.stdin.readline().strip() == "start"
    ip("link", "set", SERVER_IFACE, "up")
    for address in (SERVER, BAD_DNS):
        ip("addr", "add", f"{address}/24", "dev", SERVER_IFACE)
    ip("link", "set", ALT_PEER, "up")
    ip("addr", "add", f"{ALT_SERVER}/24", "dev", ALT_PEER)
    broadcast_route(SERVER_IFACE)
    with ExitStack() as stack:
        discovery = socketserver.UDPServer(("", 67), dhcp_handler)
        discovery.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        discovery.mode = "serve"
        for server in (
            discovery,
            socketserver.UDPServer((SERVER, 53), dns_handler),
            socketserver.UDPServer((BAD_DNS, 53), dns_handler),
            socketserver.ThreadingTCPServer((SERVER, 53), dns_tcp_handler),
        ):
            stack.enter_context(routing["serving"](server))
        event("ready")
        for line in sys.stdin:
            command = line.strip()
            discovery.mode = command
            if command in ("alternate", "serve"):
                broadcast_route(ALT_PEER if command == "alternate" else SERVER_IFACE)
            event(command)


@contextmanager
def start_server(server_script=__file__, client_iface=CLIENT_IFACE):
    kind = namespace()
    ip("link", "set", "lo", "up")
    ip("link", "add", client_iface, "type", "veth", "peer", "name", SERVER_IFACE)
    ip("link", "set", client_iface, "address", "02:00:00:00:00:02")
    ip("addr", "add", f"{CLIENT}/24", "dev", client_iface)
    ip("link", "set", client_iface, "up")
    ip("link", "add", ALT_IFACE, "type", "veth", "peer", "name", ALT_PEER)
    ip("addr", "add", f"{ALT_CLIENT}/24", "dev", ALT_IFACE)
    ip("link", "set", ALT_IFACE, "up")
    broadcast_route(client_iface)
    with subprocess.Popen(
        ["unshare", "--net", sys.executable, server_script, "--server", kind],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            def expect_startup(kind):
                assert select.select([process.stdout], [], [], 5)[0], f"timeout waiting for {kind}"
                assert json.loads(process.stdout.readline())["event"] == kind

            expect_startup("namespace")
            ip("link", "set", SERVER_IFACE, "netns", str(process.pid))
            ip("link", "set", ALT_PEER, "netns", str(process.pid))
            process.stdin.write("start\n")
            process.stdin.flush()
            expect_startup("ready")
            events, condition = [], Condition()

            def collect():
                for line in process.stdout:
                    with condition:
                        events.append(json.loads(line))
                        condition.notify_all()

            reader = Thread(target=collect, daemon=True)
            reader.start()

            def set_mode(mode):
                with condition:
                    since = len(events)
                    process.stdin.write(mode + "\n")
                    process.stdin.flush()
                    assert condition.wait_for(lambda: any(e["event"] == mode for e in events[since:]), 3)

            def wait_for_event(since, **values):
                with condition:
                    assert condition.wait_for(
                        lambda: any(values.items() <= e.items() for e in events[since:]), 3,
                    ), (values, events[since:])

            yield events, set_mode, wait_for_event
        finally:
            process.stdin.close()
            process.wait(timeout=5)


def exercise(binary, events, set_mode, wait_for_event):
    ctl, mixed = free_ports(2)
    config = doq["config"](mixed, f"dhcp://{CLIENT_IFACE}", "127.0.0.1")
    set_mode("serve")
    since = len(events)
    with ExitStack() as stack:
        shared_port = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        shared_port.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        shared_port.bind((LIMITED_BROADCAST, 68))
        stack.enter_context(daemon(binary, config, ctl, mixed))
        with ThreadPoolExecutor(max_workers=3) as workers:
            jobs = [workers.submit(expect_answer, ctl, f"parallel-{i}.test", ANSWER) for i in range(3)]
            for job in jobs:
                job.result()
        expect_answer(ctl, "cached.test", ANSWER)
        expect_answer(ctl, "tcp-retry.test", ANSWER)
        wait_for_event(since, event="tcp", label="tcp-retry")
        seen = events[since:]
        assert len([e for e in seen if e["event"] == "discover"]) == 1, seen
        assert any(e.get("address") == SERVER and e.get("label") == "cached" for e in seen), seen

        ip("addr", "add", f"{CLIENT_REFRESHED}/24", "dev", CLIENT_IFACE)
        ip("addr", "del", f"{CLIENT}/24", "dev", CLIENT_IFACE)
        try:
            time.sleep(20)
            since = len(events)
            expect_answer(ctl, "after-interface-change.test", ANSWER)
            wait_for_event(since, event="discover", address=CLIENT_REFRESHED)
        finally:
            ip("addr", "add", f"{CLIENT}/24", "dev", CLIENT_IFACE)
            ip("addr", "del", f"{CLIENT_REFRESHED}/24", "dev", CLIENT_IFACE)

        # The configured interface supplies the hardware address. The kernel
        # chooses the outgoing interface for a limited broadcast on Linux.
        broadcast_route(ALT_IFACE)
        set_mode("alternate")
        try:
            since = len(events)
            replace(ctl, config)
            expect_answer(ctl, "alternate-route.test", ANSWER)
            wait_for_event(since, event="discover", address=ALT_CLIENT)
        finally:
            broadcast_route(CLIENT_IFACE)
            set_mode("serve")

        for mode in ("omit", "invalid-dns", "no-mac"):
            set_mode(mode)
            since = len(events)
            replace(ctl, config.replace(CLIENT_IFACE, "lo") if mode == "no-mac" else config)
            status, _, body = request(ctl, "GET", f"/dns/query?name={mode}.test&type=A")
            assert status == 500 and "DNS option not found" in body["message"], (mode, status, body)
            assert len([e for e in events[since:] if e["event"] == "discover"]) == 1, events[since:]

        replace(ctl, config.replace(CLIENT_IFACE, "absent-dhcp"))
        expect_error(ctl, "interface-absent.test")
    print(f"{binary}: DHCP wire, offer filtering, port reuse, racing, TCP retry, interface refresh,")
    print("  alternate broadcast route, missing and malformed DNS options, no-MAC interface, and reload passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--isolated", help=argparse.SUPPRESS)
    parser.add_argument("--server", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.server:
        mock_server(args.server)
    elif args.isolated:
        assert namespace() != args.isolated, "DHCP fixture requires a private network namespace"
        with start_server() as (events, set_mode, wait_for_event):
            for binary in (args.original, args.build):
                if binary:
                    exercise(str(Path(binary).resolve()), events, set_mode, wait_for_event)
    else:
        subprocess.run([
            "unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
            "--original", args.original, "--build", args.build, "--isolated", namespace(),
        ], check=True)


if __name__ == "__main__":
    main()
