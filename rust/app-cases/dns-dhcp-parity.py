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


doq = runpy.run_path(str(Path(__file__).with_name("dns-quic-parity.py")))
routing = doq["tls"]["retry"]["routing"]
daemon, free_ports, replace, expect_answer, expect_error = (
    doq[name] for name in ("daemon", "free_ports", "replace", "expect_answer", "expect_error")
)
CLIENT_IFACE, SERVER_IFACE = "dhcp-client", "dhcp-server"
CLIENT_MAC = bytes.fromhex("020000000002")
CLIENT, SERVER, BAD_DNS = "198.51.100.2", "198.51.100.1", "198.51.100.3"
CLIENT_REFRESHED = "198.51.100.4"
ANSWER = "192.0.2.129"
MAGIC = bytes.fromhex("63825363")


def event(kind, **values):
    print(json.dumps(dict(event=kind, **values)), flush=True)


def ip(*args):
    subprocess.run(["ip", *args], check=True)


def namespace():
    return str(Path("/proc/self/ns/net").readlink())


def options(data):
    results = {}
    i = 0
    while i < len(data):
        code = data[i]
        i += 1
        if code == 0:
            continue
        if code == 255:
            return results
        size = data[i]
        i += 1
        results[code] = results.get(code, b"") + data[i:i + size]
        i += size
    raise AssertionError("missing DHCP END option")


class Dhcp(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        assert self.client_address[1] == 68, self.client_address
        assert packet[0:3] == b"\x01\x01\x06" and packet[28:34] == CLIENT_MAC, packet[:44].hex()
        assert packet[10] & 0x80 and packet[236:240] == MAGIC, packet[:240].hex()
        values = options(packet[240:])
        assert values[53] == b"\x01" and 6 in values[55], values
        event("discover", address=self.client_address[0])
        response = bytearray(300)
        response[0:3] = b"\x02\x01\x06"
        response[4:8] = packet[4:8]
        response[10:12] = b"\x80\x00"
        response[16:20] = socket.inet_aton(CLIENT)
        response[28:34] = CLIENT_MAC
        response[236:240] = MAGIC
        fields = b"\x35\x01\x02\x36\x04" + socket.inet_aton(SERVER)
        response[240:240 + len(fields) + 1] = fields + b"\xff"
        wrong_xid = bytearray(response)
        wrong_xid[4] ^= 0x80
        wrong_type = bytearray(response)
        wrong_type[242] = 5
        sockaddr = ("255.255.255.255", 68)
        sock.sendto(wrong_xid, sockaddr)
        sock.sendto(wrong_type, sockaddr)
        if self.server.send_dns:
            # The DNS option can be concatenated across multiple option fields.
            fields += b"\x06\x04" + socket.inet_aton(BAD_DNS)
            fields += b"\x06\x04" + socket.inet_aton(SERVER)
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


def mock_server(parent):
    assert namespace() != parent, "DHCP server must run in a separate network namespace"
    event("namespace")
    assert sys.stdin.readline().strip() == "start"
    ip("link", "set", SERVER_IFACE, "up")
    for address in (SERVER, BAD_DNS):
        ip("addr", "add", f"{address}/24", "dev", SERVER_IFACE)
    ip("route", "add", "broadcast", "255.255.255.255/32", "dev", SERVER_IFACE)
    with ExitStack() as stack:
        discovery = socketserver.UDPServer(("", 67), Dhcp)
        discovery.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        discovery.send_dns = True
        for server in (
            discovery,
            socketserver.UDPServer((SERVER, 53), Dns),
            socketserver.UDPServer((BAD_DNS, 53), Dns),
            socketserver.ThreadingTCPServer((SERVER, 53), TcpDns),
        ):
            stack.enter_context(routing["serving"](server))
        event("ready")
        for line in sys.stdin:
            command = line.strip()
            discovery.send_dns = command != "omit"
            event(command)


@contextmanager
def start_server():
    kind = namespace()
    ip("link", "set", "lo", "up")
    ip("link", "add", CLIENT_IFACE, "type", "veth", "peer", "name", SERVER_IFACE)
    ip("link", "set", CLIENT_IFACE, "address", "02:00:00:00:00:02")
    ip("addr", "add", f"{CLIENT}/24", "dev", CLIENT_IFACE)
    ip("link", "set", CLIENT_IFACE, "up")
    ip("route", "add", "broadcast", "255.255.255.255/32", "dev", CLIENT_IFACE)
    with subprocess.Popen(
        ["unshare", "--net", sys.executable, __file__, "--server", kind],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        try:
            def expect_startup(kind):
                assert select.select([process.stdout], [], [], 5)[0], f"timeout waiting for {kind}"
                assert json.loads(process.stdout.readline())["event"] == kind

            expect_startup("namespace")
            ip("link", "set", SERVER_IFACE, "netns", str(process.pid))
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
    with daemon(binary, config, ctl, mixed):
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

        set_mode("omit")
        since = len(events)
        replace(ctl, config)
        expect_error(ctl, "no-option.test")
        assert len([e for e in events[since:] if e["event"] == "discover"]) == 1, events[since:]

        replace(ctl, config.replace(CLIENT_IFACE, "absent-dhcp"))
        expect_error(ctl, "interface-absent.test")
    print(f"{binary}: DHCP offer matching, racing, TCP retry, interface refresh and reload passed")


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
