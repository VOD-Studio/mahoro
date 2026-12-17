#!/usr/bin/env python3
"""Check reverse DNS mappings in live TCP and UDP routes."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import threading
import time


dns = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = socks["LOOPBACK"]
read = socks["read"]
target = socks["target"]
exchange = socks["exchange"]

ANSWERS = {
    b"route": "192.0.2.8",
    b"route6": "2001:db8::8",
    b"alternate": "192.0.2.9",
    b"raw-local": "127.0.0.2",
}


class UpstreamDns(socketserver.BaseRequestHandler):
    def handle(self):
        packet, server = self.request
        label = packet[13:13 + packet[12]].lower()
        end = dns["name_end"](packet, 12)
        qtype, _ = struct.unpack_from("!2H", packet, end)
        ip = ANSWERS[label]
        answer_type, family = (28, socket.AF_INET6) if ":" in ip else (1, socket.AF_INET)
        answer = b""
        if qtype == answer_type:
            wire = socket.inet_pton(family, ip)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", answer_type, 1, 1, len(wire)) + wire
        header = packet[:2] + struct.pack("!5H", 0x8180, 1, bool(answer), 0, 0)
        server.sendto(header + packet[12:end + 4] + answer, self.client_address)


def read_address(stream):
    kind = read(stream, 1)
    if kind == b"\x03":
        length = read(stream, 1)
        return kind + length + read(stream, length[0] + 2)
    return kind + read(stream, {b"\x01": 6, b"\x04": 18}[kind])


class RelayControl(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        stream.settimeout(3)
        version, count = read(stream, 2)
        assert version == 5 and 0 in read(stream, count)
        stream.sendall(b"\x05\x00")
        version, command, reserved = read(stream, 3)
        assert version == 5 and reserved == 0
        requested = read_address(stream)
        stream.sendall(b"\x05\x00\x00" + target(LOOPBACK, self.server.relay))
        if command == 3:
            self.server.retire.wait(4)
        else:
            assert command == 1
            self.server.connect_targets.append(requested)
            while data := stream.recv(4096):
                stream.sendall(data)


class RelayDatagram(socketserver.BaseRequestHandler):
    def handle(self):
        packet, server = self.request
        assert packet[:3] == b"\0\0\0", packet.hex()
        end = {1: 10, 4: 22}[packet[3]]
        reply = packet[:end] + struct.pack("!H", self.client_address[1]) + packet[end:]
        server.sendto(reply, self.client_address)


def query(listen, host, qtype=1):
    q = dns["question"](host, qtype)
    flags, records, _ = dns["decode"](dns["wait_for_dns"](listen, q), q)
    assert flags == 0x8580 and len(records) == 1 and records[0][0] == qtype, records
    return socket.inet_ntop(socket.AF_INET6 if qtype == 28 else socket.AF_INET, records[0][-1])


def tcp_echo(mixed, destination, payload):
    with socket.create_connection((LOOPBACK, mixed), timeout=3) as stream:
        stream.sendall(b"\x05\x01\x00")
        assert read(stream, 2) == b"\x05\x00"
        stream.sendall(b"\x05\x01\x00" + destination)
        assert read(stream, 3) == b"\x05\x00\x00"
        read_address(stream)
        stream.sendall(payload)
        assert read(stream, len(payload)) == payload


def verify(binary, upstream, control, echo, alternate_echo):
    ctl, mixed, listen = socks["free_ports"](3)
    config = f"""
mixed-port: {mixed}
ipv6: true
mode: rule
log-level: warning
hosts:
  local.test: 127.0.0.1
proxies:
  - name: relay
    type: socks5
    server: {LOOPBACK}
    port: {control.server_address[1]}
    udp: true
dns:
  enable: true
  ipv6: true
  listen: {LOOPBACK}:{listen}
  enhanced-mode: redir-host
  use-system-hosts: false
  nameserver: [{LOOPBACK}:{upstream}]
  default-nameserver: [{LOOPBACK}:{upstream}]
rules:
  - DOMAIN,local.test,DIRECT
  - DOMAIN,route.test,relay
  - DOMAIN,route6.test,relay
  - DOMAIN,raw-local.test,relay
  - MATCH,REJECT
"""
    request = socks["request"]
    with socks["daemon"](binary, config, ctl, mixed), ExitStack() as stack:
        source_only = target(ANSWERS[b"route"], echo)
        status, _, body = request(ctl, "GET", "/dns/query?name=route.test&type=A")
        assert status == 200 and body["Answer"][0]["data"] == ANSWERS[b"route"], body
        rejected = socks["start_client"](stack, 0.2)
        socks["no_reply"](rejected, mixed, b"\0\0\0" + source_only + b"controller query only")

        assert query(listen, "route.test") == ANSWERS[b"route"]
        assert query(listen, "raw-local.test") == ANSWERS[b"raw-local"]
        socks["no_reply"](
            rejected, mixed, b"\0\0\0" + target(ANSWERS[b"raw-local"], echo) + b"loopback upstream",
        )
        client = socks["start_client"](stack)
        exchange(client, mixed, source_only, b"mapped UDP")
        entry = socks["connection"](ctl, client)
        metadata = entry["metadata"]
        assert (metadata["host"], metadata["destinationIP"], metadata["dnsMode"]) == (
            "route.test", ANSWERS[b"route"], "redir-host",
        ), entry
        assert entry["chains"] == ["relay"] and entry["rulePayload"] == "route.test", entry

        assert query(listen, "route6.test", 28) == ANSWERS[b"route6"]
        client6 = socks["start_client"](stack)
        exchange(client6, mixed, target(ANSWERS[b"route6"], echo), b"mapped IPv6 UDP")
        assert socks["connection"](ctl, client6)["metadata"]["host"] == "route6.test"

        tcp_echo(mixed, source_only, b"mapped TCP")
        assert control.connect_targets[-1] == target("route.test", echo)

        assert query(listen, "local.test") == LOOPBACK
        local = socks["start_client"](stack)
        exchange(local, mixed, target(LOOPBACK, echo), b"static Hosts mapping")
        assert socks["connection"](ctl, local)["metadata"]["host"] == "local.test"
        assert query(listen, "alternate.test") == ANSWERS[b"alternate"]
        time.sleep(1.12)
        assert request(ctl, "POST", "/cache/dns/flush")[0] == 204

        updated = config.replace(
            "  local.test: 127.0.0.1",
            "  local.test: 127.0.0.1\n  route.test: 127.0.0.1\n  alternate.test: 127.0.0.2",
        ).replace("  - DOMAIN,route.test,relay", "  - DOMAIN,route.test,DIRECT")
        assert request(ctl, "PUT", "/configs", {"payload": updated})[0] == 204
        fresh = socks["start_client"](stack)
        source = exchange(fresh, mixed, source_only, b"retained mapping, Hosts override")
        entry = socks["connection"](ctl, fresh)
        assert entry["chains"] == ["DIRECT"] and entry["metadata"]["destinationIP"] == LOOPBACK, entry
        if alternate_echo is not None:
            alternate = target(ANSWERS[b"alternate"], alternate_echo)
            assert exchange(fresh, mixed, alternate, b"UDP destination override") == source
        with_relay = updated.replace("  - DOMAIN,route.test,DIRECT", "  - DOMAIN,route.test,relay")
        assert request(ctl, "PUT", "/configs", {"payload": with_relay})[0] == 204
        tcp_echo(mixed, source_only, b"TCP destination override")
        assert control.connect_targets[-1] == target(LOOPBACK, echo)
    print(f"{binary}: redir-host DNS mappings, routing, relay targets and reload parity passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        serving = socks["serving"]
        upstream = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), UpstreamDns)))
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        try:
            alternate_echo = stack.enter_context(serving(
                socketserver.UDPServer(("127.0.0.2", 0), socks["Echo"]),
            ))
        except OSError:
            alternate_echo = None
        relay = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), RelayDatagram)))
        control = socketserver.ThreadingTCPServer((LOOPBACK, 0), RelayControl)
        control.daemon_threads = True
        control.relay = relay
        control.retire = threading.Event()
        control.connect_targets = []
        stack.enter_context(serving(control))
        for binary in (args.original, args.build):
            if binary:
                verify(str(Path(binary).resolve()), upstream, control, echo, alternate_echo)
        control.retire.set()


if __name__ == "__main__":
    main()
