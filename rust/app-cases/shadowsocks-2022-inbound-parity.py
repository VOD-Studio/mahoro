#!/usr/bin/env python3
"""Exercise named Shadowsocks 2022 TCP listeners with the pinned mihomo client."""

import argparse
import base64
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from queue import Queue
import runpy
from select import select
import socket
import socketserver
import tempfile


cases = Path(__file__).resolve().parent
classic = runpy.run_path(str(cases / "shadowsocks-inbound-parity.py"))
outbound = runpy.run_path(str(cases / "shadowsocks-tcp-parity.py"))
udp = outbound["udp"]
read, serving, daemon, free_ports, proxy_client, request = (
    outbound[name] for name in ("read", "serving", "daemon", "free_ports", "proxy_client", "request")
)
LOOPBACK = outbound["LOOPBACK"]
METHODS = outbound["METHODS"]
GREETING = outbound["GREETING"]
PAYLOAD = outbound["PAYLOAD"]


class CaptureOpening(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection((LOOPBACK, self.server.relay), timeout=4) as upstream:
            opening = bytearray()
            waiting_for_response = True
            while readable := select([upstream, self.request], [], [], 4)[0]:
                for source in readable:
                    data = source.recv(16384)
                    if not data:
                        return
                    if source == self.request:
                        if waiting_for_response:
                            opening.extend(data)
                        upstream.sendall(data)
                    else:
                        if waiting_for_response:
                            self.server.openings.put(bytes(opening))
                            waiting_for_response = False
                        self.request.sendall(data)


def expect_closed(stream):
    try:
        assert stream.recv(1) == b""
    except ConnectionResetError:
        pass


def echo(client):
    assert read(client, len(GREETING)) == GREETING
    client.sendall(PAYLOAD)
    client.shutdown(socket.SHUT_WR)
    assert read(client, len(PAYLOAD)) == PAYLOAD
    assert not client.recv(1)


def verify(binary, original, endpoint):
    choices = list(METHODS)
    long_key = bytes(range(48))
    choices.append((METHODS[0][0], base64.b64encode(long_key).decode()))
    ctl, mixed, client_ctl, client_mixed, alternate, unsupported, no_psk, *ports = free_ports(7 + len(choices))
    proxies = []
    listeners = []
    base = {"type": "shadowsocks", "listen": LOOPBACK, "udp": False}
    for index, ((method, password), port) in enumerate(zip(choices, ports, strict=True)):
        key, _, user = password.partition(":")
        name = f"ss-{index}"
        listener = base | {"name": name, "port": port, "cipher": method, "password": key, "proxy": "Forced"}
        if user:
            listener.pop("proxy")
            listener.update(users={"account": user}, rule="known")
        elif index == len(METHODS):
            # The Go listener accepts and normalizes oversized keys. The Go client
            # requires the final key length, so it receives the normalized bytes.
            password = base64.b64encode(hashlib.sha256(long_key).digest()[:16]).decode()
        listeners.append(listener)
        proxies.append({"name": name, "type": "ss", "server": LOOPBACK, "port": port,
                        "cipher": method, "password": password})

    # The AES multi-user service shares replay tracking across both listening ports.
    replay_case = listeners[3]
    replay_case["port"] = f"{ports[3]}/{alternate}"
    listeners += [
        base | {"name": "UnsupportedUsers", "port": unsupported, "cipher": METHODS[2][0],
                "password": METHODS[2][1], "users": {"unsupported": METHODS[2][1]}},
        base | {"name": "MissingPsk", "port": no_psk, "cipher": METHODS[0][0],
                "users": {"account": METHODS[0][1]}},
    ]
    wrong_key = base64.b64encode(b"x" * 16).decode()
    proxies.append(proxies[3] | {"name": "wrong-user", "password": f"{METHODS[0][1]}:{wrong_key}"})

    def config(entries):
        return f"""mixed-port: {mixed}
mode: rule
log-level: warning
find-process-mode: off
proxies: [{{name: Forced, type: direct}}, {{name: Allowed, type: direct}}]
sub-rules:
  known: ["IN-USER,account,Allowed", "MATCH,REJECT"]
rules: ["MATCH,REJECT"]
listeners: {json.dumps(entries)}
"""

    with (tempfile.TemporaryDirectory(prefix="mahoro-ss2022-inbound-") as directory,
          ExitStack() as stack):
        capture = socketserver.ThreadingTCPServer((LOOPBACK, 0), CaptureOpening)
        capture.relay = ports[3]
        capture.openings = Queue()
        wire = stack.enter_context(serving(capture))
        proxies.append(proxies[3] | {"name": "capture", "port": wire})
        names = [proxy["name"] for proxy in proxies]
        client_config = (f"mixed-port: {client_mixed}\nmode: rule\nlog-level: warning\n"
                         f"proxies: {json.dumps(proxies)}\n"
                         f"proxy-groups: [{{name: Choose, type: select, proxies: {json.dumps(names)}}}]\n"
                         'rules: ["MATCH,Choose"]\n')
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, config(listeners), ctl, mixed, env=env))
        stack.enter_context(daemon(original, client_config, client_ctl, client_mixed))
        classic["tunnel"]["closed"](unsupported)
        classic["tunnel"]["closed"](no_psk)

        for index, (method, password) in enumerate(choices):
            name = f"ss-{index}"
            classic["select"](client_ctl, name)
            with proxy_client(client_mixed, endpoint, "socks5") as client:
                assert read(client, len(GREETING)) == GREETING
                user = "account" if ":" in password else ""
                chain, rule = ("Allowed", "InUser") if user else ("Forced", "")
                classic["session"](ctl, name, "tcp", user, chain, rule, inbound_port=ports[index])
            with proxy_client(client_mixed, endpoint, "socks5") as client:
                echo(client)
            print(f"{binary}: {method} ({name}) TCP passed", flush=True)

        classic["select"](client_ctl, "wrong-user")
        with proxy_client(client_mixed, endpoint, "socks5") as denied:
            expect_closed(denied)
        classic["select"](client_ctl, "capture")
        with proxy_client(client_mixed, endpoint, "socks5") as client:
            assert read(client, len(GREETING)) == GREETING
            opening = capture.openings.get(timeout=2)
            for port in (ports[3], alternate):
                with socket.create_connection((LOOPBACK, port), timeout=3) as duplicate:
                    duplicate.sendall(opening)
                    expect_closed(duplicate)

            assert request(ctl, "PUT", "/configs", {"payload": config(listeners)})[0] == 204
            with socket.create_connection((LOOPBACK, alternate), timeout=3) as duplicate:
                duplicate.sendall(opening)
                expect_closed(duplicate)

            changed = [entry if entry is not replay_case else entry | {"proxy": "Forced"}
                       for entry in listeners]
            assert request(ctl, "PUT", "/configs", {"payload": config(changed)})[0] == 204
            with socket.create_connection((LOOPBACK, alternate), timeout=3) as reopened:
                reopened.sendall(opening)
                assert len(read(reopened, 16)) == 16

            client.sendall(b"retained")
            assert read(client, 8) == b"retained"
        assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: SS2022 listener-wide replay tracking and reload passed", flush=True)


def udp_fallback(front_door):
    ctl, mixed, port = free_ports(3)
    method, password = METHODS[0]
    config = (f"mixed-port: {mixed}\nlog-level: warning\n"
              f"listeners:{udp['listener']('UDP', method, password, port)}")
    with tempfile.TemporaryDirectory(prefix="mahoro-ss2022-udp-fallback-") as directory:
        log = Path(directory, "fallback")
        with daemon(front_door, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
            assert log.read_bytes(), "SS2022 UDP listener requires reference fallback"
            with socket.create_connection((LOOPBACK, port), timeout=3):
                pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), outbound["Echo"])) as endpoint:
        for binary in (original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), original, endpoint)
    if args.front_door:
        udp_fallback(str(Path(args.front_door).resolve()))


if __name__ == "__main__":
    main()
