#!/usr/bin/env python3
"""Compare Sudoku proxy traffic with the pinned mihomo daemon."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import socketserver
import subprocess
import tempfile
import time

tcp = runpy.run_path(str(Path(__file__).with_name("shadowsocks-tcp-parity.py")))
udp = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "read", "request", "serving", "snapshot")
)
LOOPBACK = tcp["LOOPBACK"]
GREETING, PAYLOAD = tcp["GREETING"], tcp["PAYLOAD"]
MASTER_KEY = "02" + "00" * 31
PUBLIC_KEY = "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"
CUSTOM = ["xpxvvpvv", "vxpvxvvp"]


class FallbackEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


class UdpEndpoint(socketserver.UDPServer):
    max_packet_size = 65535


def check_validation(binary, *, front_door=False):
    base = {"name": "sample", "type": "sudoku", "server": LOOPBACK, "port": 38401, "key": MASTER_KEY}
    cases = [
        ({}, None),
        ({"http-mask": False, "http-mask-mode": "stream"}, None),
        ({"padding-max": 3}, None),
        ({"padding-min": 95}, None),
        ({"multiplex": "bad", "http-mask-multiplex": "bad", "httpmask": {"multiplex": "auto"}}, None),
        ({"key": ""}, "key is required"),
        ({"port": 0}, "invalid port: 0"),
        ({"padding-min": 101}, "padding-min must be between 0 and 100"),
        ({"padding-min": 12, "padding-max": 6}, "must be >= padding-min"),
        ({"http-mask-mode": "bad"}, "invalid http-mask-mode"),
        ({"aead-method": "bad"}, "invalid aead-method"),
        ({"table-type": "bad"}, "table-type must be"),
        ({"path-root": "multi/path"}, "must be a single path segment"),
    ]
    if front_door:
        cases.append(({"httpmask": {"mode": "ws"}}, None))
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-validate-") as home:
        config = Path(home, "config.yaml")
        fallback = Path(home, "fallback")
        for options, error in cases:
            fallback.unlink(missing_ok=True)
            config.write_text(json.dumps({"proxies": [base | options]}))
            env = dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=str(fallback))
            result = subprocess.run(
                [binary, "-d", home, "-f", str(config), "-t"], timeout=10, check=False,
                capture_output=True, text=True, env=env,
            )
            output = result.stdout + result.stderr
            if error is None:
                assert result.returncode == 0, (options, output)
            else:
                assert result.returncode != 0 and error in output, (options, output)
            if options.get("httpmask", {}).get("mode") == "ws":
                assert fallback.is_file() and fallback.read_bytes(), output
            elif error is None:
                assert not fallback.is_file() or not fallback.read_bytes(), output


def connect_tcp(mixed, port, data=PAYLOAD):
    with proxy_client(mixed, port, "socks5") as stream:
        assert read(stream, len(GREETING)) == GREETING
        stream.sendall(data)
        assert read(stream, len(data)) == data
        stream.shutdown(socket.SHUT_WR)
        assert stream.recv(1) == b""


def carrier_ids(ctl, relay_port):
    return {
        row["id"] for row in snapshot(ctl)["connections"] or []
        if row["chains"] == ["hop"] and row["metadata"]["network"] == "tcp"
        and row["metadata"]["destinationPort"] == str(relay_port)
    }


def wait_for_carrier(ctl, relay_port, previous=None):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        current = carrier_ids(ctl, relay_port)
        if len(current) == 1 and current != previous:
            return current
        time.sleep(0.02)
    raise AssertionError(f"expected one new carrier, got {carrier_ids(ctl, relay_port)}")


def wait_for_listener(port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((LOOPBACK, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise AssertionError(f"Sudoku listener did not bind port {port}")


def verify_fallback(port, raw):
    request = b"GET /health HTTP/1.1\r\nHost: fixture.test\r\n\r\n" + b"invalid-Sudoku-data"
    if raw:
        request = b"plain carrier data that must reach the fallback"
    with socket.create_connection((LOOPBACK, port), timeout=5) as peer:
        peer.sendall(request)
        assert read(peer, len(request)) == request


def exercise(client_binary, listener_binary, original, tcp_port, udp_ports, fallback_port):
    ctl, mixed, relay_ctl, relay_mixed, hop_ctl, hop_mixed, *ports = free_ports(9)
    variants = [
        ("raw-packed", {
            "aead-method": "chacha20-poly1305", "table-type": "up_entropy_down_ascii",
            "custom-tables": CUSTOM, "enable-pure-downlink": False, "padding-max": 7,
        }, {"http-mask": False, "ip-version": "ipv4"}, {"disable-http-mask": True}),
        ("legacy", {
            "aead-method": "aes-128-gcm", "table-type": "up_ascii_down_entropy",
            "custom-tables": CUSTOM, "enable-pure-downlink": True, "padding-min": 5,
        }, {"path-root": "/cover/"}, {"path-root": "/cover/"}),
        ("legacy-mux", {
            "aead-method": "none", "table-type": "prefer_ascii", "padding-max": 0,
        }, {"multiplex": "off", "http-mask-multiplex": "off", "httpmask": {"multiplex": "on"},
            "dialer-proxy": "hop"}, {}),
    ]
    proxies, listeners = [], []
    for (name, options, client, listener), port in zip(variants, ports, strict=True):
        shared = {"name": name, "type": "sudoku", "port": port} | options
        proxies.append(shared | {"server": LOOPBACK, "key": MASTER_KEY} | client)
        listeners.append(shared | {
            "listen": LOOPBACK, "key": PUBLIC_KEY, "fallback": f"{LOOPBACK}:{fallback_port}",
            "proxy": "Relay", "handshake-timeout": 1,
        } | listener)
    proxies.append({"name": "hop", "type": "socks5", "server": LOOPBACK, "port": hop_mixed})
    names = [name for name, *_ in variants]

    relay = json.dumps({
        "mixed-port": relay_mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "proxies": [{"name": "Relay", "type": "direct"}],
        "rules": ["IN-TYPE,INNER,Relay", "MATCH,REJECT"], "listeners": listeners,
    })
    client = json.dumps({
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "find-process-mode": "off",
        "proxies": proxies, "hosts": {"udp-target.test": LOOPBACK},
        "proxy-groups": [{"name": "Choose", "type": "select", "proxies": names}], "rules": ["MATCH,Choose"],
    })
    hop = json.dumps({"mixed-port": hop_mixed, "mode": "direct", "log-level": "warning"})
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-parity-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(listener_binary, relay, relay_ctl, relay_mixed, env=env))
        for port in ports:
            wait_for_listener(port)
        stack.enter_context(daemon(original, hop, hop_ctl, hop_mixed))
        stack.enter_context(daemon(client_binary, client, ctl, mixed, env=env))

        for name, relay_port in zip(names, ports, strict=True):
            status, _, info = request(ctl, "GET", f"/proxies/{name}")
            assert status == 200 and info["type"] == "Sudoku" and info["udp"] and info["uot"], info
            assert request(ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
            with proxy_client(mixed, tcp_port, "socks5") as stream:
                assert read(stream, len(GREETING)) == GREETING
                stream.sendall(PAYLOAD)
                assert read(stream, len(PAYLOAD)) == PAYLOAD
                tracked = tcp["get_connection"](ctl, stream, len(PAYLOAD), len(GREETING) + len(PAYLOAD))
                assert tracked["chains"] == [name, "Choose"], tracked
                rows = snapshot(relay_ctl)["connections"]
                matching = [
                    row for row in rows
                    if row["metadata"]["inboundName"] == name and row["metadata"]["type"] == "Sudoku"
                    and row["metadata"]["destinationPort"] == str(tcp_port)
                ]
                assert any(row["chains"] == ["Relay"] for row in matching), rows
                stream.shutdown(socket.SHUT_WR)
                assert stream.recv(1) == b""

            if name == "legacy-mux":
                with ThreadPoolExecutor(4) as parallel:
                    list(parallel.map(lambda i: connect_tcp(mixed, tcp_port, bytes([i]) * 70000), range(4)))
                old = wait_for_carrier(ctl, relay_port)
                assert request(ctl, "DELETE", "/connections/" + next(iter(old)))[0] == 204
                # The replacement carrier is dialed before the next logical stream.
                wait_for_carrier(ctl, relay_port, previous=old)
                connect_tcp(mixed, tcp_port)

            with ExitStack() as sockets:
                udp_client = udp["start_client"](sockets)
                first, second = (udp["target"](LOOPBACK, port) for port in udp_ports)
                udp["exchange"](udp_client, mixed, first, bytes(range(256)) * 31)
                udp["exchange"](udp_client, mixed, second, b"")
                domain = udp["target"]("udp-target.test", udp_ports[0])
                udp["exchange"](udp_client, mixed, domain, b"host", origin=first)
                tracker = udp["connection"](ctl, udp_client)
                assert tracker["chains"] == [name, "Choose"], tracker
                assert tracker["metadata"]["remoteDestination"] == LOOPBACK, tracker
            verify_fallback(relay_port, raw=name == "raw-packed")
            print(f"{Path(client_binary).name} -> {Path(listener_binary).name}: {name} TCP, UDP and fallback passed", flush=True)

        assert request(ctl, "PUT", "/proxies/Choose", {"name": "raw-packed"})[0] == 204
        with proxy_client(mixed, tcp_port, "socks5") as held:
            assert read(held, len(GREETING)) == GREETING
            new_relay = json.loads(relay)
            new_relay["listeners"][0]["key"] = "sudoku-reloaded-key"
            assert request(relay_ctl, "PUT", "/configs", {"payload": json.dumps(new_relay)})[0] == 204
            held.sendall(b"preserved after reload")
            assert read(held, len(b"preserved after reload")) == b"preserved after reload"
            new_client = json.loads(client)
            new_client["proxies"][0]["key"] = "sudoku-reloaded-key"
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(new_client)})[0] == 204
            assert request(ctl, "PUT", "/proxies/Choose", {"name": "raw-packed"})[0] == 204
            connect_tcp(mixed, tcp_port)
        print(f"{Path(client_binary).name} -> {Path(listener_binary).name}: credential reload passed", flush=True)

        assert not fallback.exists() or not fallback.read_bytes(), fallback


def check_modern_fallback(front_door, tcp_port):
    ctl, mixed, relay_ctl, relay_mixed, port = free_ports(5)
    options = {"name": "websocket", "type": "sudoku", "port": port, "httpmask": {"mode": "ws"}}
    listener = json.dumps({
        "mixed-port": relay_mixed, "mode": "direct", "log-level": "warning",
        "listeners": [options | {"key": PUBLIC_KEY, "listen": LOOPBACK}],
    })
    client = json.dumps({
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "proxies": [options | {"key": MASTER_KEY, "server": LOOPBACK}],
        "rules": ["MATCH,websocket"],
    })
    with tempfile.TemporaryDirectory(prefix="mahoro-sudoku-ws-fallback-") as home, ExitStack() as stack:
        logs = []
        for name, payload, controller, ready_port in (
            ("listener", listener, relay_ctl, relay_mixed), ("client", client, ctl, mixed),
        ):
            directory = Path(home, name)
            directory.mkdir()
            config = directory / "config.yaml"
            config.write_text(payload)
            fallback = directory / "fallback"
            logs.append(fallback)
            output = stack.enter_context((directory / "output.log").open("w+"))
            process = subprocess.Popen(
                [front_door, "-d", str(directory), "-f", str(config), "-ext-ctl", f"{LOOPBACK}:{controller}"],
                env=dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=str(fallback)),
                stdout=output, stderr=subprocess.STDOUT, start_new_session=True,
            )
            stack.callback(stop_process_group, process)
            for _ in range(200):
                if process.poll() is not None:
                    break
                try:
                    if request(controller, "GET", "/configs", auth=None)[0] == 200:
                        with socket.create_connection((LOOPBACK, ready_port), timeout=0.2):
                            pass
                        break
                except OSError:
                    pass
                time.sleep(0.025)
            else:
                output.seek(0)
                raise AssertionError(output.read())
            assert process.poll() is None, (directory / "output.log").read_text()
            if name == "listener":
                wait_for_listener(port)
        with proxy_client(mixed, tcp_port, "socks5") as stream:
            assert read(stream, len(GREETING)) == GREETING
            stream.sendall(PAYLOAD)
            assert read(stream, len(PAYLOAD)) == PAYLOAD
        assert all(log.is_file() and log.read_bytes() for log in logs)
    print("Front Door: WebSocket configuration preserved by fallback in both directions", flush=True)


def stop_process_group(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="rust/app/target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--direction", choices=("outbound", "inbound", "both"), default="both")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    check_validation(original)
    with ExitStack() as resources:
        tcp_peer = resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), tcp["Echo"])))
        fallback = resources.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), FallbackEcho)))
        udp_ports = [resources.enter_context(serving(UdpEndpoint((LOOPBACK, 0), udp["Echo"]))) for _ in range(2)]
        endpoint_args = (original, tcp_peer, udp_ports, fallback)
        exercise(original, original, *endpoint_args)
        if args.reference_only:
            return
        for path, is_front_door in ((args.build, False), (args.front_door, True)):
            if not path:
                continue
            binary = str(Path(path).resolve())
            check_validation(binary, front_door=is_front_door)
            if args.direction in ("outbound", "both"):
                exercise(binary, original, *endpoint_args)
            if args.direction in ("inbound", "both"):
                exercise(original, binary, *endpoint_args)
            if args.direction == "both":
                exercise(binary, binary, *endpoint_args)
            if is_front_door:
                check_modern_fallback(binary, tcp_peer)


if __name__ == "__main__":
    main()
