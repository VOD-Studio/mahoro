#!/usr/bin/env python3
"""Exercise native WireGuard against peers built from Mihomo's pinned Go dependencies."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import base64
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
def peer(binary, v4, v6, client_public=None, log=None, awg=None, outer_ipv6=False):
    args = [str(binary), v4, v6] + ([client_public] if client_public else [])
    env = dict(os.environ)
    if awg is not None:
        env.update(awg_peer_env(awg))
    if outer_ipv6:
        env["MAHORO_WG_PEER_IPV6"] = "1"
    with (log.open("w") if log else nullcontext()) as stderr, subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, text=True,
            env=env) as process:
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
                payload = data[len(header):]
                if len(state.first_datagrams) < state.capture:
                    state.first_datagrams.append(payload)
                if state.drop is not None and state.drop(payload):
                    return
                udp.sendto(payload, peer)
                return


@contextmanager
def relay(*peers, capture=4, drop=None):
    udp = relay_socket(peers)
    udp.capture = capture
    udp.drop = drop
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
    udp.first_datagrams = []
    udp.capture = 4
    udp.drop = None
    udp.forwarding = True
    return udp


def node(peer):
    return {"server": LOOPBACK, "port": peer["port"], "public-key": peer["public"],
            "pre-shared-key": peer["psk"]}


def config(mixed, first, second=None, upstream=None, ip_stack=None, awg=None):
    wg = {"name": "wg", "type": "wireguard", "private-key": first["private"],
          "ip": "10.173.0.2/32", "ipv6": "fd73::2/128", "udp": True, "mtu": 1408,
          "persistent-keepalive": 1}
    proxies = [wg]
    if second:
        first_allowed = ["0.0.0.0/0", "::/0"] if awg is not None else ["10.173.0.1/32"]
        wg["peers"] = [dict(node(first), **{"allowed-ips": first_allowed}),
                       dict(node(second), **{"allowed-ips": ["fd73::3/128"]})]
    else:
        wg.update(node(first))
    if upstream:
        wg["dialer-proxy"] = upstream["name"]
        proxies.append(upstream)
    if ip_stack is not None:
        wg["ip-stack"] = ip_stack
    if awg is not None:
        wg["amnezia-wg-option"] = awg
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


def wait_for_tcp(mixed, service):
    deadline = time.monotonic() + 7
    while True:
        try:
            check_tcp(mixed, service)
            return
        except (OSError, AssertionError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.025)


def check_udp(mixed, services):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(7)
        for service in [*services, services[0]]:
            payload = bytes(range(240)) * 5
            packet = b"\0\0\0" + target(service["ip"], service["udp"]) + payload
            response = b"\0\0\0" + target(service.get("answer", service["ip"]), service["udp"]) + payload
            client.sendto(packet, (LOOPBACK, mixed))
            assert client.recvfrom(4096) == (response, (LOOPBACK, mixed))


def verify(binary, first, fallback_log, second=None, upstream=None, ip_stack=None, awg=None):
    mixed, controller_port = free_ports(2)
    if ip_stack:
        name = f"congestion {ip_stack['congestion-controller']} ({ip_stack.get('mode', 'auto')})"
    elif awg is not None:
        name = f"AmneziaWG version {awg['version']}" + (" via SOCKS5" if upstream else "")
        if second:
            name += " with multiple peers"
    else:
        name = "multi-peer" if second else "SOCKS5 upstream" if upstream else "single peer"
    print(f"{binary.name}: testing {name}", flush=True)
    services = [first["echo"][0], second["echo"][1]] if second else first["echo"]
    with daemon(str(binary), config(mixed, first, second, upstream, ip_stack, awg), controller_port, mixed,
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
    overlay.write_text(json.dumps({"Replace": {str(module / test): str(CASES.parent / "fixtures" / test)}}))
    trace = ROOT / "crates/mahoro-tun/tests/fixtures/bbr-v1-trace.txt"
    subprocess.run(["go", "-C", str(module), "test", "-mod=readonly", "-overlay", str(overlay),
                    "-run", "^TestMahoroWireGuardBbrV1Trace$", "-count=2", "-v", "."],
                   env=dict(os.environ, MAHORO_BBR_V1_TRACE=str(trace)), check=True)


def awg_peer_env(awg):
    options = {key.replace("-", "_"): value for key, value in awg.items() if key != "version"}
    if key := options.get("header_protection_key"):
        options["header_protection_key"] = base64.b64decode(key).hex()
    return {
        "MAHORO_AWG_VERSION": "3" if awg["version"] == 3 else "legacy",
        "MAHORO_AWG_PEER": "".join(
            f"{key}={str(value).lower() if isinstance(value, bool) else value}\n"
            for key, value in options.items()
        ),
    }


def verify_awg(binary, fixture, fallback_log):
    fixed = {"version": 1, "s1": 21, "s2": 29, "jc": 3, "jmin": 48, "jmax": 64,
             "h1": 100001, "h2": 200002, "h3": 300003, "h4": 400004}
    ranged = dict(fixed, version=2, s3=20, s4=11,
                  h1="100000-100019", h2="200000-200019", h3="300000-300019", h4="400000-400019")
    protected = {"version": 3, "s1": 12, "s2": 12, "s3": 12, "s4": 12,
                 "jc": 3, "jmin": 48, "jmax": 64, "content-padding-addition": "8-20",
                 "header-protection-key": base64.b64encode(bytes(range(1, 33))).decode(),
                 "rekey-timeout": "2-3", "random-trailers": True, "disable-cookies": True}
    for options in (fixed, ranged, protected):
        with peer(fixture, "10.173.0.1", "fd73::1", awg=options) as first:
            verify(binary, first, fallback_log, awg=options)
            if options is ranged:
                with peer(fixture, "10.173.0.3", "fd73::3", first["client-public"], awg=options) as second:
                    verify(binary, first, fallback_log, second=second, awg=options)
                with relay((LOOPBACK, first["port"])) as (udp, upstream):
                    verify(binary, first, fallback_log, upstream=upstream, awg=options)
                    assert len(udp.first_datagrams) == 4, "AmneziaWG traffic bypassed the named upstream"
                    *junk, initiation = udp.first_datagrams
                    assert all(options["jmin"] <= len(packet) <= options["jmax"] for packet in junk)
                    assert len(initiation) == 148 + options["s1"]
                    header = struct.unpack_from("<I", initiation, options["s1"])[0]
                    assert 100000 <= header <= 100019
    verify_refresh(binary, fixture, fallback_log, use_relay=False, awg=ranged)


def verify_awg_templates(binary, fixture, fallback_log):
    legacy = {
        "version": 1, "itime": 8, "jc": 2, "jmin": 32, "jmax": 36, "s1": 21,
        "h1": 100001, "h2": 200002, "h3": 300003, "h4": 400004,
        "i1": "<b 0Xabc><c><t><rd 3>", "i2": "<b 0xe201><rc 4>",
        "i3": "<b 0xe203><r 5>", "i4": "<b 0xe204>", "i5": "<b 0xe205>",
        "j1": "<b 0xf501><c><wt 30>", "j2": "<b 0xf502>", "j3": "<b 0xf503>",
    }
    retries = []
    resumed = threading.Event()

    def drop_first_two(packet):
        if len(packet) == 169 and struct.unpack_from("<I", packet, 21)[0] == legacy["h1"]:
            retries.append(time.monotonic())
            if len(retries) <= 2:
                return True
            resumed.set()
        return False

    with peer(fixture, "10.173.0.1", "fd73::1", awg=legacy) as first, \
            relay((LOOPBACK, first["port"]), capture=22, drop=drop_first_two) as (udp, upstream):
        mixed, controller_port = free_ports(2)
        before = int(time.time())
        with daemon(str(binary), config(mixed, first, upstream=upstream, awg=legacy),
                    controller_port, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}), \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trigger:
            service = first["echo"][0]
            trigger.sendto(b"\0\0\0" + target(service["ip"], service["udp"]) + b"connect",
                           (LOOPBACK, mixed))
            assert resumed.wait(18), "AmneziaWG did not retry both lost initiations"
            check_tcp(mixed, service)
            check_udp(mixed, first["echo"])
        packets = udp.first_datagrams
        first_i, j, next_i = packets[:8], packets[8:14], packets[14:22]
        assert len(retries) >= 3 and retries[1] - retries[0] < 8 < retries[2] - retries[0], retries
        for special, counter in ((first_i, 0), (next_i, (1 << 64) - 2)):
            assert special[0][:2] == bytes.fromhex("0abc")
            assert struct.unpack_from(">Q", special[0], 2)[0] == counter
            assert before <= struct.unpack_from(">Q", special[0], 10)[0] <= int(time.time())
            assert special[0][18:].isdigit() and len(special[0]) == 21
            assert special[1][:2] == b"\xe2\x01" and special[1][2:].isalnum()
            assert special[2][:2] == b"\xe2\x03" and len(special[2]) == 7
            assert special[3:5] == [b"\xe2\x04", b"\xe2\x05"]
        assert j[0] == b"\xf5\x01" + ((1 << 64) - 2).to_bytes(8, "big")
        assert j[1:3] == [b"\xf5\x02", b"\xf5\x03"]
        assert all(32 <= len(packet) < 36 for burst in (first_i, j, next_i) for packet in burst[-3:-1])
    assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"

    protected = {
        "version": 3, "s1": 19, "s2": 26, "s3": 12, "s4": 15, "jc": 3, "jmin": 1301, "jmax": 1301,
        "header-protection-key": base64.b64encode(bytes(range(1, 33))).decode(),
        "random-trailers": True,
        "i1": "<b 0x0301><t><d><ds><dz 3><rc 4><rd 4>", "i5": "<b 0x0305>",
    }
    with peer(fixture, "10.173.0.1", "fd73::1", awg=protected) as first, \
            relay((LOOPBACK, first["port"]), capture=6) as (udp, upstream):
        before = int(time.time())
        verify(binary, first, fallback_log, upstream=upstream, awg=protected)
        template, last, *junk, initiation = udp.first_datagrams
        assert last == bytes.fromhex("0305") and template[:2] == bytes.fromhex("0301")
        assert before <= struct.unpack_from(">I", template, 2)[0] <= int(time.time())
        assert template[6:9] == bytes(3) and len(template) == 17
        assert template[9:13].isalpha() and template[13:17].isdigit()
        assert [len(packet) for packet in junk] == [1301] * 3
        assert len(initiation) >= 167
    print(f"{binary.name}: AmneziaWG templates, retries, and itime passed", flush=True)


def measure_awg_retry(binary, fixture, fallback_log, options, timeout, keepalive=1,
                      kick_keepalive=False, queue_data=False):
    attempts = []
    retried = threading.Event()
    prefix = options.get("s1", 0)
    tag = struct.pack("<I", options.get("h1", 1))

    def drop_first_initiation(packet):
        if len(packet) == prefix + 148 and packet[prefix:prefix + 4] == tag:
            attempts.append(time.monotonic())
            if len(attempts) == 1:
                return True
            retried.set()
        return False

    with peer(fixture, "10.173.0.1", "fd73::1", awg=options) as first, \
            relay((LOOPBACK, first["port"]), drop=drop_first_initiation) as (udp, upstream):
        mixed, controller_port = free_ports(2)
        service = first["echo"][0]
        body = json.loads(config(mixed, first, upstream=upstream, awg=options))
        node_config = body["proxies"][0]
        node_config["persistent-keepalive"] = keepalive
        destination = service["ip"]
        if kick_keepalive or queue_data:
            # Wake the device without adding a packet to its handshake queue.
            node_config["peers"] = [dict(node(first), **{
                "allowed-ips": [service["ip"] + "/32", first["echo"][1]["ip"] + "/128"],
            })]
            destination = "10.173.0.9"
        with daemon(str(binary), json.dumps(body),
                    controller_port, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}), \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trigger:
            if queue_data:
                trigger.sendto(b"\0\0\0" + target(destination, service["udp"]) + b"warmup",
                               (LOOPBACK, mixed))
                for _ in range(30):
                    _, _, snapshot = request(controller_port, "GET", "/connections")
                    if any(entry["metadata"]["destinationIP"] == destination
                           for entry in snapshot.get("connections") or []):
                        break
                    time.sleep(0.05)
                else:
                    raise AssertionError("AmneziaWG warmup socket did not open")
                destination = service["ip"]
            started = time.monotonic()
            header = b"\0\0\0" + target(destination, service["udp"])
            trigger.sendto(header + b"connect", (LOOPBACK, mixed))
            if queue_data:
                time.sleep(0.25)
                trigger.sendto(header + b"queued", (LOOPBACK, mixed))
            assert retried.wait(timeout), "AmneziaWG did not retry after losing its initial handshake"
            check_tcp(mixed, service)
            check_udp(mixed, first["echo"])
    assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
    return attempts[0] - started, attempts[1] - attempts[0], udp.first_datagrams


def verify_awg_timers(binary, fixture, fallback_log):
    for timeout, earliest, latest in (("0-1", 0, 2), ("0", 4.9, 6.3)):
        options = {"version": 3, "rekey-timeout": timeout}
        _, gap, _ = measure_awg_retry(binary, fixture, fallback_log, options, 9)
        assert earliest <= gap < latest, (timeout, gap)
        print(f"{binary.name}: AmneziaWG rekey-timeout={timeout} retried in {gap:.3f}s", flush=True)
    options = {
        "version": 1, "s1": 21, "h1": 100001,
        "i1": "<b 0x1101><wt 3300><wt 3300>", "j1": "<b 0x2201>", "itime": 30,
    }
    for keepalive, earliest, latest in ((60, 4.9, 6.3), (1, 0.9, 2)):
        initial, gap, packets = measure_awg_retry(binary, fixture, fallback_log, options, 17,
                                                   keepalive=keepalive, kick_keepalive=True)
        assert packets[0] == bytes.fromhex("1101") and packets[2] == bytes.fromhex("2201"), packets
        assert initial >= 6.5 and earliest <= gap < latest, (keepalive, initial, gap)
        print(f"{binary.name}: AmneziaWG 6.6s template with keepalive={keepalive}"
              f" retried {gap:.3f}s after transmission", flush=True)
    initial, gap, packets = measure_awg_retry(binary, fixture, fallback_log, options, 17,
                                               keepalive=0, queue_data=True)
    assert packets[0] == bytes.fromhex("1101") and packets[2] == bytes.fromhex("2201"), packets
    assert initial >= 6.5 and gap < 0.75, (initial, gap)
    print(f"{binary.name}: AmneziaWG retried after {gap:.3f}s with another packet queued", flush=True)


def verify_awg_key_expiry(binary, fixture, fallback_log, overlap):
    # Use the legacy device's real 180-second session lifetime. In the first
    # case the packet arrives during the five-second minimum rekey interval.
    # In the second it can start a fresh initiation before the delayed rekey
    # is transmitted, making that earlier response ineligible.
    options = {"version": 1, "s1": 21, "h1": 100001, "i1": "<b 0x1101>",
               "j1": "<b 0x2201>", "itime": 170 if overlap else 240}
    options["i1" if overlap else "j1"] += "<wt 3300><wt 3300>"
    events = []

    def observe(packet):
        if packet in (bytes.fromhex("1101"), bytes.fromhex("2201")):
            kind = "I" if packet[0] == 0x11 else "J"
        elif len(packet) == 169 and packet[21:25] == struct.pack("<I", 100001):
            kind = "init"
        elif packet[:4] == struct.pack("<I", 4) and len(packet) > 32:
            kind = "data"
        else:
            return False
        if len(events) < 50:
            events.append((time.monotonic(), kind))
        return False

    with peer(fixture, "10.173.0.1", "fd73::1", awg=options) as first, \
            relay((LOOPBACK, first["port"]), drop=observe) as (_, upstream):
        mixed, controller_port = free_ports(2)
        service = first["echo"][0]
        body = json.loads(config(mixed, first, upstream=upstream, awg=options))
        body["proxies"][0]["persistent-keepalive"] = 0
        body["log-level"] = "error"
        with daemon(str(binary), json.dumps(body), controller_port, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}), \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trigger:
            trigger.settimeout(12)
            header = b"\0\0\0" + target(service["ip"], service["udp"])

            def echo(payload):
                trigger.sendto(header + payload, (LOOPBACK, mixed))
                assert trigger.recvfrom(4096) == (header + payload, (LOOPBACK, mixed)), events

            try:
                echo(b"initial")
            except TimeoutError:
                assert not events, events
                echo(b"initial")
            started = next(stamp for stamp, kind in events if kind == "init")
            for offset, payload in ((175 if overlap else 178, b"renew"), (180.6, b"queued")):
                time.sleep(max(0, started + offset - time.monotonic()))
                echo(payload)
            trace = [(stamp - started, kind) for stamp, kind in events]
            preambles = [kind for _, kind in trace if kind in ("I", "J")]
            attempts = [stamp for stamp, kind in trace if kind == "init"]
            data = [stamp for stamp, kind in trace if kind == "data"]
            assert preambles == (["I", "I", "J"] if overlap else ["I", "J"]), trace
            assert len(attempts) == len(preambles) and len(data) == 3, trace
            assert 170 < data[1] < 180 and data[2] >= attempts[-1], trace
            if overlap:
                assert 181.5 <= attempts[1] < 182.2 and 4.9 <= attempts[2] - attempts[1] < 5.8, trace
            else:
                assert 184.5 <= attempts[1] < 185.3, trace
            check_tcp(mixed, service)
            check_udp(mixed, first["echo"])
    assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
    print(f"{binary.name}: AmneziaWG expiry with {''.join(preambles)} templates, "
          f"queued packet recovered at {data[2]:.3f}s and TCP/UDP passed", flush=True)


def verify_awg_retry_budget(binary, fixture, fallback_log):
    # Go gives up when the retransmission count is strictly greater than the
    # configured limit. A data packet resets it even during the one-second
    # throttle. Losing every attempt also tests queue cleanup before recovery.
    for maximum, renewals, expected in ((1, (), 3), (1, (2,), 4), (1, (2, 3), 5), (None, (), 20)):
        options = {"version": 3, "s1": 21, "h1": 100001, "rekey-timeout": 1}
        if maximum is not None:
            options["max-handshake-attempts"] = maximum
        attempts = []
        observed = threading.Condition()
        recover = threading.Event()

        def drop_initiation(packet):
            if len(packet) != 169 or packet[21:25] != struct.pack("<I", 100001):
                return False
            with observed:
                attempts.append(time.monotonic())
                observed.notify_all()
                return not recover.is_set()

        with peer(fixture, "10.173.0.1", "fd73::1", awg=options) as first, \
                relay((LOOPBACK, first["port"]), drop=drop_initiation) as (_, upstream):
            mixed, controller_port = free_ports(2)
            service = first["echo"][0]
            body = json.loads(config(mixed, first, upstream=upstream, awg=options))
            body["proxies"][0]["persistent-keepalive"] = 0
            body["log-level"] = "error"
            with daemon(str(binary), json.dumps(body), controller_port, mixed,
                        env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}), \
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as trigger:
                trigger.settimeout(5)
                header = b"\0\0\0" + target(service["ip"], service["udp"])
                with observed:
                    # The mixed TCP listener can become ready before UDP.
                    for _ in range(8):
                        trigger.sendto(header + b"initial", (LOOPBACK, mixed))
                        if observed.wait_for(lambda: attempts, timeout=0.25):
                            break
                    assert attempts, "AmneziaWG handshake never started"
                    for at in renewals:
                        assert observed.wait_for(lambda: len(attempts) >= at, timeout=4), attempts
                        trigger.sendto(header + b"renew", (LOOPBACK, mixed))
                    assert observed.wait_for(lambda: len(attempts) >= expected, timeout=expected * 1.6 + 2), attempts
                    assert not observed.wait_for(lambda: len(attempts) > expected, timeout=1.9), attempts
                    assert all(0.99 <= b - a < 1.8 for a, b in zip(attempts, attempts[1:])), attempts
                    recover.set()
                trigger.sendto(header + b"recovered", (LOOPBACK, mixed))
                assert trigger.recvfrom(4096) == (header + b"recovered", (LOOPBACK, mixed))
                check_tcp(mixed, service)
                check_udp(mixed, first["echo"])
        assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
        print(f"{binary.name}: AmneziaWG limit={maximum or 'default'}, renewals={renewals}, "
              f"{expected} initiations and recovery passed", flush=True)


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


class ReservedForwarder(socketserver.BaseRequestHandler):
    def handle(self):
        data, udp = self.request
        state = self.server
        if self.client_address == state.peer:
            if state.client is not None:
                # The client must clear reply-side reserved bytes before decoding.
                packet = data[:1] + b"\x09\x09\x09" + data[4:]
                state.reply_socket.sendto(packet, state.client)
            return
        state.client = self.client_address
        state.reserved.add(data[1:4])
        udp.sendto(data[:1] + b"\0\0\0" + data[4:], state.peer)


def verify_reserved_roaming(binary, fixture, fallback_log):
    with ExitStack() as stack:
        first = stack.enter_context(peer(fixture, "10.173.0.1", "fd73::1", outer_ipv6=True))
        second = stack.enter_context(peer(fixture, "10.173.0.3", "fd73::3", first["client-public"],
                                          outer_ipv6=True))

        def forwarder(destination):
            server = socks["EchoV6"](("::1", 0), ReservedForwarder)
            server.peer = ("::1", destination["port"], 0, 0)
            server.client = None
            server.reserved = set()
            server.reply_socket = server.socket
            stack.enter_context(serving(server))
            return server, dict(destination, port=server.server_address[1])

        configured, first_endpoint = forwarder(first)
        roamed, _ = forwarder(first)
        stable, second_endpoint = forwarder(second)
        mixed, controller_port = free_ports(2)
        body = json.loads(config(mixed, first_endpoint, second_endpoint))
        outbound = body["proxies"][0]
        for configured_peer in outbound["peers"]:
            configured_peer["server"] = "::1"
        default = b"\x0a\x14\x1e"
        override = b"\x0b\x15\x1f"
        outbound["reserved"] = list(default)
        outbound["peers"][0]["reserved"] = list(override)

        stack.enter_context(daemon(str(binary), json.dumps(body), controller_port, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}))
        v4, v6 = first["echo"][0], second["echo"][1]
        wait_for_tcp(mixed, v4)
        check_tcp(mixed, v6)
        check_udp(mixed, [v4, v6])
        assert configured.reserved == {override}, configured.reserved
        assert stable.reserved == {default}, stable.reserved
        with connect_tcp(mixed, v4) as stream:
            assert not roamed.reserved
            configured.reply_socket = roamed.socket
            payload = b"existing TCP stream across WireGuard endpoint roaming"
            stream.sendall(payload)
            assert read(stream, len(payload)) == payload
            check_udp(mixed, [v4, v6])
            assert roamed.reserved == {default}, roamed.reserved
            assert configured.reserved == {override}, configured.reserved
            assert stable.reserved == {default}, stable.reserved
    assert not fallback_log.exists() or not fallback_log.read_text(), "unexpected Front Door fallback"
    print(f"{binary.name}: WireGuard reserved bytes across peer roaming passed", flush=True)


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


def verify_refresh(binary, fixture, fallback_log, use_relay, awg=None):
    with ExitStack() as stack:
        first = stack.enter_context(peer(fixture, "10.173.0.1", "fd73::1", awg=awg))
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
        body = json.loads(config(mixed, first, upstream=upstream, awg=awg))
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


def verify_literal_endpoints(binary, fixture, fallback_log):
    with ExitStack() as stack:
        dns = socketserver.UDPServer((LOOPBACK, 0), GlobalDns)
        dns.questions = []
        nameserver = f"{LOOPBACK}:{stack.enter_context(serving(dns))}"

        def exercise(host, preference=None, *, outer_ipv6=False, multiple=False, reachable=True):
            with ExitStack() as case:
                first = case.enter_context(peer(fixture, "10.173.0.1", "fd73::1", outer_ipv6=outer_ipv6))
                other = None
                if multiple:
                    other = case.enter_context(peer(fixture, "10.173.0.3", "fd73::3", first["client-public"]))
                mixed, ctl = free_ports(2)
                body = json.loads(config(mixed, first, second=other))
                body["dns"] = {"enable": True, "ipv6": False, "nameserver": [nameserver],
                               "proxy-server-nameserver": [nameserver]}
                wg = body["proxies"][0]
                endpoint = wg["peers"][0] if other else wg
                endpoint["server"] = host
                if preference is not None:
                    wg["ip-version"] = preference
                services = [first["echo"][0], other["echo"][1]] if other else first["echo"]

                case.enter_context(daemon(str(binary), json.dumps(body), ctl, mixed,
                                          env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback_log)}))
                if reachable:
                    # The controller can be ready while Mihomo still starts its ingress.
                    wait_for_tcp(mixed, services[0])
                    for service in services[1:]:
                        check_tcp(mixed, service)
                    check_udp(mixed, services)
                else:
                    try:
                        check_tcp(mixed, services[0])
                    except (OSError, AssertionError):
                        pass
                    else:
                        raise AssertionError((binary, host, preference, "unexpected connection"))
            assert not dns.questions, (binary, host, dns.questions)
            assert not fallback_log.exists() or not fallback_log.read_bytes(), fallback_log
            result = "IPv4/IPv6 TCP and UDP passed" if reachable else "mismatched family rejected"
            print(f"{binary.name}: literal endpoint {host}, {preference or 'auto'}, {result}", flush=True)

        exercise(LOOPBACK, "ipv4")
        exercise("::1", "ipv6", outer_ipv6=True)
        exercise("[::1]", outer_ipv6=True)
        interfaces = {name for _, name in socket.if_nameindex()}
        zone = next((name for name in ("lo", "lo0") if name in interfaces), None)
        if zone is not None:
            exercise(f"[::1%{zone}]", "ipv6", outer_ipv6=True)
        exercise("[::1]", outer_ipv6=True, multiple=True)
        exercise(LOOPBACK, "ipv6", reachable=False)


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
        wait_for_tcp(mixed, v4)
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
    selection.add_argument("--only-literal-endpoints", action="store_true",
                           help="only run numeric peer endpoint cases")
    selection.add_argument("--only-dns", action="store_true", help="only run in-tunnel DNS cases")
    selection.add_argument("--only-congestion", action="store_true", help="only run congestion control cases")
    selection.add_argument("--only-roaming", action="store_true", help="only run the endpoint roaming case")
    selection.add_argument("--only-awg", action="store_true", help="only run AmneziaWG cases")
    selection.add_argument("--only-awg-templates", action="store_true", help="only run AmneziaWG template cases")
    selection.add_argument("--only-awg-timers", action="store_true", help="only run AmneziaWG timer cases")
    selection.add_argument("--only-awg-retry-budget", action="store_true",
                           help="run extended AmneziaWG loss and recovery cases")
    selection.add_argument("--only-awg-key-expiry", action="store_true",
                           help="run the three-minute AmneziaWG key expiry cases")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-wireguard-") as directory:
        fixture = Path(directory, "peer")
        fallback_log = Path(directory, "fallback.log")
        subprocess.run(["go", "-C", str(ROOT / "reference/mihomo"), "build", "-mod=readonly",
                        "-tags", "with_gvisor", "-o", str(fixture),
                        str(CASES.parent / "fixtures/wireguard-peer.go")], check=True)
        if not (args.only_literal_endpoints or args.only_dns or args.only_roaming or args.only_awg
                or args.only_awg_templates
                or args.only_awg_timers or args.only_awg_retry_budget or args.only_awg_key_expiry):
            verify_bbr_v1_trace(directory)
        for binary in (Path(path).resolve() for path in (args.original, args.build, args.front_door) if path):
            if args.only_literal_endpoints:
                verify_literal_endpoints(binary, fixture, fallback_log)
                continue
            if args.only_roaming:
                verify_reserved_roaming(binary, fixture, fallback_log)
                continue
            if args.only_awg_timers:
                verify_awg_timers(binary, fixture, fallback_log)
                continue
            if args.only_awg_retry_budget:
                verify_awg_retry_budget(binary, fixture, fallback_log)
                continue
            if args.only_awg_key_expiry:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    cases = [pool.submit(verify_awg_key_expiry, binary, fixture, fallback_log, overlap)
                             for overlap in (False, True)]
                    for case in cases:
                        case.result()
                continue
            if args.only_awg_templates:
                verify_awg_templates(binary, fixture, fallback_log)
                continue
            if args.only_awg:
                verify_awg(binary, fixture, fallback_log)
                verify_awg_templates(binary, fixture, fallback_log)
                verify_awg_timers(binary, fixture, fallback_log)
                continue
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
                verify_literal_endpoints(binary, fixture, fallback_log)
                for use_relay in (False, True):
                    verify_refresh(binary, fixture, fallback_log, use_relay)
                verify_reserved_roaming(binary, fixture, fallback_log)
                verify_reconnect(binary, fixture, fallback_log)
                verify_congestion(binary, fixture, fallback_log)
                verify_awg(binary, fixture, fallback_log)
                verify_awg_templates(binary, fixture, fallback_log)
                verify_awg_timers(binary, fixture, fallback_log)
            for protocol in ("udp", "tcp", "tls"):
                verify_remote_dns(binary, fixture, fallback_log, protocol)


if __name__ == "__main__":
    main()
