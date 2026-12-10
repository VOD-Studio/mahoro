#!/usr/bin/env python3
"""Compare Hysteria 1 FakeTCP outbounds with the pinned Go client in a private network namespace.

The script first checks the unprivileged failure and `-t` on the host, then re-runs itself under
`unshare --user --map-root-user --net` so raw sockets and iptables rules stay in the namespace.
A raw-socket sniffer checks every TCP segment the client sends, and the iptables state is compared
while the flow is open and after the daemon exits.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager


CASES = Path(__file__).resolve().parent
outbound = runpy.run_path(str(CASES / "hysteria-outbound-parity.py"))
daemon, free_ports, request, read = (outbound[name] for name in ("daemon", "free_ports", "request", "read"))
tcp, tcp_echo, udp_client, udp_echo = (outbound[name] for name in ("tcp", "tcp_echo", "udp_client", "udp_echo"))
LOOPBACK = "127.0.0.1"
DUMMY, DUMMY_ADDRESS = "mahoro0", "192.0.2.10"
SYN, PSH, ACK = 0x02, 0x08, 0x10


def free_port(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family) as probe:
        probe.bind((address, 0))
        return probe.getsockname()[1]


@contextmanager
def peer(binary, address, mode, port):
    bind = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    process = subprocess.Popen(
        [binary, bind, mode, "outbound"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "MAHORO_HYSTERIA_OBFS": "fixture-obfs"}, text=True,
    )
    events = []
    try:
        actual = process.stdout.readline().strip()
        assert actual == bind, (actual, process.stderr.read())
        yield bytes.fromhex(process.stdout.readline().strip()), events
    finally:
        if process.poll() is None:
            process.terminate()
        stdout, stderr = process.communicate(timeout=5)
        events.extend(line.split() for line in stdout.splitlines() if line.startswith("authenticated "))
        assert not stderr, stderr


def ones_complement(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xffff:
        total = (total & 0xffff) + (total >> 16)
    return total


class Sniffer:
    """Records TCP segments to and from the server port with their TTL or hop limit.

    Capture runs in a separate process so the 128 KiB bursts are read without contending with the
    test traffic; `SO_RXQ_OVFL` proves that no segment was dropped before it was read.
    """

    def __init__(self, server, port):
        self.ipv6, self.server, self.port, self.segments = ":" in server, server, port, []
        self.directory = tempfile.TemporaryDirectory(prefix="mahoro-faketcp-sniff-")
        self.path = Path(self.directory.name, "segments.json")
        self.process = None

    def __enter__(self):
        self.process = subprocess.Popen(
            [sys.executable, __file__, "--sniff", str(self.port), "6" if self.ipv6 else "4", str(self.path)],
            stdout=subprocess.PIPE, text=True,
        )
        assert self.process.stdout.readline().strip() == "ready"
        return self

    def __exit__(self, *_):
        self.collect()
        self.directory.cleanup()

    def collect(self):
        """Stops the capture process and appends what it read since the last collection."""
        if self.process is None:
            return
        self.process.terminate()
        assert self.process.wait(timeout=5) == 0
        captured = json.loads(self.path.read_text())
        self.process = None
        assert captured["drops"] == 0, f"sniffer dropped {captured['drops']} segments"
        for data, ancillary, source in captured["packets"]:
            self.add(bytes.fromhex(data), [(kind, bytes.fromhex(value)) for kind, value in ancillary], source)

    def restart(self):
        self.collect()
        self.segments.clear()
        self.__enter__()

    def add(self, data, ancillary, source):
        if self.ipv6:
            ttl = destination = None
            for kind, value in ancillary:
                if kind == socket.IPV6_HOPLIMIT:
                    ttl = struct.unpack("i", value[:4])[0]
                elif kind == socket.IPV6_PKTINFO:
                    destination = value[:16]
            origin = socket.inet_pton(socket.AF_INET6, source.split("%")[0])
            segment = data
            pseudo = origin + destination + struct.pack("!I3xB", len(segment), 6)
            family = socket.AF_INET6
        else:
            ttl, origin, destination = data[8], data[12:16], data[16:20]
            segment = data[(data[0] & 0x0f) * 4:]
            pseudo = origin + destination + struct.pack("!xBH", 6, len(segment))
            family = socket.AF_INET
        host, target = socket.inet_ntop(family, origin), socket.inet_ntop(family, destination)
        if len(segment) < 20:
            return
        sport, dport, seq, ack, offset, flags, window, _, urgent = struct.unpack("!HHIIBBHHH", segment[:20])
        # The client may share the server's port when it binds an interface address.
        outbound = (target, dport) == (self.server, self.port)
        if not outbound and (host, sport) != (self.server, self.port):
            return
        self.segments.append({
            "outbound": outbound, "ttl": ttl, "host": host, "sport": sport, "dport": dport,
            "seq": seq, "ack": ack, "offset": offset >> 4, "flags": flags, "window": window,
            "urgent": urgent, "valid": ones_complement(pseudo + segment) == 0xffff,
            "length": len(segment) - (offset >> 4) * 4,
        })

    def report(self):
        """Summarizes the client's segments; sequence checks follow the reference's flow tracking."""
        clients = [segment for segment in self.segments if segment["outbound"]]
        fake = [segment for segment in clients if segment["flags"] == PSH | ACK]
        numbering = True
        for port in {segment["sport"] for segment in clients}:
            seqs, acks = set(), set()
            for segment in self.segments:
                if segment["outbound"] and segment["sport"] == port:
                    if segment["flags"] & SYN:
                        seqs.add((segment["seq"] + 1) % 2**32)
                    elif segment["flags"] == PSH | ACK:
                        numbering &= segment["seq"] in seqs and segment["ack"] in acks
                        seqs.add((segment["seq"] + segment["length"]) % 2**32)
                elif not segment["outbound"] and segment["dport"] == port:
                    if segment["flags"] & ACK:
                        seqs.add(segment["ack"])
                    if segment["flags"] & SYN:
                        acks.add((segment["seq"] + 1) % 2**32)
                    if segment["flags"] & PSH:
                        acks.add((segment["seq"] + segment["length"]) % 2**32)
        return {
            "handshakes": sum(segment["flags"] == SYN for segment in clients),
            "sources": sorted({(segment["host"], segment["sport"] == self.port) for segment in clients}),
            "kernel segments after muting": sum(segment["ttl"] == 1 for segment in clients),
            "fake segments": bool(fake),
            "fake framing": all(
                segment["offset"] == 5 and segment["window"] & 0x8000 and segment["urgent"] == 0
                and segment["valid"] and segment["ttl"] == 64 for segment in fake
            ),
            "numbering": numbering,
            "client flags": sorted({segment["flags"] for segment in clients}),
        }


def firewall(port):
    rules = []
    for command in ("iptables", "ip6tables"):
        output = subprocess.check_output([command, "-S", "OUTPUT"], text=True)
        rules += [f"{command} {rule}" for rule in output.splitlines() if rule.startswith("-A")]
    return sorted(rule.replace(f"port {port} ", "port <server> ") for rule in rules)


def hysteria(address, port, case):
    proxy = {
        "name": "Hy", "type": "hysteria", "server": address, "port": port, "protocol": "faketcp",
        "auth": "aAD/", "sni": "localhost", "disable-mtu-discovery": True,
        "up": "1 Mbps", "down": "960 Mbps", "up-speed": 600,
    }
    if case == "obfs":
        proxy.update({"protocol": "udp", "obfs-protocol": "faketcp", "obfs": "fixture-obfs"})
    if case == "ignored-options":
        proxy.update({"interface-name": "missing0", "dialer-proxy": "Hop", "routing-mark": 255})
    return proxy


def config(mixed, address, port, case, cert):
    body = {
        "mixed-port": mixed, "ipv6": True, "mode": "rule", "log-level": "debug",
        "tls": {"custom-certifactes": [ssl.DER_cert_to_PEM_cert(cert)]} if cert else {},
        "proxies": [hysteria(address, port, case)], "rules": ["MATCH,Hy"],
    }
    if case == "ignored-options":
        body["proxies"].append({"type": "socks5", "name": "Hop", "server": LOOPBACK, "port": free_port(LOOPBACK)})
    body["interface-name"] = {"global-interface": DUMMY, "missing-interface": "missing0", "port-conflict": "lo"}.get(case, "")
    return json.dumps(body)


def environment(binary, original, directory, cert):
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(Path(directory, "fallback.log")), "SKIP_SYSTEM_IPV6_CHECK": "true"}
    if binary == original and cert:
        # The pinned outbound snapshots its root pool before the daemon installs inline CAs.
        ca_file = Path(directory, "ca.pem")
        ca_file.write_text(ssl.DER_cert_to_PEM_cert(cert))
        env["SSL_CERT_FILE"] = str(ca_file)
    return env


def exercise(binary, original, peer_binary, address, mode, case):
    port = free_port(address)
    ctl, mixed = free_ports(2)
    expected_ok = case not in ("missing-interface", "port-conflict")
    reconnect = case == "plain"
    report = {}
    # Rules leaked by earlier processes would make this flow's rule look pre-existing.
    for command in ("iptables", "ip6tables"):
        subprocess.run([command, "-F", "OUTPUT"], check=True)
    with tempfile.TemporaryDirectory(prefix="mahoro-faketcp-") as directory, \
            peer(peer_binary, address, mode, port) as (cert, events), \
            Sniffer(address, port) as sniffer:
        with daemon(binary, config(mixed, address, port, case, cert), ctl, mixed,
                    env=environment(binary, original, directory, cert)):
            if expected_ok:
                with tcp(mixed, "echo.example") as first, tcp(mixed, "echo.example") as second, \
                        udp_client() as datagrams:
                    tcp_echo(first, bytes(range(256)) * 512)
                    tcp_echo(second, b"same QUIC connection over FakeTCP")
                    udp_echo(datagrams, mixed, address, b"short UDP over FakeTCP")
                    udp_echo(datagrams, mixed, address, bytes(range(256)) * 48)
                if reconnect:
                    with tcp(mixed, "reconnect.example") as closing:
                        assert read(closing, len(b"reconnect")) == b"reconnect"
                    time.sleep(0.5)
                    with tcp(mixed, "echo.example") as resumed:
                        tcp_echo(resumed, b"new QUIC connection over FakeTCP")
            else:
                with tcp(mixed, "echo.example", accepted=False):
                    pass
            time.sleep(0.3)
            report["rules while open"] = firewall(port)
            sniffer.collect()
            report["wire"] = sniffer.report()
            sniffer.restart()
        time.sleep(0.5)
        sniffer.collect()
        # Reported, not compared: whether the reference tears the flow down before SIGTERM ends it is racy.
        exit_state = {
            "rules after exit": firewall(port),
            "exit flags": sorted({(s["flags"], s["ttl"]) for s in sniffer.segments if s["outbound"]}),
        }
        fallback = Path(directory, "fallback.log")
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    report["sessions"] = len(events)
    assert report["sessions"] == (1 + reconnect if expected_ok else 0), events
    if expected_ok:
        wire = report["wire"]
        assert wire["fake segments"] and wire["fake framing"] and wire["numbering"], wire
        assert wire["handshakes"] == 1 + reconnect, wire
    print(f"{Path(binary).name} {address} {mode} {case}: {json.dumps(report, sort_keys=True)}")
    print(f"{Path(binary).name} {address} {mode} {case} exit: {json.dumps(exit_state, sort_keys=True)}")
    return report


def exercise_unprivileged(binary, original):
    """Without CAP_NET_RAW the raw socket fails before any TCP or iptables work."""
    ctl, mixed = free_ports(2)
    port = free_port(LOOPBACK)
    with tempfile.TemporaryDirectory(prefix="mahoro-faketcp-") as directory:
        with daemon(binary, config(mixed, LOOPBACK, port, "plain", None), ctl, mixed,
                    env=environment(binary, original, directory, None)):
            status, _, info = request(ctl, "GET", "/proxies/Hy")
            assert (status, info["type"], info["udp"]) == (200, "Hysteria", True), info
            with tcp(mixed, "echo.example", accepted=False):
                pass
        fallback = Path(directory, "fallback.log")
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
        result = {}
        for case in ("plain", "obfs"):
            path = Path(directory, f"{case}.yaml")
            path.write_text(config(mixed, LOOPBACK, port, case, None))
            checked = subprocess.run([binary, "-t", "-d", directory, "-f", path], capture_output=True, text=True)
            result[case] = (checked.returncode, "test is successful" in checked.stdout + checked.stderr)
    print(f"{Path(binary).name} unprivileged FakeTCP and -t: {result}")
    return result


def sniff(port, ipv6, path):
    """Capture-process entry: reads raw TCP segments until SIGTERM, then writes them to path."""
    sock = socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    if ipv6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVHOPLIMIT, 1)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_RECVPKTINFO, 1)
    rxq_overflow = getattr(socket, "SO_RXQ_OVFL", 40)
    sock.setsockopt(socket.SOL_SOCKET, rxq_overflow, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
    sock.settimeout(0.02)
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    print("ready", flush=True)
    packets, drops = [], 0
    while not stopped.is_set():
        try:
            data, ancillary, _, source = sock.recvmsg(65535, 256)
        except (TimeoutError, InterruptedError):
            continue
        kept = []
        for level, kind, value in ancillary:
            if level == socket.SOL_SOCKET and kind == rxq_overflow:
                drops = struct.unpack("I", value[:4])[0]
            else:
                kept.append([kind, value.hex()])
        packets.append([data.hex(), kept, source[0]])
    Path(path).write_text(json.dumps({"drops": drops, "packets": packets}))


def isolated(args):
    for command in (
        ["ip", "link", "set", "lo", "up"],
        ["ip", "link", "add", DUMMY, "type", "dummy"],
        ["ip", "address", "add", f"{DUMMY_ADDRESS}/24", "dev", DUMMY],
        ["ip", "link", "set", DUMMY, "up"],
    ):
        subprocess.run(command, check=True)
    cases = [
        (LOOPBACK, "faketcp", "plain"),
        ("::1", "faketcp-xplus", "obfs"),
        (LOOPBACK, "faketcp", "ignored-options"),
        (LOOPBACK, "faketcp", "global-interface"),
        (LOOPBACK, "faketcp", "missing-interface"),
        (LOOPBACK, "faketcp", "port-conflict"),
    ]
    reference = {}
    for binary in [args.original, *args.binaries]:
        for address, mode, case in cases:
            report = exercise(binary, args.original, args.peer, address, mode, case)
            if binary == args.original:
                reference[case] = report
            else:
                assert report == reference[case], (case, report, reference[case])
    print(f"FakeTCP namespace cases: {len(cases) * (1 + len(args.binaries))} passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--peer", type=os.path.abspath)
    parser.add_argument("--original", type=os.path.abspath)
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--sniff", nargs=3, help=argparse.SUPPRESS)
    parser.add_argument("binaries", nargs="*", type=os.path.abspath)
    args = parser.parse_args()
    if args.sniff:
        sniff(int(args.sniff[0]), args.sniff[1] == "6", args.sniff[2])
        return
    if not (args.peer and args.original):
        parser.error("--peer and --original are required")
    if args.isolated:
        isolated(args)
        return
    reference = exercise_unprivileged(args.original, args.original)
    for binary in args.binaries:
        assert exercise_unprivileged(binary, args.original) == reference, binary
    result = subprocess.run([
        "unshare", "--user", "--map-root-user", "--net", sys.executable, __file__, "--isolated",
        "--peer", args.peer, "--original", args.original, *args.binaries,
    ])
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()
