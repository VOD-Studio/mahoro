#!/usr/bin/env python3
"""Exercise NTP with loopback servers and the controller's TLS certificate clock."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import queue
import runpy
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
controller = runpy.run_path(str(CASES / "controller-parity.py"))
mtls = runpy.run_path(str(CASES / "controller-mtls-parity.py"))
LOOPBACK = controller["LOOPBACK"]
daemon, request, serving, free_ports = (controller[key] for key in ("daemon", "request", "serving", "free_ports"))
NTP_EPOCH = 2_208_988_800


def ntp_timestamp(seconds):
    whole, nanos = divmod(seconds, 1_000_000_000)
    return struct.pack("!II", (whole + NTP_EPOCH) & 0xFFFFFFFF, (nanos << 32) // 1_000_000_000)


class TimeRequest(socketserver.BaseRequestHandler):
    def handle(self):
        query, socket = self.request
        server = self.server
        received = time.time_ns()
        assert len(query) == 48 and query[0] == 0xE3 and not any(query[1:40]), query.hex()
        server.received.put((time.monotonic(), query[40:]))
        if server.drop:
            server.drop -= 1
            return
        if not server.respond.wait(timeout=4):
            return
        stamp = ntp_timestamp(received + server.offset * 1_000_000_000)
        packet = b"\x24\x02\x04\xec" + b"\0" * 8 + b"LOCL" + stamp + query[40:] + stamp + stamp
        socket.sendto(packet, self.client_address)


class TimeServer(socketserver.UDPServer):
    def __init__(self, ip, offset, *, drop=0, hold=False):
        self.address_family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        self.offset = offset
        self.drop = drop
        self.received = queue.Queue()
        self.respond = threading.Event()
        if not hold:
            self.respond.set()
        super().__init__((ip, 0), TimeRequest)


class ObfsHello(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        with self.request.makefile("rb") as reader:
            hello = reader.read(15)
        assert hello[:3] == b"\x16\x03\x01" and hello[5] == 1, hello.hex()
        self.server.timestamps.put(struct.unpack("!I", hello[11:15])[0])


def wait_for(predicate, message, *, seconds=5):
    finish = time.monotonic() + seconds
    while time.monotonic() < finish:
        result = predicate()
        if result:
            return result
        time.sleep(0.02)
    raise AssertionError(message)


def reload_config(ctl, config):
    status, _, data = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
    assert status == 204, (status, data)


def config_for(mixed, tls_port, **ntp):
    return {
        "mixed-port": mixed, "ipv6": True, "rules": ["MATCH,REJECT"],
        "external-controller-tls": f"{LOOPBACK}:{tls_port}",
        "tls": {
            "certificate": "server.pem", "private-key": "server.key",
            "client-auth-type": "require-and-verify", "client-auth-cert": "client-ca.pem",
        },
        "hosts": {"clock.test": LOOPBACK},
        "ntp": {"enable": True, "interval": 30, **ntp},
    }


def verify(binary, cert, key, ca, client):
    ctl, mixed, tls_port = free_ports(3)
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes(), "client-ca.pem": ca.read_bytes()}
    with ExitStack() as stack:
        direct = TimeServer(LOOPBACK, 2 * 86400, drop=2)
        direct_port = stack.enter_context(serving(direct))
        v6 = TimeServer("::1", -2 * 86400)
        v6_port = stack.enter_context(serving(v6))
        named = TimeServer(LOOPBACK, -2 * 86400, hold=True)
        named_port = stack.enter_context(serving(named))
        obfs = socketserver.ThreadingTCPServer((LOOPBACK, 0), ObfsHello)
        obfs.daemon_threads = True
        obfs.timestamps = queue.Queue()
        obfs_port = stack.enter_context(serving(obfs))

        initial = config_for(mixed, tls_port, server="clock.test", port=direct_port, enable=False)
        prefix = []
        cap_permitted = int(next(
            line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
            if line.startswith("CapPrm:")
        ), 16)
        # Exercise the failure path with a child that cannot acquire system-clock privileges.
        write_test = bool(os.geteuid() != 0 and not cap_permitted & (1 << 25) and shutil.which("setpriv"))
        if write_test:
            prefix = ["setpriv", "--no-new-privs"]
        fallback = Path(stack.enter_context(tempfile.TemporaryDirectory()), "fallback.log")
        home = stack.enter_context(daemon(
            binary, json.dumps(initial), ctl, mixed, fixtures, prefix=prefix,
            env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
        ))
        log = home / "process.log"

        def wait_log(message, *, after=0, seconds=5):
            return wait_for(lambda: message in log.read_text()[after:], message, seconds=seconds)

        def tls_status():
            return mtls["exchange"](tls_port, cert, client, ssl.TLSVersion.TLSv1_3)

        def with_obfs(config):
            return config | {
                "proxies": [{
                    "name": "obfs", "type": "ss", "server": LOOPBACK, "port": obfs_port,
                    "cipher": "aes-128-gcm", "password": "ntp-fixture",
                    "plugin": "obfs", "plugin-opts": {"mode": "tls"},
                }],
                "rules": ["MATCH,obfs"],
            }

        def check_obfs_clock(offset):
            with controller["proxy_client"](mixed, obfs_port, "socks5") as client:
                client.sendall(b"check timestamp")
                stamp = obfs.timestamps.get(timeout=3)
                assert abs(stamp - time.time() - offset) < 3, (stamp, offset)

        wait_for(lambda: tls_status() == 200, "controller TLS did not start")
        assert direct.received.empty()

        # Config test mode parses NTP but never starts a polling task.
        active = config_for(mixed, tls_port, server="clock.test", port=direct_port)
        validation = home / "ntp-test.json"
        validation.write_text(json.dumps(active))
        subprocess.run([*prefix, binary, "-d", str(home), "-f", str(validation), "-t"],
                       capture_output=True, check=True, timeout=5)
        assert direct.received.empty()

        reload_config(ctl, with_obfs(active))
        exchanges = [direct.received.get(timeout=6) for _ in range(3)]
        assert len({token for _, token in exchanges}) == 3, exchanges
        assert all(4.5 < b[0] - a[0] < 6 for a, b in zip(exchanges, exchanges[1:])), exchanges
        wait_log("System clock is ahead of NTP time")
        wait_for(lambda: tls_status() is None, "TLS used an expired client certificate")
        check_obfs_clock(2 * 86400)

        baseline = len(log.read_text())
        invalid = config_for(mixed, tls_port, server=LOOPBACK, port=direct_port, **{"dialer-proxy": "missing"})
        reload_config(ctl, invalid)
        wait_log("Sync time failed: proxyName[missing] not found", after=baseline)
        wait_for(lambda: tls_status() == 200, "clock offset survived a failed replacement")
        assert direct.received.empty()

        baseline = len(log.read_text())
        routed = config_for(mixed, tls_port, server=LOOPBACK, port=named_port, **{"dialer-proxy": "ntp-hop"})
        routed["proxies"] = [{"name": "ntp-hop", "type": "direct"}]
        reload_config(ctl, routed)
        named.received.get(timeout=3)
        snapshot = request(ctl, "GET", "/connections")[2]["connections"]
        entry, = snapshot
        assert entry["metadata"]["type"] == "Inner" and entry["metadata"]["network"] == "udp", entry
        assert entry["chains"] == ["ntp-hop"], entry
        named.respond.set()
        wait_log("System clock is behind NTP time", after=baseline)
        wait_for(lambda: tls_status() is None, "TLS used a future client certificate")
        assert direct.received.empty()

        baseline = len(log.read_text())
        ipv6 = config_for(mixed, tls_port, server="::1", port=v6_port, **{"write-to-system": write_test})
        reload_config(ctl, ipv6)
        v6.received.get(timeout=3)
        wait_log("System clock is behind NTP time", after=baseline)
        if write_test:
            wait_log("Write time to system:", after=baseline)
        wait_for(lambda: tls_status() is None, "IPv6 NTP offset was not applied")

        stopped = config_for(mixed, tls_port, server=LOOPBACK, port=direct_port, interval=0)
        reload_config(ctl, with_obfs(stopped))
        wait_for(lambda: tls_status() == 200, "clock offset survived stopping the service")
        check_obfs_clock(0)
        assert direct.received.empty() and named.received.empty()
        assert not fallback.exists() or fallback.read_text() == ""
    print(f"{binary}: IPv4/IPv6, hostname, three attempts, named outbound tracking, TLS and Simple Obfs clocks, reload passed"
          f"{', including the system-clock permission check' if write_test else ''}", flush=True)


def periodic(binary):
    ctl, mixed = free_ports(2)
    clock = TimeServer(LOOPBACK, 2)
    with serving(clock) as port:
        config = {"mixed-port": mixed, "ntp": {"enable": True, "server": LOOPBACK, "port": port, "interval": 1}}
        with daemon(binary, json.dumps(config), ctl, mixed):
            first, token = clock.received.get(timeout=2)
            assert request(ctl, "PATCH", "/configs", {"log-level": "error"})[0] == 204
            second, next_token = clock.received.get(timeout=65)
            assert next_token != token and 59 < second - first < 64, (binary, first, second)
    print(f"{binary}: 60-second NTP polling interval passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", action="append", default=[])
    parser.add_argument("--periodic", action="store_true")
    args = parser.parse_args()
    binaries = [args.original, *args.build]
    with tempfile.TemporaryDirectory(prefix="mahoro-ntp-") as directory:
        home = Path(directory)
        cert, key = home / "server.pem", home / "server.key"
        mtls["openssl"]("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", f"subjectAltName=IP:{LOOPBACK}",
                        "-keyout", key, "-out", cert)
        ca, client, _ = mtls["credentials"](home)
        with ThreadPoolExecutor(max_workers=len(binaries)) as pool:
            for result in [pool.submit(verify, binary, cert, key, ca, client) for binary in binaries]:
                result.result()
            if args.periodic:
                for result in [pool.submit(periodic, binary) for binary in binaries]:
                    result.result()


if __name__ == "__main__":
    main()
