#!/usr/bin/env python3
"""Compare standalone Mahoro, pinned Mihomo and optionally Concord and meow-rs on loopback.

Measures:
  1. Binary sizes (unstripped and stripped copies)
  2. CLI cold-start latency (`-v` and `-t` config validation)
  3. Daemon boot-to-controller-ready latency and Linux VmRSS (idle and post-load)
  4. Loopback TCP throughput (MiB/s): SOCKS5 DIRECT, HTTP CONNECT DIRECT, Shadowsocks AEAD, VMess
  5. Sequential SOCKS5 connection setup + 1-byte RTT latency (p50 / p95 / p99)
  6. DNS query throughput & latency (cached Hosts + uncached loopback UDP upstream)
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import contextlib
import json
from pathlib import Path
import runpy
import shutil
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time

REPO = Path(__file__).resolve().parents[2]
CASES = Path(__file__).resolve().parent


def free_ports(count: int):
    sockets = []
    ports = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
        return ports
    finally:
        for s in sockets:
            s.close()


def read_rss_kib(pid: int) -> int:
    status = Path(f"/proc/{pid}/status").read_text()
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def percentile(values, pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


class SinkServer:
    """High-speed loopback TCP sink/echo server: reads N bytes or echoes 1-byte probes."""

    def __init__(self, mode="sink"):
        self.mode = mode
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(128)
        self._thread = threading.Thread(target=self._accept, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def _accept(self):
        self.sock.settimeout(0.25)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        buf = bytearray(262144)
        view = memoryview(buf)
        with conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                if self.mode == "sink":
                    total = 0
                    while True:
                        n = conn.recv_into(view)
                        if not n:
                            break
                        total += n
                    conn.sendall(struct.pack("!Q", total))
                else:
                    while True:
                        data = conn.recv(4096)
                        if not data:
                            break
                        conn.sendall(data)
            except OSError:
                return


class FastDnsResponder:
    """Minimal zero-allocation UDP DNS responder on loopback."""

    def __init__(self):
        self._stop = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except OSError:
            pass

    def _serve(self):
        self.sock.settimeout(0.25)
        while not self._stop.is_set():
            try:
                wire, peer = self.sock.recvfrom(512)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(wire) < 17:
                continue
            reply = (
                wire[:2]
                + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
                + wire[12:wire.index(b"\0", 12) + 5]  # Question only; don't echo an OPT record.
                + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc6\x33\x64\x01"
            )
            try:
                self.sock.sendto(reply, peer)
            except OSError:
                pass


def build_query(txid: int, name: str) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + q + b"\x00\x01\x00\x01"


def socks5_connect(proxy_port: int, dst_ip: str, dst_port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    req = b"\x05\x01\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port)
    s.sendall(req)
    hdr = b""
    while len(hdr) < 10:
        chunk = s.recv(10 - len(hdr))
        assert chunk, "short socks5 reply"
        hdr += chunk
    assert hdr[:4] == b"\x05\x00\x00\x01", hdr
    return s


def http_connect(proxy_port: int, dst_ip: str, dst_port: int) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(f"CONNECT {dst_ip}:{dst_port} HTTP/1.1\r\nHost: {dst_ip}:{dst_port}\r\n\r\n".encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = s.recv(4096)
        assert chunk, "short CONNECT reply"
        resp += chunk
    assert b"200" in resp.split(b"\r\n", 1)[0], resp
    return s


def measure_throughput_mibs(connect_fn, proxy_port: int, sink_port: int, total_mb: int, rounds: int):
    chunk = b"M" * 262144  # 256 KiB
    total_bytes = total_mb * 1024 * 1024
    speeds = []
    for _ in range(rounds):
        s = connect_fn(proxy_port, "127.0.0.1", sink_port)
        try:
            start = time.perf_counter()
            sent = 0
            while sent < total_bytes:
                n = min(len(chunk), total_bytes - sent)
                s.sendall(chunk if n == len(chunk) else chunk[:n])
                sent += n
            s.shutdown(socket.SHUT_WR)
            ack = b""
            while len(ack) < 8:
                part = s.recv(8 - len(ack))
                if not part:
                    break
                ack += part
            elapsed = time.perf_counter() - start
            received, = struct.unpack("!Q", ack)
            assert received == total_bytes, (received, total_bytes)
            speeds.append(total_mb / elapsed)
        finally:
            s.close()
    return round(statistics.median(speeds), 1)


def measure_rtt_ms(proxy_port: int, echo_port: int, count: int):
    samples = []
    for _ in range(count):
        t0 = time.perf_counter()
        s = socks5_connect(proxy_port, "127.0.0.1", echo_port)
        try:
            s.sendall(b"P")
            assert s.recv(1) == b"P"
        finally:
            s.close()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return {
        "p50_ms": round(percentile(samples, 50), 3),
        "p95_ms": round(percentile(samples, 95), 3),
        "p99_ms": round(percentile(samples, 99), 3),
    }


def measure_dns(dns_port: int, name_template: str, count: int, workers: int = 8):
    def worker(idx: int):
        txid = (idx + 1) & 0xFFFF
        q = build_query(txid, name_template.format(idx=idx))
        t0 = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(3.0)
            s.sendto(q, ("127.0.0.1", dns_port))
            reply, _ = s.recvfrom(512)
        elapsed = (time.perf_counter() - t0) * 1000.0
        if (reply[:2] != q[:2] or reply[12:len(q)] != q[12:] or reply[3] & 15
                or reply[6:8] != b"\x00\x01" or b"\x00\x04\xc6\x33\x64\x01" not in reply[len(q):]):
            raise RuntimeError(f"invalid DNS response: {reply.hex()}")
        return elapsed

    t_start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        latencies = list(pool.map(worker, range(count)))
    elapsed = time.perf_counter() - t_start
    return {
        "qps": round(count / elapsed, 1),
        "p50_ms": round(percentile(latencies, 50), 3),
        "p99_ms": round(percentile(latencies, 99), 3),
    }


def bench_cli(binary: Path, sample_cfg: Path, home: Path, runs: int = 20, *, kernel):
    version = [binary, "--version" if kernel in ("concord", "meow") else "-v"]
    validate = ([binary, "-t", "-c", sample_cfg] if kernel == "concord" else
                [binary, "-d", home, "-f", sample_cfg, "-t"])
    v_times = []
    t_times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run(version, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        v_times.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        subprocess.run(validate, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        t_times.append((time.perf_counter() - t0) * 1000.0)
    return {
        "version_p50_ms": round(percentile(v_times, 50), 2),
        "version_p95_ms": round(percentile(v_times, 95), 2),
        "config_test_p50_ms": round(percentile(t_times, 50), 2),
        "config_test_p95_ms": round(percentile(t_times, 95), 2),
    }


def stripped_size_mib(binary: Path, work: Path) -> float:
    copy = work / (binary.name + ".stripped")
    shutil.copy2(binary, copy)
    if shutil.which("strip"):
        subprocess.run(["strip", str(copy)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return round(copy.stat().st_size / (1024 * 1024), 2)


def concord_command(binary, home, config):
    return [binary, "run", "-d", home, "-c", config]


def meow_command(binary, home, config):
    return [binary, "-d", home, "-f", config]


def client_daemon(controller, binary, config, ctl, mixed, *, kernel, home=None, env=None):
    command = {"concord": concord_command, "meow": meow_command}.get(kernel)
    if command:
        # These engines don't accept the reference's single-dash Controller flags.
        config.update({"external-controller": f"127.0.0.1:{ctl}", "secret": controller["SECRET"]})
    return controller["daemon"](binary, json.dumps(config), ctl, mixed, home=home, with_process=True,
                                command=command, env=env)


def bench_daemon(label: str, binary: Path, work: Path, sink_port: int, echo_port: int,
                 upstream_dns_port: int, ss_port: int, vmess_port: int):
    controller = runpy.run_path(str(CASES / "controller-parity.py"))
    ctl_port, mixed_port, dns_port = free_ports(3)
    home = work / f"home-{label}"
    home.mkdir(parents=True, exist_ok=True)
    cfg = {
        "mixed-port": mixed_port,
        "mode": "rule",
        "log-level": "silent",
        "ipv6": False,
        "hosts": {"cached.bench.test": "198.51.100.1"},
        "dns": {
            "enable": True,
            "listen": f"127.0.0.1:{dns_port}",
            "enhanced-mode": "redir-host",
            "use-hosts": True,
            "nameserver": [f"127.0.0.1:{upstream_dns_port}"],
        },
        "proxies": [
            {
                "name": "SS",
                "type": "ss",
                "server": "127.0.0.1",
                "port": ss_port,
                "cipher": "aes-256-gcm",
                "password": "bench-password-1234",
            },
            {
                "name": "VMESS",
                "type": "vmess",
                "server": "127.0.0.1",
                "port": vmess_port,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "alterId": 0,
                "cipher": "aes-128-gcm",
                "tls": False,
            },
        ],
        "rules": [
            "DST-PORT," + str(sink_port) + ",DIRECT",
            "DST-PORT," + str(echo_port) + ",DIRECT",
            "MATCH,DIRECT",
        ],
    }

    def switch_route(route):
        # File reload is shared by all clients; payload encoding is not.
        cfg["rules"] = [f"MATCH,{route}"]
        path = home / "config.yaml"
        path.write_text(json.dumps(cfg))
        status, _, result = controller["request"](ctl_port, "PUT", "/configs", {"path": str(path)})
        if status != 204:
            raise RuntimeError(f"{label}: reload {route}: {status} {result}")

    t0 = time.perf_counter()
    with contextlib.ExitStack() as stack:
        _, proc = stack.enter_context(
            client_daemon(controller, binary, cfg, ctl_port, mixed_port, kernel=label, home=home)
        )
        boot_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        time.sleep(0.3)
        idle_rss_mib = round(read_rss_kib(proc.pid) / 1024.0, 2)

        # Warm up
        _ = measure_throughput_mibs(socks5_connect, mixed_port, sink_port, 8, 1)

        direct_socks5 = measure_throughput_mibs(socks5_connect, mixed_port, sink_port, 64, 3)
        direct_http = measure_throughput_mibs(http_connect, mixed_port, sink_port, 64, 3)
        rtt = measure_rtt_ms(mixed_port, echo_port, 200)
        dns_cached = measure_dns(dns_port, "cached.bench.test", 2000, workers=8)
        dns_uncached = measure_dns(dns_port, "u{idx}.bench.test", 600, workers=8)

        switch_route("SS")
        ss_mibs = measure_throughput_mibs(socks5_connect, mixed_port, sink_port, 32, 3)

        switch_route("VMESS")
        vmess_mibs = measure_throughput_mibs(socks5_connect, mixed_port, sink_port, 32, 3)

        post_rss_mib = round(read_rss_kib(proc.pid) / 1024.0, 2)

    return {
        "boot_ready_ms": boot_ms,
        "idle_rss_mib": idle_rss_mib,
        "post_load_rss_mib": post_rss_mib,
        "tcp_socks5_direct_mibs": direct_socks5,
        "tcp_http_connect_direct_mibs": direct_http,
        "tcp_ss_aes256gcm_mibs": ss_mibs,
        "tcp_vmess_aes128gcm_mibs": vmess_mibs,
        "socks5_connect_rtt": rtt,
        "dns_cached_hosts": dns_cached,
        "dns_uncached_udp": dns_uncached,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--mahoro", type=Path, required=True)
    parser.add_argument("--concord", type=Path, help="also measure the Concord desktop executable")
    parser.add_argument("--meow", type=Path, help="also measure meow-rs (meow-app, full build)")
    parser.add_argument("--extra", action="append", default=[],
                        help="Optional label=path binaries for size comparison")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args()

    original = args.original.resolve(strict=True)
    mahoro = args.mahoro.resolve(strict=True)
    controller = runpy.run_path(str(CASES / "controller-parity.py"))

    with tempfile.TemporaryDirectory(prefix="mahoro-bench-") as tmp:
        work = Path(tmp)
        sink = SinkServer("sink").start()
        echo = SinkServer("echo").start()
        dns_up = FastDnsResponder().start()

        # Both clients connect to the same pinned SS-AEAD and VMess listeners.
        srv_ctl, srv_mixed, ss_port, vmess_port = free_ports(4)
        srv_cfg = {
            "mixed-port": srv_mixed,
            "mode": "direct",
            "log-level": "silent",
            "ipv6": False,
            "listeners": [
                {
                    "name": "ss-in",
                    "type": "shadowsocks",
                    "port": ss_port,
                    "listen": "127.0.0.1",
                    "cipher": "aes-256-gcm",
                    "password": "bench-password-1234",
                },
                {
                    "name": "vmess-in",
                    "type": "vmess",
                    "port": vmess_port,
                    "listen": "127.0.0.1",
                    "users": [{"username": "bench", "uuid": "11111111-2222-3333-4444-555555555555", "alterId": 0}],
                },
            ],
        }
        # Representative config for -t validation benchmark (100 rules + 10 proxies)
        sample_cfg = work / "validate.yaml"
        sample_lines = ["mode: rule", "mixed-port: 7890", "proxies:"]
        for i in range(10):
            sample_lines.append(f"  - {{name: ss-{i}, type: ss, server: 127.0.0.1, port: {10000 + i}, cipher: aes-256-gcm, password: secret-{i}}}")
        sample_lines.append("rules:")
        for i in range(100):
            sample_lines.append(f"  - DOMAIN-SUFFIX,service-{i}.example.test,ss-{i % 10}")
        sample_lines.append("  - MATCH,DIRECT")
        sample_cfg.write_text("\n".join(sample_lines) + "\n")

        try:
            srv_home = work / "srv"
            srv_home.mkdir()
            with controller["daemon"](str(original), json.dumps(srv_cfg), srv_ctl, srv_mixed, home=srv_home):
                clients = {"mihomo_go": original, "mahoro_release": mahoro}
                if args.concord:
                    clients["concord"] = args.concord.resolve(strict=True)
                if args.meow:
                    clients["meow"] = args.meow.resolve(strict=True)
                sizes = {}
                results = {"sizes": sizes}
                for label, binary in clients.items():
                    sizes[label] = {
                        "raw_mib": round(binary.stat().st_size / (1024 * 1024), 2),
                        "stripped_mib": stripped_size_mib(binary, work),
                    }
                    home = work / f"cli-{label}"
                    home.mkdir()
                    results[label] = {
                        "cli": bench_cli(binary, sample_cfg, home, kernel=label),
                        "daemon": bench_daemon(label, binary, work, sink.port, echo.port,
                                               dns_up.port, ss_port, vmess_port),
                    }
                for item in args.extra:
                    lbl, raw_path = item.split("=", 1)
                    p = Path(raw_path).resolve(strict=True)
                    sizes[lbl] = {
                        "raw_mib": round(p.stat().st_size / (1024 * 1024), 2),
                        "stripped_mib": stripped_size_mib(p, work),
                    }
        finally:
            sink.close()
            echo.close()
            dns_up.close()

    rendered = json.dumps(results, indent=2)
    print(rendered, flush=True)
    if args.json_out:
        args.json_out.write_text(rendered + "\n")


if __name__ == "__main__":
    main()
