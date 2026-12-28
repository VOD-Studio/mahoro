"""Loopback SOCKS5 flows for benchmark-connection-memory.py (Linux only)."""
from collections import Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import struct
import time


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
controller = socks["controller"]
free_ports, request, read_exact = (controller[k] for k in ("free_ports", "request", "read_exact"))
IP = controller["LOOPBACK"]
# Keep client and DIRECT source addresses distinct. Linux can reuse an
# ephemeral port across destinations, which otherwise looks like a proxy loop.
SOURCE = "127.0.0.2"
UPLOAD = 8
DOWNLOAD = UPLOAD + 2
UDP_IDLE = 60  # Mixed/SOCKS association deadline, not TUN's udp-timeout.


def descriptors(root):
    for fd in (root / "fd").iterdir():
        try:
            yield os.readlink(fd)
        except FileNotFoundError:  # e.g. a just-closed Controller request
            continue


def daemon_sockets(pid, mixed, target, ctl):
    """/proc/PID/net describes the whole namespace. Join to PID-owned inodes."""
    root = Path("/proc", str(pid))
    inodes = {link[8:-1] for link in descriptors(root) if link.startswith("socket:[")}
    sockets = Counter()
    controller_inode = None
    for table in ("tcp", "tcp6", "udp", "udp6"):
        with (root / "net" / table).open() as stream:
            next(stream)
            for line in stream:
                fields = line.split()
                if fields[9] not in inodes:
                    continue
                local, remote = (int(addr.split(":")[1], 16) for addr in fields[1:3])
                if table.startswith("udp"):
                    key = "udp", local  # DIRECT can use an unconnected dual-stack socket
                elif fields[3] == "0A":
                    key = "listen", local
                    if local == ctl:
                        controller_inode = fields[9]
                elif local == ctl:
                    continue
                elif fields[3] == "01" and local == mixed:
                    key = "tcp-in", remote
                elif fields[3] == "01" and remote == target:
                    key = "tcp-out", local
                else:
                    key = "unexpected-tcp", local
                sockets[key] += 1
    return sockets, controller_inode


@dataclass
class Flow:
    client: socket.socket
    upstream: socket.socket | None
    port: int = 0
    exchanges: int = 0
    identifier: str | None = None
    activity: float = 0

    def close(self):
        self.client.close()
        if self.upstream:
            self.upstream.close()


class Workload:
    """Hold both ends in the generator; no per-flow threads, tasks or timers."""

    def __init__(self, stack, path, headless):
        self.path = path
        self.mixed, self.target, ctl = free_ports(3)
        self.ctl = None if headless else ctl
        self.controller_inode = None
        self.socket_scan_ns = 0
        self.http = False
        self.flows = {}
        self.exchanges = 0
        self.tcp = stack.enter_context(socket.socket())
        self.udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        for sock in (self.tcp, self.udp):
            sock.bind((IP, self.target))
            sock.settimeout(5)
        self.tcp.listen()
        self.header = b"\0\0\0" + socks["target"](IP, self.target)
        stack.callback(self.close)
        self.configure()

    def configure(self):
        config = {"mixed-port": self.mixed, "mode": "rule", "log-level": "silent",
                  "find-process-mode": "off", "rules": ["IP-CIDR,127.0.0.0/8,Bench,no-resolve"],
                  "proxy-groups": [{"name": "Bench", "type": "select", "proxies": ["DIRECT"]}]}
        if self.ctl:
            config.update({"external-controller": f"{IP}:{self.ctl}", "secret": controller["SECRET"]})
        if self.http:
            self.extra, = free_ports(1)
            config["port"] = self.extra
        self.path.write_text(json.dumps(config))

    def verify_sockets(self, process, *, wait=False, retired_controller=None):
        expected = Counter([("listen", self.mixed), ("udp", self.mixed)])
        if self.ctl:
            expected["listen", self.ctl] += 1
        if self.http:
            expected["listen", self.extra] += 1
        for (kind, source), flow in self.flows.items():
            if kind == "tcp":
                expected["tcp-in", source] += 1
                expected["tcp-out", flow.port] += 1
            else:
                expected["udp", flow.port] += 1
        deadline = time.monotonic() + 5
        while True:
            if process.poll() is not None:
                raise RuntimeError(f"daemon exited with code {process.returncode}")
            start = time.perf_counter_ns()
            actual, inode = daemon_sockets(process.pid, self.mixed, self.target, self.ctl)
            self.socket_scan_ns += time.perf_counter_ns() - start
            if actual == expected and (retired_controller is None or inode != retired_controller):
                self.controller_inode = inode
                return {"tcp": sum(n for (k, _), n in actual.items() if k == "tcp-in"),
                        "udp": sum(n for (k, _), n in actual.items() if k == "udp") - 1}
            if not wait or time.monotonic() >= deadline:
                raise AssertionError(f"PID socket mismatch: missing {(expected - actual).most_common(4)}, "
                                     f"extra {(actual - expected).most_common(4)}, "
                                     f"controller inode {inode}, retired {retired_controller}")
            time.sleep(0.02)

    def reload(self, process):
        self.configure()
        process.send_signal(signal.SIGHUP)
        # The HTTP port can change while forwarding is still suspended. SIGHUP
        # replaces the controller *after* forwarding resumes, even at the same
        # address. Headless runs continue to check the listener toggle alone.
        self.verify_sockets(process, wait=True, retired_controller=self.controller_inode)

    def exchange(self, flow):
        payload = self.exchanges.to_bytes(UPLOAD, "big")
        if flow.upstream:
            # The greeting proves relay readiness before the first client
            # write. Otherwise scheduling decides whether CONNECT prefetched
            # application data, mixing two different buffer/pipe costs.
            flow.upstream.sendall(b"ok")
            assert read_exact(flow.client, 2) == b"ok"
            flow.client.sendall(payload)
            assert read_exact(flow.upstream, UPLOAD) == payload
            flow.upstream.sendall(payload)
            assert read_exact(flow.client, UPLOAD) == payload
        else:
            response = b"ok" + payload
            flow.client.sendto(self.header + payload, (IP, self.mixed))
            received, remote = self.udp.recvfrom(512)
            assert received == payload and remote[0] == IP
            if flow.port:
                assert flow.port == remote[1], "UDP association replaced"
            flow.port = remote[1]
            self.udp.sendto(response, remote)
            wire, peer = flow.client.recvfrom(512)
            assert peer == (IP, self.mixed) and wire == self.header + response
        flow.activity = time.monotonic()
        self.exchanges += 1
        flow.exchanges += 1

    def open(self, kind):
        if kind == "tcp":
            client = socket.create_connection((IP, self.mixed), 5, source_address=(SOURCE, 0))
            client.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            client.sendall(b"\x05\x01\x00")
            assert read_exact(client, 2) == b"\x05\x00"
            client.sendall(b"\x05\x01\x00" + self.header[3:])
            assert read_exact(client, 4) == b"\x05\x00\x00\x01"
            read_exact(client, 6)
            upstream, remote = self.tcp.accept()
            upstream.settimeout(5)
            flow = Flow(client, upstream, remote[1])
        else:
            # Mixed dispatches SOCKS UDP packets directly. No control streams:
            # a UDP-only sample must not secretly include N idle TCP sockets.
            client = socket.socket(type=socket.SOCK_DGRAM)
            client.bind((SOURCE, 0))
            client.settimeout(5)
            flow = Flow(client, None)
        key = kind, client.getsockname()[1]
        assert key not in self.flows
        self.flows[key] = flow
        self.exchange(flow)
        return key

    def snapshot(self, *, details=True):
        status, _, body = request(self.ctl, "GET", "/connections", timeout=20)
        assert status == 200, status
        assert body["uploadTotal"] == self.exchanges * UPLOAD, body["uploadTotal"]
        assert body["downloadTotal"] == self.exchanges * DOWNLOAD, body["downloadTotal"]
        if not details:
            return
        entries = body["connections"] or []
        assert len(entries) == len(self.flows), (len(entries), len(self.flows))
        seen, identifiers = set(), set()
        for entry in entries:
            meta = entry["metadata"]
            key = meta["network"], int(meta["sourcePort"])
            flow = self.flows[key]
            assert key not in seen and entry["id"] and entry["id"] not in identifiers
            seen.add(key)
            identifiers.add(entry["id"])
            assert flow.identifier in (None, entry["id"]), "live connection changed ID"
            flow.identifier = entry["id"]
            assert meta["sourceIP"] == SOURCE and meta["destinationIP"] == IP
            assert int(meta["destinationPort"]) == self.target and int(meta["inboundPort"]) == self.mixed
            assert meta["type"] == "Socks5" and entry["chains"] == ["DIRECT", "Bench"]
            assert entry["rule"] == "IPCIDR" and entry["rulePayload"] == "127.0.0.0/8"
            assert entry["upload"] == flow.exchanges * UPLOAD
            assert entry["download"] == flow.exchanges * DOWNLOAD

    def close(self):
        for flow in self.flows.values():
            flow.close()
        self.flows.clear()

    def expire(self, process):
        """Prove no early expiry, full drain, then reuse the same client ports."""
        udp = {k: f for k, f in self.flows.items() if k[0] == "udp"}
        first, last = min(f.activity for f in udp.values()), max(f.activity for f in udp.values())
        early = first + UDP_IDLE - 2
        if time.monotonic() > early:
            raise RuntimeError("setup took too long to check the UDP idle deadline; reduce --levels")
        time.sleep(max(0, early - time.monotonic()))
        self.verify_sockets(process)
        if self.ctl:
            self.snapshot()
        for key in udp:
            self.flows.pop(key)
        time.sleep(max(0, last + UDP_IDLE - time.monotonic()))
        self.verify_sockets(process, wait=True)
        elapsed = time.monotonic() - last
        assert UDP_IDLE - 2 <= elapsed <= UDP_IDLE + 5, elapsed
        if self.ctl:
            self.snapshot()
        for key, old in udp.items():
            self.flows[key] = Flow(old.client, None)
            self.exchange(self.flows[key])
        self.verify_sockets(process)
        if self.ctl:
            self.snapshot()
            assert all(old.identifier != self.flows[k].identifier for k, old in udp.items())
        return elapsed

    def refresh(self):
        for kind in ("tcp", "udp"):
            held = next((f for k, f in self.flows.items() if k[0] == kind), None)
            if held:
                self.exchange(held)

    def churn(self, process):
        """Cancel one of each kind by ID. Unrelated connections must survive."""
        if not self.ctl:
            # Match the verified echoes used to replace the cancelled IDs.
            self.refresh()
            return
        self.snapshot()
        for kind in ("tcp", "udp"):
            key = next((k for k in self.flows if k[0] == kind), None)
            if key is None:
                continue
            old = self.flows.pop(key)
            assert request(self.ctl, "DELETE", f"/connections/{old.identifier}")[0] == 204
            if old.upstream:
                try:
                    assert old.client.recv(1) == b""
                except ConnectionResetError:
                    pass
            self.verify_sockets(process, wait=True)
            self.snapshot()
            old.close()
            new = self.open(kind)
            self.snapshot()
            assert self.flows[new].identifier != old.identifier
        self.verify_sockets(process)

    def drain(self, process, headless):
        # Observe end-of-stream in both directions before aborting the batch.
        tcp = [k for k in self.flows if k[0] == "tcp"]
        if tcp:
            first = self.flows[tcp[0]]
            first.client.shutdown(socket.SHUT_WR)
            assert first.upstream.recv(1) == b""
            first.upstream.shutdown(socket.SHUT_WR)
            assert first.client.recv(1) == b""
        for key in tcp:
            flow = self.flows.pop(key)
            # Avoid TIME_WAIT exhaustion across repeated paired runs.
            for sock in (flow.client, flow.upstream):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            flow.close()
        self.verify_sockets(process, wait=True)
        if headless:
            # No Controller at any sampling level. Enable one only after the
            # measured workload to check lifetime totals and cancel dormant UDP.
            self.ctl, = free_ports(1)
            self.reload(process)
        self.snapshot(details=not headless)
        if self.flows:
            assert request(self.ctl, "DELETE", "/connections")[0] == 204
            self.close()
            self.verify_sockets(process, wait=True)
        self.snapshot()
        if headless:
            self.ctl = None
            self.reload(process)
        return {"upload_bytes": self.exchanges * UPLOAD, "download_bytes": self.exchanges * DOWNLOAD}
