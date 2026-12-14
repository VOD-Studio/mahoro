#!/usr/bin/env python3
"""Cross-platform (Linux, macOS, Windows) live parity checks for the `dns/` unit:
1. Live `system` / `system://` / `dhcp://system` DNS discovery, query, NXDOMAIN, flush & reload.
2. Live `dhcp://<iface>` DNS discovery, DISCOVER wire check, missing-interface error & reload.
3. Live offline Tailscale + Tailscale DNS (hostname control-url + tls.custom-certifactes +
   proxy-server-nameserver, non-overlay split DNS over dialer-proxy, exit-node peerAPI DoH +
   UseWithExitNode + empty-route NXDOMAIN, WireGuard-only exit node direct TCP/UDP +
   ExitNodeDNSResolvers, plain http:// control-url, and default state-dir auth-keyless restart).

Never modifies default routes, system resolver settings, or firewall rules.
"""

import argparse
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import runpy
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO = Path(__file__).resolve().parents[2]
CASES = Path(__file__).resolve().parent
DOMAIN = "example.test"
AUTH_KEY = "native-dns-parity-key"
CTRL_IP = "127.0.0.1"
CTRL_HOST = "control.tailscale.test"
DHCP_MAGIC = bytes.fromhex("63825363")


def wait_until(predicate, label, timeout=45.0, step=0.25):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
            if result is not False:
                return result
        except Exception as err:
            last_error = err
        time.sleep(step)
    raise AssertionError(f"timed out waiting for {label}: {last_error}")


def free_tcp_port(host=CTRL_IP):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def free_udp_port(host=CTRL_IP):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def find_openssl():
    path = shutil.which("openssl")
    if path:
        return path
    for candidate in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
    ):
        if Path(candidate).exists():
            return candidate
    raise FileNotFoundError("openssl binary not found in PATH")


def make_ca_and_cert(directory: Path):
    openssl = find_openssl()
    ca_key = directory / "ca.key"
    ca_crt = directory / "ca.crt"
    srv_key = directory / "srv.key"
    srv_csr = directory / "srv.csr"
    srv_crt = directory / "srv.crt"
    ca_ext = directory / "ca.ext"
    srv_ext = directory / "srv.ext"

    ca_ext.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
        "[dn]\nCN=Mahoro Native DNS Test CA\n"
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    subprocess.run(
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "2", "-config", str(ca_ext),
         "-keyout", str(ca_key), "-out", str(ca_crt)],
        check=True, capture_output=True, timeout=20,
    )

    srv_ext.write_text(
        f"subjectAltName=DNS:{CTRL_HOST},IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\n"
    )
    subprocess.run(
        [openssl, "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-subj", f"/CN={CTRL_HOST}",
         "-keyout", str(srv_key), "-out", str(srv_csr)],
        check=True, capture_output=True, timeout=20,
    )
    subprocess.run(
        [openssl, "x509", "-req", "-in", str(srv_csr),
         "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
         "-days", "2", "-extfile", str(srv_ext), "-out", str(srv_crt)],
        check=True, capture_output=True, timeout=20,
    )
    return ca_crt, srv_crt, srv_key


def read_events(path: Path):
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def encode_dns_name(name: str) -> bytes:
    out = b""
    for label in name.strip(".").split("."):
        raw = label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def decode_dns_name(packet: bytes, offset: int):
    labels = []
    pos = offset
    jumped = False
    end_pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            continue
        pos += 1
        labels.append(packet[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels).lower(), end_pos


def build_dns_query(txid: int, name: str, qtype: int) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return header + encode_dns_name(name) + struct.pack("!HH", qtype, 1)


def parse_dns_answers(reply: bytes):
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", reply[:12])
    rcode = flags & 0x0F
    pos = 12
    for _ in range(qdcount):
        _, pos = decode_dns_name(reply, pos)
        pos += 4
    answers = []
    for _ in range(ancount):
        _, pos = decode_dns_name(reply, pos)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", reply[pos:pos + 10])
        pos += 10
        rdata = reply[pos:pos + rdlen]
        pos += rdlen
        answers.append((rtype, rdata))
    return txid, rcode, answers


def udp_dns_query(dns_port: int, name: str, qtype: int):
    txid = (int(time.monotonic() * 1000) ^ hash((name, qtype))) & 0xFFFF
    query = build_dns_query(txid, name, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4.0)
        s.sendto(query, ("127.0.0.1", dns_port))
        reply, _ = s.recvfrom(4096)
    rtx, rcode, answers = parse_dns_answers(reply)
    assert rtx == txid, (name, txid, rtx)
    return rcode, answers


def dns_expect_ip(dns_port: int, name: str, expected_ip: str, qtype: int = 1):
    expected = socket.inet_pton(socket.AF_INET6 if qtype == 28 else socket.AF_INET, expected_ip)

    def probe():
        rcode, answers = udp_dns_query(dns_port, name, qtype)
        assert rcode == 0, (name, qtype, rcode, answers)
        assert any(rt == qtype and rd == expected for rt, rd in answers), (name, qtype, answers)
        return True

    wait_until(probe, f"DNS {name}/{qtype} -> {expected_ip}")


def dns_expect_rcode(dns_port: int, name: str, expected_rcode: int, qtype: int = 1):
    def probe():
        rcode, _answers = udp_dns_query(dns_port, name, qtype)
        assert rcode == expected_rcode, (name, qtype, rcode, expected_rcode)
        return True

    wait_until(probe, f"DNS {name}/{qtype} rcode={expected_rcode}")


def socks_tcp_echo(mixed_port: int, host: str, port: int, payload: bytes):
    vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
    with vision["socks_tcp"](mixed_port, host, port) as stream:
        stream.settimeout(8.0)
        stream.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = stream.recv(len(payload) - len(got))
            if not chunk:
                break
            got += chunk
        assert got == payload, (host, port, len(got), len(payload))
    return True


def socks_udp_echo(mixed_port: int, host: str, port: int, payload: bytes):
    socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
    with contextlib.ExitStack() as stack:
        client = socks["start_client"](stack, seconds=4)
        assoc = stack.enter_context(socket.create_connection(("127.0.0.1", mixed_port), timeout=5))
        assoc.sendall(b"\x05\x01\x00")
        assert socks["read"](assoc, 2) == b"\x05\x00"
        assoc.sendall(b"\x05\x03\x00" + socks["target"]("0.0.0.0", 0))
        reply = socks["read"](assoc, 4)
        assert reply[:3] == b"\x05\x00\x00", reply
        addr_len = {1: 4, 4: 16}[reply[3]]
        socks["read"](assoc, addr_len + 2)
        packet = b"\x00\x00\x00" + socks["target"](host, port) + payload
        client.sendto(packet, ("127.0.0.1", mixed_port))
        received, _ = client.recvfrom(65535)
        body = received[len(b"\x00\x00\x00" + socks["target"](host, port)):]
        assert body == payload, (host, port, body, payload)
    return True


class MiniDnsServer:
    """Minimal authoritative UDP+TCP DNS server for offline tests."""

    def __init__(self, bind_ip: str, records: dict[str, str], port: int = 0):
        self.bind_ip = bind_ip
        self.records = {k.lower().rstrip("."): v for k, v in records.items()}
        self.queries = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp.bind((bind_ip, port))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind((bind_ip, self.port))
        self.tcp.listen(16)
        self._threads = [
            threading.Thread(target=self._serve_udp, daemon=True),
            threading.Thread(target=self._serve_tcp, daemon=True),
        ]

    def start(self):
        for t in self._threads:
            t.start()
        return self

    def close(self):
        self._stop.set()
        for s in (self.udp, self.tcp):
            try:
                s.close()
            except OSError:
                pass

    def _answer(self, wire: bytes, proto: str) -> bytes:
        txid, flags, _qd, _, _, _ = struct.unpack("!HHHHHH", wire[:12])
        qname, qend = decode_dns_name(wire, 12)
        qtype, qclass = struct.unpack("!HH", wire[qend:qend + 4])
        with self._lock:
            self.queries.append((proto, qname, qtype))
        rd = flags & 0x0100
        question = wire[12:qend + 4]
        ip = self.records.get(qname.rstrip("."))
        if ip and qtype == 1:
            resp_flags = 0x8400 | rd | 0x0080
            header = struct.pack("!HHHHHH", txid, resp_flags, 1, 1, 0, 0)
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, qclass, 30, 4) + socket.inet_aton(ip)
            return header + question + answer
        rcode = 0 if ip else 3
        resp_flags = 0x8400 | rd | 0x0080 | rcode
        return struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0) + question

    def _serve_udp(self):
        self.udp.settimeout(0.25)
        while not self._stop.is_set():
            try:
                data, peer = self.udp.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                self.udp.sendto(self._answer(data, "udp"), peer)
            except OSError:
                pass

    def _serve_tcp(self):
        self.tcp.settimeout(0.25)
        while not self._stop.is_set():
            try:
                conn, _ = self.tcp.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_tcp, args=(conn,), daemon=True).start()

    def _handle_tcp(self, conn: socket.socket):
        with conn:
            conn.settimeout(3.0)
            try:
                while not self._stop.is_set():
                    hdr = b""
                    while len(hdr) < 2:
                        chunk = conn.recv(2 - len(hdr))
                        if not chunk:
                            return
                        hdr += chunk
                    length = struct.unpack("!H", hdr)[0]
                    wire = b""
                    while len(wire) < length:
                        chunk = conn.recv(length - len(wire))
                        if not chunk:
                            return
                        wire += chunk
                    reply = self._answer(wire, "tcp")
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
            except OSError:
                return


class MiniSocks5Server:
    """Offline SOCKS5 TCP CONNECT + UDP ASSOCIATE proxy with traffic audit log."""

    def __init__(self, bind_ip="127.0.0.1"):
        self.bind_ip = bind_ip
        self.tcp_targets = []
        self.udp_targets = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind((bind_ip, 0))
        self.port = self.listener.getsockname()[1]
        self.listener.listen(64)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def close(self):
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass

    @staticmethod
    def _recv_exact(conn: socket.socket, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise EOFError("short read")
            buf += chunk
        return buf

    @classmethod
    def _read_addr(cls, conn: socket.socket):
        atyp = cls._recv_exact(conn, 1)[0]
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, cls._recv_exact(conn, 4))
        elif atyp == 3:
            length = cls._recv_exact(conn, 1)[0]
            host = cls._recv_exact(conn, length).decode()
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, cls._recv_exact(conn, 16))
        else:
            raise ValueError(f"unsupported atyp {atyp}")
        port = struct.unpack("!H", cls._recv_exact(conn, 2))[0]
        return host, port

    @staticmethod
    def _encode_addr(ip: str, port: int) -> bytes:
        return b"\x01" + socket.inet_pton(socket.AF_INET, ip) + struct.pack("!H", port)

    def _accept_loop(self):
        self.listener.settimeout(0.25)
        while not self._stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket):
        with conn:
            try:
                ver, nmethods = self._recv_exact(conn, 2)
                if ver != 5:
                    return
                _ = self._recv_exact(conn, nmethods)
                conn.sendall(b"\x05\x00")
                ver, cmd, _rsv = self._recv_exact(conn, 3)
                if ver != 5:
                    return
                host, port = self._read_addr(conn)
                if cmd == 1:
                    with self._lock:
                        self.tcp_targets.append((host, port))
                    upstream = socket.create_connection((host, port), timeout=5.0)
                    upstream.settimeout(None)
                    with upstream:
                        conn.sendall(b"\x05\x00\x00" + self._encode_addr(self.bind_ip, 0))
                        self._pump(conn, upstream)
                elif cmd == 3:
                    self._handle_udp_associate(conn)
                else:
                    conn.sendall(b"\x05\x07\x00" + self._encode_addr("0.0.0.0", 0))
            except (OSError, EOFError):
                return

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket):
        def copy(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=copy, args=(a, b), daemon=True)
        t2 = threading.Thread(target=copy, args=(b, a), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()

    def _handle_udp_associate(self, control: socket.socket):
        client_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client_udp.bind((self.bind_ip, 0))
        remote_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        remote_udp.bind(("0.0.0.0", 0))
        relay_port = client_udp.getsockname()[1]
        control.sendall(b"\x05\x00\x00" + self._encode_addr(self.bind_ip, relay_port))
        client_addr = None
        try:
            while not self._stop.is_set():
                rlist, _, _ = select.select([control, client_udp, remote_udp], [], [], 0.25)
                if control in rlist and not control.recv(1):
                    break
                if client_udp in rlist:
                    data, src = client_udp.recvfrom(65535)
                    client_addr = src
                    if len(data) < 10 or data[2] != 0:
                        continue
                    atyp = data[3]
                    if atyp == 1 and len(data) >= 10:
                        dst_ip = socket.inet_ntop(socket.AF_INET, data[4:8])
                        dst_port = struct.unpack("!H", data[8:10])[0]
                        payload = data[10:]
                    elif atyp == 4 and len(data) >= 22:
                        raw6 = data[4:20]
                        if raw6[:12] == b"\x00" * 10 + b"\xff\xff":
                            dst_ip = socket.inet_ntop(socket.AF_INET, raw6[12:16])
                        else:
                            continue
                        dst_port = struct.unpack("!H", data[20:22])[0]
                        payload = data[22:]
                    else:
                        continue
                    with self._lock:
                        self.udp_targets.append((dst_ip, dst_port))
                    remote_udp.sendto(payload, (dst_ip, dst_port))
                if remote_udp in rlist:
                    data, src = remote_udp.recvfrom(65535)
                    if client_addr is None:
                        continue
                    header = b"\x00\x00\x00" + self._encode_addr(src[0], src[1])
                    client_udp.sendto(header + data, client_addr)
        finally:
            client_udp.close()
            remote_udp.close()


def clean_env(fallback: Path):
    env = dict(os.environ)
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR", "TS_RS_EXTRA_CA_PEM"):
        env.pop(key, None)
    env["TS_NO_LOGS_NO_SUPPORT"] = "true"
    env["TS_RS_EXPERIMENT"] = "this_is_unstable_software"
    env["RUST_ANYTHING_MODE"] = "native"
    env["RUST_ANYTHING_FALLBACK_LOG"] = str(fallback)
    return env


def run_daemon(label, binary, home: Path, settings: dict, check_fn, *, reload_original=False):
    controller = runpy.run_path(str(CASES / "controller-parity.py"))
    ctl_port, mixed_port, dns_port = controller["free_ports"](3)
    home.mkdir(parents=True, exist_ok=True)
    fallback = home / "fallback.log"
    env = clean_env(fallback)

    full = dict(settings)
    full["mixed-port"] = mixed_port
    full.setdefault("mode", "rule")
    full.setdefault("log-level", "warning")
    dns_cfg = dict(full.get("dns", {}))
    dns_cfg.setdefault("enable", True)
    dns_cfg["listen"] = f"127.0.0.1:{dns_port}"
    dns_cfg.setdefault("enhanced-mode", "redir-host")
    full["dns"] = dns_cfg

    document = json.dumps(full)
    with contextlib.ExitStack() as stack:
        stack.enter_context(
            controller["daemon"](str(binary), document, ctl_port, mixed_port, home=home, env=env)
        )
        if reload_original and label == "original":
            status, _, reply = controller["request"](ctl_port, "PUT", "/configs", {"payload": document})
            assert status == 204, (label, status, reply)
        check_fn(controller, ctl_port, mixed_port, dns_port, document)
    if label == "front":
        assert not fallback.exists() or not fallback.read_bytes(), (
            f"front door fell back: {fallback.read_text()}"
        )


def detect_os_dns_servers():
    if sys.platform == "win32":
        script = (
            "$ErrorActionPreference='Stop';"
            "$up = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.ifIndex };"
            "$gws = Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue | ForEach-Object { $_.InterfaceIndex };"
            "$active = $up | Where-Object { $gws -contains $_ };"
            "$srvs = @(Get-DnsClientServerAddress | Where-Object { $active -contains $_.InterfaceIndex } | ForEach-Object { $_.ServerAddresses });"
            "$srvs | ConvertTo-Json -Compress"
        )
        out = subprocess.run(
            ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", script],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout.strip()
        if not out:
            return []
        parsed = json.loads(out)
        return [parsed] if isinstance(parsed, str) else list(parsed)
    resolv = Path("/etc/resolv.conf")
    if not resolv.exists():
        return []
    servers = []
    for line in resolv.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            servers.append(parts[1])
    return servers


def detect_primary_ipv4_interface():
    if sys.platform == "darwin":
        out = subprocess.run(["/sbin/route", "-n", "get", "default"],
                             capture_output=True, text=True, check=True, timeout=10).stdout
        m = re.search(r"interface:\s*(\S+)", out)
        assert m, out
        iface = m.group(1)
        info = subprocess.run(["/sbin/ifconfig", iface],
                              capture_output=True, text=True, check=True, timeout=10).stdout
        mac_m = re.search(r"ether\s+([0-9a-fA-F:]{17})", info)
        mac = bytes(int(x, 16) for x in mac_m.group(1).split(":")) if mac_m else b""
        ip_m = re.search(r"\binet\s+(\d+\.\d+\.\d+\.\d+)\b", info)
        ipv4 = ip_m.group(1) if ip_m else "127.0.0.1"
        return iface, mac, ipv4
    if sys.platform == "win32":
        script = (
            "$ErrorActionPreference='Stop';"
            "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1;"
            "$a = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex;"
            "$ip = (Get-NetIPAddress -InterfaceIndex $r.InterfaceIndex -AddressFamily IPv4 | Select-Object -First 1).IPAddress;"
            "@{Name=$a.Name; Mac=$a.MacAddress; IPv4=$ip} | ConvertTo-Json -Compress"
        )
        out = subprocess.run(
            ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", script],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout.strip()
        info = json.loads(out)
        mac = bytes(int(x, 16) for x in re.split(r"[-:]", info["Mac"])) if info.get("Mac") else b""
        return info["Name"], mac, info.get("IPv4") or "127.0.0.1"
    out = subprocess.run(["ip", "-j", "route", "show", "default"],
                         capture_output=True, text=True, check=True, timeout=10).stdout
    routes = json.loads(out)
    assert routes, out
    iface = routes[0]["dev"]
    mac_path = Path(f"/sys/class/net/{iface}/address")
    mac = bytes(int(x, 16) for x in mac_path.read_text().strip().split(":")) if mac_path.exists() else b""
    addr_out = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", iface],
                              capture_output=True, text=True, check=True, timeout=10).stdout
    addr_info = json.loads(addr_out)
    ipv4 = "127.0.0.1"
    for entry in addr_info:
        for ai in entry.get("addr_info", []):
            if ai.get("family") == "inet" and ai.get("local"):
                ipv4 = ai["local"]
                break
    return iface, mac, ipv4


def rename_windows_adapter(old_name: str, new_name: str):
    old_ps = old_name.replace("'", "''")
    new_ps = new_name.replace("'", "''")
    script = f"$ErrorActionPreference='Stop'; Rename-NetAdapter -Name '{old_ps}' -NewName '{new_ps}'"
    subprocess.run(
        ["powershell.exe", "-NonInteractive", "-NoProfile", "-Command", script],
        capture_output=True, text=True, check=True, timeout=30,
    )


def verify_dhcp_space_url_rejected(work: Path, binaries, raw_iface: str):
    cfg_dir = work / "dhcp-space-check"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_file = cfg_dir / "config.yaml"
    cfg_file.write_text(json.dumps({
        "dns": {"enable": True, "nameserver": [f"dhcp://{raw_iface}"]},
    }))
    for label, binary in binaries:
        fallback = cfg_dir / f"fallback-{label}.log"
        proc = subprocess.run(
            [str(binary), "-d", str(cfg_dir), "-f", str(cfg_file), "-t"],
            env=clean_env(fallback),
            capture_output=True,
            text=True,
            timeout=20,
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        assert proc.returncode != 0, (label, raw_iface, proc.returncode, combined)
        assert "DNS NameServer[0] format error" in combined, (label, raw_iface, combined)
        if label == "front":
            assert not fallback.exists() or not fallback.read_bytes(), (
                f"front door fell back on dhcp://{raw_iface}: {fallback.read_text()}"
            )
    print(f"All binaries identically rejected space in dhcp://{raw_iface} URL", flush=True)


def check_system_dns(work: Path, binaries):
    servers = detect_os_dns_servers()
    print(f"Host ({sys.platform}) discovered system DNS servers: {servers}", flush=True)
    assert servers, f"expected at least one active system DNS server on {sys.platform}"

    expected_invalid_status = {}
    for label, binary in binaries:
        settings = {
            "ipv6": False,
            "dns": {
                "nameserver": ["system"],
                "default-nameserver": ["system"],
                "nameserver-policy": {
                    "one.one.one.one": ["system://"],
                    "example.com": ["dhcp://system"],
                    "+.alias.invalid": ["system://"],
                    "+.dhcp-alias.invalid": ["dhcp://system"],
                },
            },
            "rules": ["MATCH,DIRECT"],
        }

        def verify(controller, ctl, _mixed, dns_port, document):
            for name in ("github.com", "one.one.one.one", "example.com"):
                status, _, body = controller["request"](ctl, "GET", f"/dns/query?name={name}&type=A")
                assert status == 200 and body.get("Status") == 0 and body.get("Answer"), (label, name, status, body)
                ips = [ans["data"] for ans in body["Answer"] if ans.get("type") == 1]
                assert ips and all(ipaddress.ip_address(ip).version == 4 for ip in ips), (label, name, body)

            rcode, answers = udp_dns_query(dns_port, "one.one.one.one", 1)
            assert rcode == 0 and any(rt == 1 for rt, _ in answers), (label, rcode, answers)

            for invalid in ("mahoro-nx.alias.invalid", "mahoro-nx.dhcp-alias.invalid"):
                status, _, body = controller["request"](ctl, "GET", f"/dns/query?name={invalid}&type=A")
                assert status == 200 and body.get("Status") in (0, 3), (label, invalid, status, body)
                if label == "original":
                    expected_invalid_status[invalid] = body.get("Status")
                elif invalid in expected_invalid_status:
                    assert body.get("Status") == expected_invalid_status[invalid], (
                        label, invalid, body, expected_invalid_status[invalid]
                    )

            assert controller["request"](ctl, "POST", "/cache/dns/flush")[0] == 204
            assert controller["request"](ctl, "PUT", "/configs", {"payload": document})[0] == 204
            status, _, body = controller["request"](ctl, "GET", "/dns/query?name=one.one.one.one&type=A")
            assert status == 200 and body.get("Status") == 0 and body.get("Answer"), (label, status, body)

        run_daemon(label, binary, work / f"system-{label}", settings, verify)
        print(f"{label}: live system/system:///dhcp://system DNS parity passed on {sys.platform}", flush=True)


class DhcpObserver:
    """Observes DHCPDISCOVER frames on UDP/67 and provides a delayed fallback Offer if needed."""

    def __init__(self, expected_mac: bytes, fallback_dns_ip: str | None):
        self.expected_mac = expected_mac
        self.fallback_dns_ip = fallback_dns_ip
        self.discovers = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.sock = None
        self._thread = None

    def start(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT") and sys.platform != "win32":
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("0.0.0.0", 67))
            self.sock = s
            self._thread = threading.Thread(target=self._loop, daemon=True)
            self._thread.start()
        except OSError as err:
            print(f"DHCP observer on :67 unavailable ({err}); relying on network DHCP server", flush=True)
        return self

    def close(self):
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass

    def _send_fallback_offer(self, xid: bytes, mac: bytes, peer):
        time.sleep(0.75)
        if self._stop.is_set() or self.sock is None or not self.fallback_dns_ip:
            return
        response = bytearray(300)
        response[0:3] = bytes((2, 1, len(mac)))
        response[4:8] = xid
        response[10:12] = b"\x80\x00"
        response[16:20] = socket.inet_aton("192.0.2.10")
        response[28:28 + len(mac)] = mac
        response[236:240] = DHCP_MAGIC
        fields = (
            b"\x35\x01\x02"
            b"\x36\x04" + socket.inet_aton(self.fallback_dns_ip) +
            b"\x06\x04" + socket.inet_aton(self.fallback_dns_ip) +
            b"\xff"
        )
        response[240:240 + len(fields)] = fields
        # Send decoys first (wrong XID, non-Offer, bad cookie) then valid Offer.
        wrong_xid = bytearray(response)
        wrong_xid[4] ^= 0x80
        wrong_type = bytearray(response)
        wrong_type[242] = 5
        bad_cookie = bytearray(response)
        bad_cookie[236] ^= 1
        target = (peer[0], 68)
        for pkt in (wrong_xid, wrong_type, bad_cookie, response):
            try:
                self.sock.sendto(pkt, target)
            except OSError:
                pass

    def _loop(self):
        assert self.sock is not None
        self.sock.settimeout(0.25)
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(1500)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(data) >= 250 and data[0] == 1 and data[236:240] == DHCP_MAGIC:
                with self._lock:
                    self.discovers.append((bytes(data), peer))
                if self.fallback_dns_ip:
                    xid = bytes(data[4:8])
                    mac = bytes(data[28:28 + min(data[2], 16)])
                    threading.Thread(
                        target=self._send_fallback_offer,
                        args=(xid, mac, peer),
                        daemon=True,
                    ).start()


def validate_discover_packet(packet: bytes, expected_mac: bytes):
    assert len(packet) == 300, len(packet)
    assert packet[0:2] == b"\x01\x01", packet[:4].hex()
    assert packet[10:12] == b"\x80\x00", packet[10:12].hex()
    assert packet[236:240] == DHCP_MAGIC, packet[236:240].hex()
    assert packet[240:250] == b"\x35\x01\x01\x37\x04\x01\x03\x0f\x06\xff", packet[240:250].hex()
    if expected_mac:
        assert packet[2] == len(expected_mac), (packet[2], expected_mac.hex())
        assert packet[28:28 + len(expected_mac)] == expected_mac, (
            packet[28:28 + len(expected_mac)].hex(), expected_mac.hex(),
        )


def check_dhcp_dns(work: Path, binaries):
    orig_iface, mac, ipv4 = detect_primary_ipv4_interface()
    print(f"Host ({sys.platform}) primary IPv4 interface for dhcp://: {orig_iface} (ipv4={ipv4}, mac={mac.hex()})", flush=True)

    iface = orig_iface
    renamed = False
    if sys.platform == "win32" and any(ch.isspace() for ch in orig_iface):
        verify_dhcp_space_url_rejected(work, binaries, orig_iface)
        iface = re.sub(r"[^A-Za-z0-9_-]+", "", orig_iface) or "MahoroEth0"
        if iface == orig_iface:
            iface = "MahoroEth0"
        print(f"Temporarily renaming Windows adapter alias '{orig_iface}' -> '{iface}' for live dhcp:// parity", flush=True)
        rename_windows_adapter(orig_iface, iface)
        renamed = True

    fallback_dns = None
    observer = None
    try:
        try:
            fallback_dns = MiniDnsServer(ipv4, {"one.one.one.one": "1.1.1.1"}, port=53).start()
        except OSError as err:
            print(f"Local fallback DNS on {ipv4}:53 unavailable ({err}); using live network DHCP DNS", flush=True)

        observer = DhcpObserver(mac, ipv4 if fallback_dns else None).start()
        for label, binary in binaries:
            before = len(observer.discovers)
            settings = {
                "ipv6": False,
                "dns": {
                    "nameserver": [f"dhcp://{iface}"],
                    "nameserver-policy": {
                        "+.missing-iface.invalid": ["dhcp://mahoro-missing-iface-999"],
                    },
                },
                "rules": ["MATCH,DIRECT"],
            }

            def verify(controller, ctl, _mixed, _dns_port, document):
                def query_ok():
                    status, _, body = controller["request"](ctl, "GET", "/dns/query?name=one.one.one.one&type=A")
                    assert status == 200 and body.get("Status") == 0 and body.get("Answer"), (label, status, body)
                    ips = [ans["data"] for ans in body["Answer"] if ans.get("type") == 1]
                    assert ips and all(ipaddress.ip_address(ip).version == 4 for ip in ips), (label, ips)
                    return True

                wait_until(query_ok, f"{label}: dhcp://{iface} A query", timeout=35.0, step=0.5)

                status, _, body = controller["request"](ctl, "GET", "/dns/query?name=mahoro-dhcp-nx.invalid&type=A")
                assert status == 200 and body.get("Status") == 3 and not body.get("Answer"), (label, status, body)

                status, _, body = controller["request"](ctl, "GET", "/dns/query?name=probe.missing-iface.invalid&type=A")
                assert status == 500 and not body.get("Answer"), (label, status, body)

                assert controller["request"](ctl, "PUT", "/configs", {"payload": document})[0] == 204
                wait_until(query_ok, f"{label}: dhcp://{iface} after reload", timeout=35.0, step=0.5)

            run_daemon(label, binary, work / f"dhcp-{label}", settings, verify)
            captured = observer.discovers[before:]
            if captured:
                for pkt, _peer in captured:
                    validate_discover_packet(pkt, mac)
                print(f"{label}: live dhcp://{iface} passed + verified {len(captured)} DISCOVER frame(s)", flush=True)
            else:
                print(f"{label}: live dhcp://{iface} passed (resolved via network DHCP)", flush=True)
    finally:
        if observer is not None:
            observer.close()
        if fallback_dns is not None:
            fallback_dns.close()
        if renamed:
            print(f"Restoring Windows adapter alias '{iface}' -> '{orig_iface}'", flush=True)
            rename_windows_adapter(iface, orig_iface)


@contextlib.contextmanager
def start_tailscale_network(work: Path, fixture: Path, name: str, *,
                            ca_crt: Path, srv_crt: Path, srv_key: Path,
                            plain_http=False, derp_hostname="", dns_spec=None,
                            node_routes=None, node_peerapi_ports=None,
                            node_exit_dns=None, node_wg_only=None,
                            preferred_endpoint_ip="", peers=()):
    net_dir = work / name
    net_dir.mkdir(parents=True, exist_ok=True)
    ctrl_port = free_tcp_port(CTRL_IP)
    derp_port = free_tcp_port(CTRL_IP) if plain_http else ctrl_port
    stun_port = free_udp_port(CTRL_IP)
    ctrl_events = net_dir / "control-events.jsonl"
    cfg = {
        "listen": f"{CTRL_IP}:{ctrl_port}",
        "plain_http": plain_http,
        "derp_listen": f"{CTRL_IP}:{derp_port}" if plain_http else "",
        "cert": str(srv_crt),
        "key": str(srv_key),
        "derp_hostname": derp_hostname,
        "derp_ipv4": CTRL_IP,
        "derp_port": derp_port,
        "stun_addr": f"{CTRL_IP}:{stun_port}",
        "auth_key": AUTH_KEY,
        "domain": DOMAIN,
        "events_log": str(ctrl_events),
        "dns": dns_spec or {"magic_dns": True, "domains": [DOMAIN]},
        "node_routes": node_routes or {},
        "node_peerapi_ports": node_peerapi_ports or {},
        "node_exit_dns": node_exit_dns or {},
        "node_wireguard_only": node_wg_only or {},
        "preferred_endpoint_ip": preferred_endpoint_ip,
    }
    cfg_path = net_dir / "control.json"
    cfg_path.write_text(json.dumps(cfg))
    peer_url = f"{'http' if plain_http else 'https'}://{CTRL_IP}:{ctrl_port}"
    peer_env = dict(os.environ)
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        peer_env.pop(key, None)
    peer_env["TS_NO_LOGS_NO_SUPPORT"] = "true"

    with contextlib.ExitStack() as stack:
        ctrl_err = stack.enter_context((net_dir / "control.stderr.log").open("wb"))
        ctrl_proc = subprocess.Popen(
            [str(fixture), "-mode", "control", "-config", str(cfg_path)],
            stdout=subprocess.PIPE, stderr=ctrl_err, text=True,
        )
        stack.callback(lambda: (ctrl_proc.terminate(), ctrl_proc.wait(timeout=10)))
        ready_line = ctrl_proc.stdout.readline()
        assert ready_line, f"control {name} failed: {(net_dir / 'control.stderr.log').read_text()}"
        ready = json.loads(ready_line)
        assert ready.get("ready") is True, ready

        peer_infos = {}
        peer_logs = {}
        for spec in peers:
            hostname = spec["hostname"]
            pstate = net_dir / f"peer-{hostname}-state"
            pstate.mkdir()
            plog = net_dir / f"peer-{hostname}.stderr.log"
            perr = stack.enter_context(plog.open("wb"))
            cmd = [
                str(fixture), "-mode", "peer",
                "-state", str(pstate),
                "-control", peer_url,
                "-hostname", hostname,
                "-auth-key", AUTH_KEY,
                "-ca", str(ca_crt),
            ]
            if spec.get("advertise"):
                cmd += ["-advertise-routes", spec["advertise"]]
            if spec.get("echo"):
                cmd += ["-echo-prefixes", spec["echo"]]
            if spec.get("subnet_dns"):
                cmd += ["-subnet-dns", spec["subnet_dns"]]
            if spec.get("exit_doh_port"):
                cmd += ["-exit-doh-port", str(spec["exit_doh_port"])]
            if spec.get("peer_dns"):
                cmd += ["-peer-dns"]
            pproc = subprocess.Popen(cmd, env=peer_env, stdout=subprocess.PIPE, stderr=perr, text=True)
            stack.callback(lambda p=pproc: (p.terminate(), p.wait(timeout=10)))
            line = pproc.stdout.readline()
            assert line, f"peer {hostname} failed: {plog.read_text()}"
            info = json.loads(line)
            assert info.get("ipv4"), info
            peer_infos[hostname] = info
            peer_logs[hostname] = plog

        yield {
            "port": ctrl_port,
            "url_ip": peer_url,
            "url_host": f"https://{CTRL_HOST}:{ctrl_port}",
            "peers": peer_infos,
            "logs": peer_logs,
            "control_events": ctrl_events,
        }


def check_tailscale_dns(work: Path, fixture: Path, binaries):
    ca_crt, srv_crt, srv_key = make_ca_and_cert(work)
    ca_pem = ca_crt.read_text()

    # TS-1: Hostname control-url + tls.custom-certifactes + proxy-server-nameserver +
    # MagicDNS + non-overlay split DNS + exit-node peerAPI DoH + UseWithExitNode + empty-route NXDOMAIN
    ext_dns = MiniDnsServer(CTRL_IP, {"split.underlay.test": "198.51.100.77"}).start()
    try:
        dns_ts1 = {
            "magic_dns": True,
            "domains": [DOMAIN],
            "resolvers": [{"addr": "100.66.77.1:53", "use_with_exit_node": False}],
            "routes": {
                "underlay.test": [{"addr": f"{CTRL_IP}:{ext_dns.port}", "use_with_exit_node": True}],
                "keep.mahoro.test": [{"addr": "100.66.77.1:53", "use_with_exit_node": True}],
                "blocked.mahoro.test": [],
            },
        }
        peers_ts1 = [
            {
                "hostname": "router",
                "advertise": "10.90.0.0/24",
                "echo": "10.90.0.0/24",
                "peer_dns": True,
            },
            {
                "hostname": "exit-node",
                "advertise": "0.0.0.0/0,::/0",
                "echo": "198.51.100.0/24",
                "exit_doh_port": 15355,
            },
        ]
        with start_tailscale_network(
            work, fixture, "ts-native-main",
            ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
            derp_hostname=CTRL_HOST,
            dns_spec=dns_ts1,
            node_routes={"router": ["10.90.0.0/24"], "exit-node": ["0.0.0.0/0", "::/0"]},
            node_peerapi_ports={"exit-node": 15355},
            peers=peers_ts1,
        ) as net1:
            for label, binary in binaries:
                pns = MiniDnsServer(CTRL_IP, {CTRL_HOST: CTRL_IP}).start()
                try:
                    settings = {
                        "tls": {"custom-certifactes": [ca_pem]},
                        "dns": {
                            "nameserver": ["ts://Tail"],
                            "proxy-server-nameserver": [f"{CTRL_IP}:{pns.port}"],
                            "default-nameserver": [f"{CTRL_IP}:{pns.port}"],
                        },
                        "proxies": [{
                            "name": "Tail", "type": "tailscale",
                            "hostname": f"{label}-main",
                            "control-url": net1["url_host"],
                            "auth-key": AUTH_KEY,
                            "state-dir": "state-main",
                            "accept-routes": True,
                            "exit-node": "exit-node",
                            "udp": True,
                            "ip-version": "ipv4",
                        }],
                        "rules": ["MATCH,Tail"],
                    }

                    def verify_main(_ctl_mod, _ctl, mixed, dns_port, _doc):
                        dns_expect_ip(dns_port, f"router.{DOMAIN}", net1["peers"]["router"]["ipv4"])
                        dns_expect_ip(dns_port, "split.underlay.test", "198.51.100.77")
                        dns_expect_ip(dns_port, "keep.mahoro.test", "198.51.100.21")
                        dns_expect_ip(dns_port, "ext.exit.mahoro.test", "198.51.100.10")
                        dns_expect_rcode(dns_port, "foo.blocked.mahoro.test", 3)
                        wait_until(
                            lambda: socks_tcp_echo(mixed, "198.51.100.11", 9200, b"native-exit-tcp"),
                            f"{label}: exit-node TCP",
                        )
                        wait_until(
                            lambda: socks_udp_echo(mixed, "198.51.100.11", 9201, b"native-exit-udp"),
                            f"{label}: exit-node UDP",
                        )
                        assert any(name == CTRL_HOST for _, name, _ in pns.queries), pns.queries

                    run_daemon(label, binary, work / f"ts-main-{label}", settings, verify_main, reload_original=True)
                    print(f"{label}: Tailscale hostname+custom-CA+MagicDNS+split+exit-DoH passed on {sys.platform}", flush=True)
                finally:
                    pns.close()

            # TS-1b: dialer-proxy SOCKS5 TCP+UDP + non-overlay split DNS on Rust binaries
            for label, binary in binaries:
                if label == "original":
                    continue
                socks_srv = MiniSocks5Server(CTRL_IP).start()
                try:
                    settings = {
                        "tls": {"custom-certifactes": [ca_pem]},
                        "dns": {"nameserver": ["ts://Tail"]},
                        "proxies": [
                            {
                                "name": "Upstream", "type": "socks5",
                                "server": CTRL_IP, "port": socks_srv.port, "udp": True,
                            },
                            {
                                "name": "Tail", "type": "tailscale",
                                "hostname": f"{label}-dp",
                                "control-url": net1["url_ip"],
                                "auth-key": AUTH_KEY,
                                "state-dir": "state-dp",
                                "dialer-proxy": "Upstream",
                                "accept-routes": True,
                                "udp": True,
                                "ip-version": "ipv4",
                            },
                        ],
                        "rules": ["MATCH,Tail"],
                    }

                    def verify_dp(_ctl_mod, _ctl, mixed, dns_port, _doc):
                        dns_expect_ip(dns_port, f"router.{DOMAIN}", net1["peers"]["router"]["ipv4"])
                        dns_expect_ip(dns_port, "split.underlay.test", "198.51.100.77")
                        wait_until(
                            lambda: socks_tcp_echo(mixed, "10.90.0.15", 9202, b"native-dp-tcp"),
                            f"{label}: dialer-proxy TCP",
                        )
                        wait_until(
                            lambda: socks_udp_echo(mixed, "10.90.0.15", 9203, b"native-dp-udp"),
                            f"{label}: dialer-proxy UDP",
                        )
                        assert any(dst == (CTRL_IP, net1["port"]) for dst in socks_srv.tcp_targets), socks_srv.tcp_targets
                        assert socks_srv.udp_targets, socks_srv.udp_targets
                        assert any(
                            dst == (CTRL_IP, ext_dns.port)
                            for dst in (socks_srv.udp_targets + socks_srv.tcp_targets)
                        ), (socks_srv.udp_targets, socks_srv.tcp_targets)

                    run_daemon(label, binary, work / f"ts-dp-{label}", settings, verify_dp)
                    print(f"{label}: Tailscale dialer-proxy SOCKS5 TCP+UDP+split-DNS passed on {sys.platform}", flush=True)
                finally:
                    socks_srv.close()
    finally:
        ext_dns.close()

    # TS-2: WireGuard-only exit node (direct UDP without DISCO/DERP + ExitNodeDNSResolvers)
    _, _, host_ipv4 = detect_primary_ipv4_interface()
    dns_wg = {"magic_dns": True, "domains": [DOMAIN], "resolvers": [], "routes": {}}
    peers_wg = [
        {"hostname": "router", "peer_dns": True},
        {"hostname": "wg-exit", "advertise": "0.0.0.0/0,::/0", "echo": "198.51.100.0/24"},
    ]
    with start_tailscale_network(
        work, fixture, "ts-native-wg",
        ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
        dns_spec=dns_wg,
        node_routes={"wg-exit": ["0.0.0.0/0", "::/0"]},
        node_exit_dns={"wg-exit": [{"addr": "100.66.77.1:53"}]},
        node_wg_only={"wg-exit": True},
        preferred_endpoint_ip=host_ipv4,
        peers=peers_wg,
    ) as net_wg:
        for label, binary in binaries:
            settings = {
                "tls": {"custom-certifactes": [ca_pem]},
                "dns": {"nameserver": ["ts://Tail"]},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "hostname": f"{label}-wg",
                    "control-url": net_wg["url_ip"],
                    "auth-key": AUTH_KEY,
                    "state-dir": "state-wg",
                    "accept-routes": False,
                    "exit-node": "wg-exit",
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }

            def verify_wg(_ctl_mod, _ctl, mixed, dns_port, _doc):
                dns_expect_ip(dns_port, "wgexit.outside.test", "198.51.100.41")
                before = len(read_events(net_wg["logs"]["wg-exit"]))
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.43", 9210, b"native-wg-tcp"),
                    f"{label}: wg-exit TCP",
                )
                wait_until(
                    lambda: socks_udp_echo(mixed, "198.51.100.43", 9211, b"native-wg-udp"),
                    f"{label}: wg-exit UDP",
                )
                flows = [e for e in read_events(net_wg["logs"]["wg-exit"])[before:] if e.get("event") == "flow"]
                assert any(e.get("proto") == "tcp" and e.get("dst") == "198.51.100.43:9210" for e in flows), flows
                assert any(e.get("proto") == "udp" and e.get("dst") == "198.51.100.43:9211" for e in flows), flows

            run_daemon(label, binary, work / f"ts-wg-{label}", settings, verify_wg, reload_original=True)
            print(f"{label}: Tailscale WireGuard-only exit TCP/UDP + ExitNodeDNSResolvers passed on {sys.platform}", flush=True)

    # TS-3: Plain http:// control-url + default state-dir ("tailscale") + auth-keyless restart
    with start_tailscale_network(
        work, fixture, "ts-native-http",
        ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
        plain_http=True,
        node_routes={"echo-peer": ["198.51.100.0/24"]},
        peers=[{"hostname": "echo-peer", "advertise": "198.51.100.0/24", "echo": "198.51.100.0/24"}],
    ) as net_http:
        for label, binary in binaries:
            home = work / f"ts-http-{label}"
            phase1 = {
                "tls": {"custom-certifactes": [ca_pem]},
                "dns": {"nameserver": ["ts://Tail"]},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "control-url": net_http["url_ip"],
                    "auth-key": AUTH_KEY,
                    "accept-routes": True,
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }

            def verify_p1(_ctl_mod, _ctl, mixed, dns_port, _doc):
                dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_http["peers"]["echo-peer"]["ipv4"])
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.18", 9220, b"native-http-p1"),
                    f"{label}: plain-http phase 1 TCP",
                )

            run_daemon(label, binary, home, phase1, verify_p1, reload_original=True)
            assert (home / "tailscale").is_dir(), f"{label}: default state-dir missing"

            phase2 = {
                "tls": {"custom-certifactes": [ca_pem]},
                "dns": {"nameserver": ["ts://Tail"]},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "control-url": net_http["url_ip"],
                    "accept-routes": True,
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }

            def verify_p2(_ctl_mod, _ctl, mixed, dns_port, _doc):
                dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_http["peers"]["echo-peer"]["ipv4"])
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.18", 9221, b"native-http-p2"),
                    f"{label}: plain-http phase 2 TCP",
                )

            run_daemon(label, binary, home, phase2, verify_p2, reload_original=True)
            print(f"{label}: Tailscale plain http:// + default state-dir + auth-keyless restart passed on {sys.platform}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", dest="native", type=Path)
    parser.add_argument("--front-door", dest="front", type=Path)
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--skip-system", action="store_true")
    parser.add_argument("--skip-dhcp", action="store_true")
    parser.add_argument("--skip-tailscale", action="store_true")
    args = parser.parse_args()

    binaries = [("original", args.original.resolve(strict=True))]
    if args.native:
        binaries.append(("native", args.native.resolve(strict=True)))
    if args.front:
        binaries.append(("front", args.front.resolve(strict=True)))

    with tempfile.TemporaryDirectory(prefix="mahoro-native-dns-") as tmp:
        work = Path(tmp)
        if not args.skip_system:
            check_system_dns(work, binaries)
        if not args.skip_dhcp:
            check_dhcp_dns(work, binaries)
        if not args.skip_tailscale:
            fixture = args.fixture.resolve(strict=True) if args.fixture else None
            if fixture is None:
                ext = ".exe" if sys.platform == "win32" else ""
                fixture = work / f"mahoro-tail-control{ext}"
                subprocess.run(
                    ["go", "build", "-mod=readonly", "-o", str(fixture),
                     "../../rust/app-cases/fixtures/tailscale/control.go"],
                    cwd=REPO / "reference/mihomo",
                    env=dict(os.environ, CGO_ENABLED="0"),
                    check=True,
                    timeout=180,
                )
            check_tailscale_dns(work, fixture, binaries)

    print(f"All native DNS parity checks passed on {sys.platform}!", flush=True)


if __name__ == "__main__":
    main()
