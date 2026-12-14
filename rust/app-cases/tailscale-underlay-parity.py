#!/usr/bin/env python3
"""Offline parity checks for Tailscale underlay hooks, custom CA, plain HTTP control,
dialer-proxy (SOCKS5 TCP+UDP), Linux socket/TUN options, and default/persisted state.

Compares pinned Go mihomo, standalone Mahoro, and the Front Door inside an
isolated Linux network namespace with zero external network access.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import runpy
import select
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
AUTH_KEY = "offline-underlay-parity-key"
CTRL_IP = "10.99.0.1"
DNS_IP = "10.99.0.2"
CTRL_HOST = "control.tailscale.test"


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


def free_udp_port(host=CTRL_IP):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def free_tcp_port(host=CTRL_IP):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def make_ca_and_cert(directory: Path):
    """Generate a self-signed test CA and a server cert signed by it."""
    ca_key = directory / "ca.key"
    ca_crt = directory / "ca.crt"
    srv_key = directory / "srv.key"
    srv_csr = directory / "srv.csr"
    srv_crt = directory / "srv.crt"
    ca_ext = directory / "ca.ext"
    srv_ext = directory / "srv.ext"

    ca_ext.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3_ca\nprompt=no\n"
        "[dn]\nCN=Mahoro Tailscale Test CA\n"
        "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
    )
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "2", "-config", str(ca_ext),
         "-keyout", str(ca_key), "-out", str(ca_crt)],
        check=True, capture_output=True, timeout=15,
    )

    srv_ext.write_text(
        f"subjectAltName=DNS:{CTRL_HOST},IP:{CTRL_IP},IP:127.0.0.1\n"
        "extendedKeyUsage=serverAuth\n"
    )
    subprocess.run(
        ["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-subj", f"/CN={CTRL_HOST}",
         "-keyout", str(srv_key), "-out", str(srv_csr)],
        check=True, capture_output=True, timeout=15,
    )
    subprocess.run(
        ["openssl", "x509", "-req", "-in", str(srv_csr),
         "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial",
         "-days", "2", "-extfile", str(srv_ext), "-out", str(srv_crt)],
        check=True, capture_output=True, timeout=15,
    )
    return ca_crt, srv_crt, srv_key


def read_events(path: Path):
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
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


def dns_expect_ip(dns_port: int, name: str, expected_ip: str):
    txid = (int(time.monotonic() * 1000) ^ hash(name)) & 0xFFFF
    query = build_dns_query(txid, name, 1)
    expected = socket.inet_aton(expected_ip)

    def probe():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2.0)
            s.sendto(query, ("127.0.0.1", dns_port))
            reply, _ = s.recvfrom(4096)
        rtx, rcode, answers = parse_dns_answers(reply)
        assert rtx == txid and rcode == 0, (name, rcode, answers)
        assert any(rt == 1 and rd == expected for rt, rd in answers), (name, answers)
        return True

    wait_until(probe, f"DNS A {name} -> {expected_ip}")


def socks_tcp_echo(mixed_port: int, host: str, port: int, payload: bytes):
    vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
    with vision["socks_tcp"](mixed_port, host, port) as stream:
        stream.settimeout(5.0)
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
        client = socks["start_client"](stack, seconds=3)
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

    def __init__(self, bind_ip: str, records: dict[str, str]):
        self.bind_ip = bind_ip
        self.records = {k.lower().rstrip("."): v for k, v in records.items()}
        self.queries = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind((bind_ip, 0))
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
                reply = self._answer(data, "udp")
                self.udp.sendto(reply, peer)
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
        packed = socket.inet_pton(socket.AF_INET, ip)
        return b"\x01" + packed + struct.pack("!H", port)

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
                if cmd == 1:  # CONNECT
                    with self._lock:
                        self.tcp_targets.append((host, port))
                    upstream = socket.create_connection((host, port), timeout=5.0)
                    upstream.settimeout(None)
                    with upstream:
                        conn.sendall(b"\x05\x00\x00" + self._encode_addr(self.bind_ip, 0))
                        self._pump(conn, upstream)
                elif cmd == 3:  # UDP ASSOCIATE
                    self._handle_udp_associate(conn)
                else:
                    conn.sendall(b"\x05\x07\x00" + self._encode_addr("0.0.0.0", 0))
            except OSError:
                return
            except EOFError:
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
                if control in rlist:
                    if not control.recv(1):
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


@contextlib.contextmanager
def start_network(work: Path, fixture: Path, name: str, *,
                  ca_crt: Path, srv_crt: Path, srv_key: Path,
                  plain_http=False, derp_hostname="", dns_spec=None):
    net_dir = work / name
    net_dir.mkdir(parents=True, exist_ok=True)
    ctrl_port = free_tcp_port(CTRL_IP)
    derp_port = free_tcp_port(CTRL_IP) if plain_http else 0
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
        "node_routes": {"echo-peer": ["198.51.100.0/24"]},
    }
    cfg_path = net_dir / "control.json"
    cfg_path.write_text(json.dumps(cfg))
    peer_url = f"{'http' if plain_http else 'https'}://{CTRL_IP}:{ctrl_port}"
    peer_env = dict(os.environ) | {
        "SSL_CERT_FILE": str(ca_crt),
        "TS_NO_LOGS_NO_SUPPORT": "true",
    }

    with contextlib.ExitStack() as stack:
        ctrl_err = stack.enter_context((net_dir / "control.stderr.log").open("wb"))
        ctrl_proc = subprocess.Popen(
            [str(fixture), "-mode", "control", "-config", str(cfg_path)],
            stdout=subprocess.PIPE, stderr=ctrl_err, text=True,
        )
        stack.callback(lambda: (ctrl_proc.terminate(), ctrl_proc.wait(timeout=10)))
        ready_line = ctrl_proc.stdout.readline()
        assert ready_line, f"control {name} failed to start: {(net_dir / 'control.stderr.log').read_text()}"
        ready = json.loads(ready_line)
        assert ready.get("ready") is True, ready

        peer_state = net_dir / "peer-echo-state"
        peer_state.mkdir(mode=0o700)
        peer_log = net_dir / "peer-echo.stderr.log"
        peer_err = stack.enter_context(peer_log.open("wb"))
        peer_proc = subprocess.Popen(
            [
                str(fixture), "-mode", "peer",
                "-state", str(peer_state),
                "-control", peer_url,
                "-hostname", "echo-peer",
                "-auth-key", AUTH_KEY,
                "-advertise-routes", "198.51.100.0/24",
                "-echo-prefixes", "198.51.100.0/24",
                "-peer-dns",
            ],
            env=peer_env, stdout=subprocess.PIPE, stderr=peer_err, text=True,
        )
        stack.callback(lambda: (peer_proc.terminate(), peer_proc.wait(timeout=10)))
        line = peer_proc.stdout.readline()
        assert line, f"echo-peer failed to start: {peer_log.read_text()}"
        peer_info = json.loads(line)
        assert peer_info.get("ipv4"), peer_info

        yield {
            "port": ctrl_port,
            "derp_port": ready["derp_port"],
            "stun_port": stun_port,
            "url_ip": peer_url,
            "url_host": f"https://{CTRL_HOST}:{ctrl_port}",
            "peer_ipv4": peer_info["ipv4"],
            "control_events": ctrl_events,
            "peer_log": peer_log,
        }


def clean_tls_env():
    env = dict(os.environ)
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR", "TS_RS_EXTRA_CA_PEM"):
        env.pop(key, None)
    env["TS_NO_LOGS_NO_SUPPORT"] = "true"
    env["TS_RS_EXPERIMENT"] = "this_is_unstable_software"
    return env


def run_daemon(label, binary, home: Path, settings: dict, check_fn):
    controller = runpy.run_path(str(CASES / "controller-parity.py"))
    control_port, mixed_port, dns_port = controller["free_ports"](3)
    home.mkdir(parents=True, exist_ok=True, mode=0o700)
    fallback = home / "fallback.log"
    env = clean_tls_env() | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}

    full_settings = dict(settings)
    full_settings["mixed-port"] = mixed_port
    full_settings["mode"] = "rule"
    full_settings["log-level"] = "warning"
    dns_cfg = dict(full_settings.get("dns", {}))
    dns_cfg.setdefault("enable", True)
    dns_cfg["listen"] = f"127.0.0.1:{dns_port}"
    dns_cfg.setdefault("enhanced-mode", "redir-host")
    dns_cfg.setdefault("nameserver", ["ts://Tail"])
    full_settings["dns"] = dns_cfg

    document = json.dumps(full_settings)
    with contextlib.ExitStack() as stack:
        stack.enter_context(
            controller["daemon"](str(binary), document, control_port, mixed_port, home=home, env=env)
        )
        if label == "original":
            # Pinned Go mihomo captures ca.GetCertPool() in NewTailscale during config.Parse()
            # before executor.ApplyConfig populates tls.custom-certifactes. Reloading once
            # lets Go's NewTailscale see the custom CA pool installed by initial ApplyConfig.
            status, _, reply = controller["request"](control_port, "PUT", "/configs", {"payload": document})
            assert status == 204, (label, status, reply)
        check_fn(control_port, mixed_port, dns_port)
    if label == "front":
        assert not fallback.exists() or not fallback.read_bytes(), (
            f"front door fell back: {fallback.read_text()}"
        )


def setup_namespace():
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "link", "add", "tsnet0", "type", "dummy"], check=True)
    subprocess.run(["ip", "addr", "add", f"{CTRL_IP}/24", "dev", "tsnet0"], check=True)
    subprocess.run(["ip", "addr", "add", f"{DNS_IP}/24", "dev", "tsnet0"], check=True)
    subprocess.run(["ip", "addr", "add", "fd99::1/64", "dev", "tsnet0"], check=True)
    subprocess.run(["ip", "link", "set", "tsnet0", "up"], check=True)


def run_suite(args):
    setup_namespace()
    work = args.work
    ca_crt, srv_crt, srv_key = make_ca_and_cert(work)
    ca_pem = ca_crt.read_text()

    binaries = [("original", args.original)]
    if args.native:
        binaries.append(("native", args.native))
    if args.front:
        binaries.append(("front", args.front))

    # Case 1: Non-private hostname control-url + tls.custom-certifactes + proxy-server-nameserver
    with start_network(
        work, args.fixture, "net-hostname-ca",
        ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
        derp_hostname=CTRL_HOST,
    ) as net_ca:
        for label, binary in binaries:
            pns = MiniDnsServer("127.0.0.1", {CTRL_HOST: CTRL_IP}).start()
            try:
                settings = {
                    "tls": {"custom-certifactes": [ca_pem]},
                    "dns": {
                        "proxy-server-nameserver": [f"127.0.0.1:{pns.port}"],
                        "default-nameserver": [f"127.0.0.1:{pns.port}"],
                    },
                    "proxies": [{
                        "name": "Tail", "type": "tailscale",
                        "hostname": f"{label}-ca",
                        "control-url": net_ca["url_host"],
                        "auth-key": AUTH_KEY,
                        "state-dir": "state-ca",
                        "accept-routes": True,
                        "udp": True,
                        "ip-version": "ipv4",
                    }],
                    "rules": ["MATCH,Tail"],
                }

                def check_ca(_ctl, mixed, dns_port):
                    dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_ca["peer_ipv4"])
                    wait_until(
                        lambda: socks_tcp_echo(mixed, "198.51.100.11", 9100, b"custom-ca-tcp"),
                        f"{label}: custom-CA hostname TCP",
                    )
                    wait_until(
                        lambda: socks_udp_echo(mixed, "198.51.100.11", 9101, b"custom-ca-udp"),
                        f"{label}: custom-CA hostname UDP",
                    )
                    assert any(name == CTRL_HOST for _, name, _ in pns.queries), pns.queries

                run_daemon(label, binary, work / f"{label}-ca", settings, check_ca)
                print(f"{label}: case 1 (hostname control-url + custom-certifactes + proxy-server-nameserver) passed", flush=True)
            finally:
                pns.close()

    # Case 2: Plain http:// control-url + HTTPS DERP trusted via tls.custom-certifactes
    with start_network(
        work, args.fixture, "net-plain-http",
        ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
        plain_http=True,
    ) as net_http:
        for label, binary in binaries:
            settings = {
                "tls": {"custom-certifactes": [ca_pem]},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "hostname": f"{label}-http",
                    "control-url": net_http["url_ip"],
                    "auth-key": AUTH_KEY,
                    "state-dir": "state-http",
                    "accept-routes": True,
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }

            def check_http(_ctl, mixed, dns_port):
                dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_http["peer_ipv4"])
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.12", 9102, b"plain-http-tcp"),
                    f"{label}: plain-http TCP",
                )
                wait_until(
                    lambda: socks_udp_echo(mixed, "198.51.100.12", 9103, b"plain-http-udp"),
                    f"{label}: plain-http UDP",
                )

            run_daemon(label, binary, work / f"{label}-http", settings, check_http)
            print(f"{label}: case 2 (plain http:// control-url + custom CA DERP) passed", flush=True)

    # Case 3: dialer-proxy SOCKS5 TCP+UDP chaining (control + DERP + STUN/WG + non-overlay split DNS)
    ext_dns = MiniDnsServer(DNS_IP, {"split.underlay.test": "198.51.100.77"}).start()
    try:
        dns_split = {
            "magic_dns": True,
            "domains": [DOMAIN],
            "routes": {
                "underlay.test": [{"addr": f"{DNS_IP}:{ext_dns.port}"}],
            },
        }
        with start_network(
            work, args.fixture, "net-dialer-proxy",
            ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
            dns_spec=dns_split,
        ) as net_dp:
            # Case 3a: dialer-proxy: DIRECT across all three binaries (including non-overlay split DNS)
            for label, binary in binaries:
                settings = {
                    "tls": {"custom-certifactes": [ca_pem]},
                    "proxies": [{
                        "name": "Tail", "type": "tailscale",
                        "hostname": f"{label}-dp-direct",
                        "control-url": net_dp["url_ip"],
                        "auth-key": AUTH_KEY,
                        "state-dir": "state-dp-direct",
                        "dialer-proxy": "DIRECT",
                        "accept-routes": True,
                        "udp": True,
                        "ip-version": "ipv4",
                    }],
                    "rules": ["MATCH,Tail"],
                }

                def check_dp_direct(_ctl, mixed, dns_port):
                    dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_dp["peer_ipv4"])
                    dns_expect_ip(dns_port, "split.underlay.test", "198.51.100.77")
                    wait_until(
                        lambda: socks_tcp_echo(mixed, "198.51.100.13", 9104, b"dialer-proxy-direct-tcp"),
                        f"{label}: dialer-proxy DIRECT TCP",
                    )
                    wait_until(
                        lambda: socks_udp_echo(mixed, "198.51.100.13", 9105, b"dialer-proxy-direct-udp"),
                        f"{label}: dialer-proxy DIRECT UDP",
                    )

                run_daemon(label, binary, work / f"{label}-dp-direct", settings, check_dp_direct)
                print(f"{label}: case 3a (dialer-proxy DIRECT + non-overlay split DNS) passed", flush=True)

            # Case 3b: dialer-proxy: SOCKS5 TCP+UDP chaining on Rust native & Front Door.
            # (Pinned Go mihomo's Tailscale SystemPacketListener passes netip.AddrPort{} to
            # Socks5.ListenPacketContext -> Base.ResolveUDP(""), which fails Rebind IPv4 in Go;
            # Mahoro passes the canonical unspecified socket family and relays full TCP+UDP+split DNS.)
            for label, binary in binaries:
                if label == "original":
                    continue
                socks_srv = MiniSocks5Server("127.0.0.1").start()
                try:
                    settings = {
                        "tls": {"custom-certifactes": [ca_pem]},
                        "proxies": [
                            {
                                "name": "Upstream", "type": "socks5",
                                "server": "127.0.0.1", "port": socks_srv.port, "udp": True,
                            },
                            {
                                "name": "Tail", "type": "tailscale",
                                "hostname": f"{label}-dp-socks",
                                "control-url": net_dp["url_ip"],
                                "auth-key": AUTH_KEY,
                                "state-dir": "state-dp-socks",
                                "dialer-proxy": "Upstream",
                                "accept-routes": True,
                                "udp": True,
                                "ip-version": "ipv4",
                            },
                        ],
                        "rules": ["MATCH,Tail"],
                    }

                    def check_dp_socks(_ctl, mixed, dns_port):
                        dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_dp["peer_ipv4"])
                        dns_expect_ip(dns_port, "split.underlay.test", "198.51.100.77")
                        wait_until(
                            lambda: socks_tcp_echo(mixed, "198.51.100.13", 9114, b"dialer-proxy-socks-tcp"),
                            f"{label}: dialer-proxy SOCKS5 TCP",
                        )
                        wait_until(
                            lambda: socks_udp_echo(mixed, "198.51.100.13", 9115, b"dialer-proxy-socks-udp"),
                            f"{label}: dialer-proxy SOCKS5 UDP",
                        )
                        assert any(dst == (CTRL_IP, net_dp["port"]) for dst in socks_srv.tcp_targets), (
                            f"{label}: control/DERP TCP did not traverse dialer-proxy: {socks_srv.tcp_targets}"
                        )
                        assert len(socks_srv.udp_targets) > 0, (
                            f"{label}: UDP underlay did not traverse dialer-proxy: {socks_srv.udp_targets}"
                        )
                        assert any(dst == (DNS_IP, ext_dns.port) for dst in socks_srv.udp_targets), (
                            f"{label}: non-overlay split DNS did not traverse dialer-proxy: {socks_srv.udp_targets}"
                        )

                    run_daemon(label, binary, work / f"{label}-dp-socks", settings, check_dp_socks)
                    print(f"{label}: case 3b (dialer-proxy SOCKS5 TCP+UDP + split DNS) passed", flush=True)
                finally:
                    socks_srv.close()
    finally:
        ext_dns.close()

    # Case 4 & 5 reuse one HTTPS control network
    with start_network(
        work, args.fixture, "net-underlay-defaults",
        ca_crt=ca_crt, srv_crt=srv_crt, srv_key=srv_key,
    ) as net_ud:
        tun_available = Path("/dev/net/tun").exists()
        # Case 4: Linux routing-mark, interface-name, tfo, mptcp, and tun.enable
        for label, binary in binaries:
            settings = {
                "tls": {"custom-certifactes": [ca_pem]},
                "routing-mark": 71,
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "hostname": f"{label}-opts",
                    "control-url": net_ud["url_ip"],
                    "auth-key": AUTH_KEY,
                    "state-dir": "state-opts",
                    "interface-name": "tsnet0",
                    "routing-mark": 73,
                    "tfo": True,
                    "mptcp": True,
                    "accept-routes": True,
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }
            if tun_available:
                settings["tun"] = {
                    "enable": True,
                    "stack": "gvisor",
                    "device": f"ts{label[:4]}0",
                    "auto-route": False,
                    "auto-detect-interface": False,
                }

            def check_opts(_ctl, mixed, dns_port):
                dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_ud["peer_ipv4"])
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.14", 9106, b"underlay-opts-tcp"),
                    f"{label}: underlay opts TCP",
                )
                wait_until(
                    lambda: socks_udp_echo(mixed, "198.51.100.14", 9107, b"underlay-opts-udp"),
                    f"{label}: underlay opts UDP",
                )

            run_daemon(label, binary, work / f"{label}-opts", settings, check_opts)
            print(f"{label}: case 4 (routing-mark + interface-name + tfo + mptcp + tun={tun_available}) passed", flush=True)

        # Case 5: Default state-dir ("tailscale"), omitted hostname, and restart with omitted auth-key
        for label, binary in binaries:
            home = work / f"{label}-defaults"
            before_regs = len(read_events(net_ud["control_events"]))
            phase1 = {
                "tls": {"custom-certifactes": [ca_pem]},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "control-url": net_ud["url_ip"],
                    "auth-key": AUTH_KEY,
                    "accept-routes": True,
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }

            def check_phase1(_ctl, mixed, dns_port):
                dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_ud["peer_ipv4"])
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.15", 9108, b"defaults-phase1-tcp"),
                    f"{label}: defaults phase 1 TCP",
                )
                wait_until(
                    lambda: socks_udp_echo(mixed, "198.51.100.15", 9109, b"defaults-phase1-udp"),
                    f"{label}: defaults phase 1 UDP",
                )

            run_daemon(label, binary, home, phase1, check_phase1)
            assert (home / "tailscale").is_dir(), f"{label}: default state-dir <home>/tailscale not created"
            regs1 = [
                e for e in read_events(net_ud["control_events"])[before_regs:]
                if e.get("event") == "register"
            ]
            assert regs1 and regs1[-1].get("hostname"), f"{label}: omitted hostname did not register: {regs1}"
            first_ip = regs1[-1]["ipv4"]

            # Phase 2: restart pointing at same home/tailscale with auth-key omitted
            before_regs2 = len(read_events(net_ud["control_events"]))
            phase2 = {
                "tls": {"custom-certifactes": [ca_pem]},
                "proxies": [{
                    "name": "Tail", "type": "tailscale",
                    "control-url": net_ud["url_ip"],
                    "accept-routes": True,
                    "udp": True,
                    "ip-version": "ipv4",
                }],
                "rules": ["MATCH,Tail"],
            }

            def check_phase2(_ctl, mixed, dns_port):
                dns_expect_ip(dns_port, f"echo-peer.{DOMAIN}", net_ud["peer_ipv4"])
                wait_until(
                    lambda: socks_tcp_echo(mixed, "198.51.100.15", 9110, b"defaults-phase2-tcp"),
                    f"{label}: persisted-state restart TCP",
                )
                wait_until(
                    lambda: socks_udp_echo(mixed, "198.51.100.15", 9111, b"defaults-phase2-udp"),
                    f"{label}: persisted-state restart UDP",
                )

            run_daemon(label, binary, home, phase2, check_phase2)
            regs2 = [
                e for e in read_events(net_ud["control_events"])[before_regs2:]
                if e.get("event") == "register"
            ]
            assert regs2 and regs2[-1]["ipv4"] == first_ip, (
                f"{label}: restart did not reuse persisted node identity ({first_ip} vs {regs2})"
            )
            print(f"{label}: case 5 (default state-dir + omitted hostname + auth-keyless restart) passed", flush=True)

    total = 5 * len(binaries) + sum(1 for label, _ in binaries if label != "original")
    print(f"All {total} offline Tailscale underlay parity runs passed!", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", dest="native", type=Path)
    parser.add_argument("--front-door", dest="front", type=Path)
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    for attr in ("original", "native", "front", "fixture"):
        val = getattr(args, attr)
        if val is not None:
            setattr(args, attr, val.resolve(strict=True))

    if args.in_namespace:
        run_suite(args)
        return

    with tempfile.TemporaryDirectory(prefix="mahoro-ts-underlay-") as tmp:
        tmp_path = Path(tmp)
        fixture = args.fixture
        if fixture is None:
            fixture = tmp_path / "mahoro-tail-control"
            subprocess.run(
                ["go", "build", "-o", str(fixture), "../../rust/app-cases/fixtures/tailscale/control.go"],
                cwd=REPO / "reference/mihomo",
                check=True,
                timeout=120,
            )
        argv = [
            "unshare", "--user", "--map-root-user", "--net",
            sys.executable, str(Path(__file__).resolve()),
            "--original", str(args.original),
            "--fixture", str(fixture),
            "--work", str(args.work.resolve() if args.work else tmp_path),
            "--in-namespace",
        ]
        if args.native:
            argv += ["--build", str(args.native)]
        if args.front:
            argv += ["--front-door", str(args.front)]
        subprocess.run(argv, check=True, timeout=420)


if __name__ == "__main__":
    main()
