#!/usr/bin/env python3
"""Compare failed named listener replacement, exact rollback, rename and retry."""

import argparse
import errno
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


hy = runpy.run_path(str(Path(__file__).with_name("hysteria2-outbound-parity.py")))
daemon, free_ports, request, local = (hy[key] for key in ("daemon", "free_ports", "request", "LOOPBACK"))


def profiles(tls):
    identity = {"username": "fixture", "password": "local"}
    uuid = {"username": "fixture", "uuid": "2d4347f3-6704-4617-bff0-7fcce4d02b31"}
    users = {"users": {"fixture": "local"}}
    return {
        "tunnel": {"target": f"{local}:1", "network": ["tcp"]},
        "http": {}, "socks": {"udp": False}, "mixed": {"udp": False},
        "trojan": {"users": [identity], "allow-insecure": True},
        "vmess": {"users": [uuid]}, "vless": {"users": [uuid], "allow-insecure": True},
        "anytls": users | {"allow-insecure": True},
        "shadowsocks": {"cipher": "aes-128-gcm", "password": "local", "udp": False},
        "snell": {"psk": "fixture"}, "sudoku": {"key": "fixture"},
        "trusttunnel": tls | {"users": [identity], "network": ["tcp"]},
        "hysteria2-realm": {"token": "fixture"},
        "mieru": users | {"transport": "TCP"},
        "hysteria2": tls | users, "tuic": tls | {"token": ["fixture"]},
        "shadowquic": {"jls-upstream": {"addr": f"{local}:9"}},
    }


def listening(entry, snapshot):
    udp = entry["type"] in {"hysteria2", "tuic", "shadowquic"}
    if snapshot:
        tcp_bound, udp_bound = snapshot(local, entry["port"])
        return udp_bound if udp else tcp_bound
    address = local, entry["port"]
    if udp:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            try:
                probe.bind(address)
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                return True
            return False
    with socket.socket() as probe:
        probe.settimeout(1)
        return probe.connect_ex(address) == 0


def exercise(binary, options, fallback, *, wide_marks=False):
    ctl, mixed, blocked, *ports = free_ports(len(options) + 3)
    base = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,REJECT"]}
    original = [fields | {"type": kind, "name": kind, "port": port, "listen": local}
                for (kind, fields), port in zip(options.items(), ports, strict=True)]
    renamed = [entry | {"name": f"renamed-{entry['name']}"} for entry in original]

    def payload(entries):
        return json.dumps(base | {"listeners": entries})

    def reload(entries):
        status, _, data = request(ctl, "PUT", "/configs", {"payload": payload(entries)})
        assert status == 204, (binary, status, data)

    count = 0

    def verify(phase, expected):
        nonlocal count
        snapshot = hy["socks"]["controller"]["listener_snapshot"](process, ctl)
        failures = [entry["name"] for entry in original if listening(entry, snapshot) != expected]
        assert not failures, (binary, phase, expected, failures)
        count += 1

    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with daemon(binary, payload(original), ctl, mixed, env=env, with_process=True) as (_, process):
        verify("initial", True)
        with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            tcp.bind((local, blocked))
            tcp.listen()
            udp.bind((local, blocked))
            reload([entry | {"port": blocked} for entry in original])
            verify("failed bind", False)
            reload(original)
            verify("exact rollback", False)
        reload([entry | {"proxy": "DIRECT"} for entry in original])
        verify("changed configuration", True)
        reload(renamed)
        verify("rename before old listener removal", False)
        reload(renamed)
        verify("retry after release", True)
        reload([])
        verify("removal", False)
        reload(original)
        verify("fresh start", True)
        broken = [{"name": entry["name"], "port": entry["port"], "listen": local, "type": "hysteria2",
                   "masquerade": "invalid://localhost", **options["hysteria2"]} for entry in original]
        reload(broken)
        verify("failed service startup", False)
        reload([entry | {"masquerade": "other://localhost"} for entry in broken])
        verify("second failed service startup", False)
        reload(original)
        verify("rollback after two failures", False)
        reload([])
        reload(original)
        verify("previous configuration forgotten after removal", True)
        reload(broken)
        verify("failed replacement before port retry", False)
        reload([entry | {"port": str(entry["port"])} for entry in original])
        verify("identical decoded port", False)
        ranges = [entry | {"port": "{0}-{0}".format(entry["port"])} for entry in original]
        reload(ranges)
        verify("same port expressed as a range", True)
        if wide_marks:
            reload(broken)
            verify("failed replacement before mark retry", False)
            reload([entry | {"routing-mark": 1 << 32} for entry in ranges])
            verify("changed mark with the same low 32 bits", True)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(options)} named listeners, {count} lifecycle checks each", flush=True)


class HandoffEcho(hy["TcpEcho"]):
    def handle(self):
        # Bound fixture shutdown even if a terminated Wine peer leaves a socket open.
        self.request.settimeout(3)
        try:
            super().handle()
        except TimeoutError:
            pass


def exercise_handoffs(binary, fallback):
    control, mixed, port, conflict = free_ports(4)
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    count = 0
    with hy["serving"](socketserver.ThreadingTCPServer((local, 0), HandoffEcho)) as target:
        base = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,REJECT"]}
        shared = {"name": "shared", "listen": local, "port": port}
        forward = shared | {"type": "tunnel", "target": f"{local}:{target}", "network": ["tcp"], "proxy": "DIRECT"}
        proxy = shared | {"type": "socks", "udp": False}

        def payload(listener=None, *, top=False):
            entries = [listener] if listener else []
            return json.dumps(base | {"socks-port": port if top else 0, "listeners": entries})

        def change(listener=None, *, top=False):
            config = payload(listener, top=top)
            status, _, result = request(control, "PUT", "/configs?force=true", {"payload": config})
            assert status == 204, (binary, config, status, result)

        def verify(kind, *, top=False):
            nonlocal count
            status, _, settings = request(control, "GET", "/configs")
            assert status == 200 and settings["socks-port"] == (port if top else 0), (binary, count, settings)
            if kind is None and (snapshot := hy["socks"]["controller"]["listener_snapshot"](process, control)):
                assert not snapshot(local, port)[0], (binary, count, port)
                count += 1
                return
            with socket.socket() as tcp:
                tcp.settimeout(2)
                connected = tcp.connect_ex((local, port)) == 0
                assert connected == bool(kind), (binary, count, connected, kind)
                if connected:
                    tcp.sendall(b"\x05\x01\x00")
                    assert hy["read"](tcp, 2) == (b"\x05\x01" if kind == "tunnel" else b"\x05\x00")
            count += 1

        initial = payload(forward, top=True)
        with daemon(binary, initial, control, mixed, env=env, with_process=True) as (_, process):
            # The Go controller can respond while the initial provider phase
            # still suspends forwarding. Check ownership before synchronizing
            # with it via an unchanged, non-forced PUT.
            status, _, settings = request(control, "GET", "/configs")
            assert status == 200 and settings["socks-port"] == 0, (binary, status, settings)
            with socket.create_connection((local, port), timeout=2):
                pass
            status, _, result = request(control, "PUT", "/configs", {"payload": initial})
            assert status == 204, (binary, status, result)
            verify("tunnel")
            change(top=True)
            verify("socks", top=True)
            change(forward)
            verify(None)
            change(forward)
            verify("tunnel")
            # A same-name transition closes the old socket first.
            change(proxy)
            verify("socks")
            change(forward)
            verify("tunnel")
            # A changed name is tried before the previous socket is removed.
            renamed = proxy | {"name": "renamed"}
            change(renamed)
            verify(None)
            change(renamed)
            verify("socks")
            change(forward)
            verify(None)
            change(forward)
            verify("tunnel")
            with socket.create_server((local, conflict)):
                change(proxy | {"port": conflict})
                verify(None)
                change(forward)
                verify(None)
                change(proxy)
                verify("socks")
                change(forward | {"port": conflict})
                verify(None)
                change(proxy)
                verify(None)
            change(forward)
            verify("tunnel")
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {count} live handoffs between top-level SOCKS, named SOCKS and named tunnel", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    parser.add_argument("--transparent", action="store_true", help="also test Redir and TProxy in a Linux namespace")
    parser.add_argument("--wide-marks", action="store_true", help="test 64-bit marks with SO_MARK permission on Linux")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-replacement-") as directory:
        cert, key = hy["certificate"](directory)
        options = profiles({"certificate": cert.read_text(), "private-key": key.read_text()})
        if args.transparent:
            options.update({"redir": {}, "tproxy": {"udp": False}})
        for path in filter(None, (args.original, args.build, args.front_door)):
            binary, fallback = str(Path(path).resolve(strict=True)), Path(directory, "fallback.log")
            exercise(binary, options, fallback, wide_marks=args.wide_marks)
            exercise_handoffs(binary, fallback)


if __name__ == "__main__":
    main()
