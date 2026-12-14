#!/usr/bin/env python3
"""Compare failed named listener replacement, exact rollback, rename and retry."""

import argparse
import errno
import json
from pathlib import Path
import runpy
import socket
import tempfile


hy = runpy.run_path(str(Path(__file__).with_name("hysteria2-outbound-parity.py")))
daemon, free_ports, request, local = (hy[key] for key in ("daemon", "free_ports", "request", "LOOPBACK"))


def profiles(tls):
    identity = {"username": "fixture", "password": "local"}
    uuid = {"username": "fixture", "uuid": "2d4347f3-6704-4617-bff0-7fcce4d02b31"}
    users = {"users": {"fixture": "local"}}
    return {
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


def listening(entry):
    address = local, entry["port"]
    if entry["type"] in {"hysteria2", "tuic", "shadowquic"}:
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


def exercise(binary, options, fallback):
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

    def verify(phase, expected):
        failures = [entry["name"] for entry in original if listening(entry) != expected]
        assert not failures, (binary, phase, expected, failures)

    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with daemon(binary, payload(original), ctl, mixed, env=env):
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
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(options)} named listeners, twelve lifecycle checks each", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-replacement-") as directory:
        cert, key = hy["certificate"](directory)
        options = profiles({"certificate": cert.read_text(), "private-key": key.read_text()})
        for path in filter(None, (args.original, args.build, args.front_door)):
            exercise(str(Path(path).resolve(strict=True)), options, Path(directory, "fallback.log"))


if __name__ == "__main__":
    main()
