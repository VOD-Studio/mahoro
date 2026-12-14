#!/usr/bin/env python3
"""Check Linux UDP reuse options across named and top-level proxy listeners."""

import argparse
import errno
import json
from pathlib import Path
import runpy
import socket
import tempfile
import time


CASES = Path(__file__).resolve().parent
shared = runpy.run_path(str(CASES / "named-listener-replacement-parity.py"))
hy, local, daemon, free_ports, request = (shared[key] for key in ("hy", "local", "daemon", "free_ports", "request"))
check_port = runpy.run_path(str(CASES / "socks-udp-reuse-parity.py"))["check_port"]
EXCLUSIVE = {"tunnel", "mkcp", "mieru"}
OPTIONS = (socket.SO_REUSEADDR, socket.SO_REUSEPORT)


def can_bind(port, option):
    try:
        check_port(port, option)
    except OSError as error:
        if error.errno != errno.EADDRINUSE:
            raise
        return False
    return True


def exercise(binary, tls, fallback):
    profiles = shared["profiles"](tls)
    ss = profiles["shadowsocks"] | {"udp": True}
    listeners = [
        ("shadowsocks", "plain", ss | {"cipher": "none"}),
        ("shadowsocks", "aead", ss),
        ("shadowsocks", "kcptun", ss | {"kcp-tun": {"enable": True}}),
        ("trusttunnel", "trusttunnel", profiles["trusttunnel"] | {"network": ["udp"]}),
        ("hysteria2", "hysteria2", profiles["hysteria2"]),
        ("tuic", "tuic", profiles["tuic"]),
        ("shadowquic", "shadowquic", profiles["shadowquic"]),
        ("tunnel", "tunnel", profiles["tunnel"] | {"network": ["udp"]}),
        ("vmess", "mkcp", profiles["vmess"] | {"mkcp-config": {"enable": True}}),
        ("mieru", "mieru", profiles["mieru"] | {"transport": "UDP"}),
    ]
    control, mixed, global_ss, global_tuic, *ports = free_ports(4 + len(listeners))
    base = {"mixed-port": mixed, "log-level": "warning", "rules": ["MATCH,REJECT"]}
    entries = [fields | {"name": name, "type": protocol, "listen": local, "port": port}
               for (protocol, name, fields), port in zip(listeners, ports, strict=True)]
    settings = base | {
        "listeners": entries,
        "ss-config": f"//DUMMY:@{local}:{global_ss}",
        "tuic-server": tls | {"enable": True, "listen": f"{local}:{global_tuic}", "token": ["fixture"]},
    }
    services = {entry["name"]: entry["port"] for entry in entries}
    services.update({"global-ss": global_ss, "global-tuic": global_tuic})

    def reload(config):
        status, _, result = request(control, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
        assert status == 204, (binary, status, result)

    def snapshot():
        results = {}
        for name, port in services.items():
            deadline = time.monotonic() + 3
            while can_bind(port, None):
                assert time.monotonic() < deadline, (binary, name, "listener did not start")
                time.sleep(0.02)
            # The reference sets both socket options just after bind.
            while True:
                results[name] = [can_bind(port, option) for option in OPTIONS]
                if name in EXCLUSIVE or all(results[name]) or time.monotonic() >= deadline:
                    break
                time.sleep(0.02)
        return results

    with daemon(str(binary), json.dumps(settings), control, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
        initial = snapshot()
        reload(base)
        for name, port in services.items():
            assert can_bind(port, None), (binary, name, "listener did not release the port")
        reload(settings)
        assert initial == snapshot(), (binary, initial)
    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(services)} UDP sockets at startup, removal and rebind", flush=True)
    return initial


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-proxy-udp-reuse-") as directory:
        cert, key = hy["certificate"](directory)
        tls = {"certificate": cert.read_text(), "private-key": key.read_text()}
        fallback = Path(directory, "fallback.log")
        expected = exercise(Path(args.original).resolve(strict=True), tls, fallback)
        assert expected == {name: [name not in EXCLUSIVE] * len(OPTIONS) for name in expected}, expected
        for path in filter(None, (args.build, args.front_door)):
            actual = exercise(Path(path).resolve(strict=True), tls, fallback)
            assert actual == expected, (path, actual, expected)


if __name__ == "__main__":
    main()
