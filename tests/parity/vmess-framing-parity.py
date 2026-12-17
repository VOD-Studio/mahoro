#!/usr/bin/env python3
"""Verify VMess request options on the wire and relay TCP and UDP in both directions."""

import argparse
from contextlib import ExitStack, contextmanager
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
udp = runpy.run_path(str(CASES / "vmess-udp-parity.py"))
socks = udp["socks"]
daemon, serving = udp["daemon"], udp["serving"]
LOOPBACK, UUID = udp["LOOPBACK"], udp["UUID"]


class TcpEcho(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(8192):
            self.request.sendall(data)


def read_probe(probe):
    ready, _, _ = select.select([probe.stdout], [], [], 5)
    if not ready:
        raise AssertionError("VMess framing probe received no header")
    line = probe.stdout.readline()
    assert line, f"VMess framing probe exited with {probe.poll()}"
    return tuple((value == "true") if value in ("true", "false") else int(value) for value in line.split())


@contextmanager
def wire_probe(executable, port):
    probe = subprocess.Popen(
        [str(executable), f"{LOOPBACK}:{port}", UUID],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        listen_port, = read_probe(probe)
        yield probe, listen_port
    finally:
        probe.terminate()
        probe.wait(timeout=5)
        probe.stdout.close()


def tcp_roundtrip(mixed, port):
    with socket.create_connection((LOOPBACK, mixed), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + socks["target"](LOOPBACK, port))
        assert socks["read"](client, 10).startswith(b"\x05\x00")
        payload = bytes(range(256)) * 191
        client.sendall(payload)
        assert socks["read"](client, len(payload)) == payload


def udp_roundtrip(ctl, mixed, port):
    with ExitStack() as stack:
        client = socks["start_client"](stack, seconds=5)
        address = socks["target"](LOOPBACK, port)
        source = socks["exchange"](client, mixed, address, bytes(range(256)) * 31)
        assert socks["exchange"](client, mixed, address, b"second datagram") == source
        entry = socks["connection"](ctl, client)
        assert udp["request"](ctl, "DELETE", "/connections/" + entry["id"])[0] == 204


def verify(binary, probe, probe_port, tcp_port, udp_port):
    pad = "    global-padding: true\n"
    auth = "    authenticated-length: true\n"
    cases = [
        ("aes-masked", "aes-128-gcm", "", 5, 3, 0),
        ("aes-padded", "aes-128-gcm", pad, 13, 3, 0),
        ("aes-authenticated", "aes-128-gcm", auth, 21, 3, 0),
        ("aes-padded-authenticated", "aes-128-gcm", pad + auth, 29, 3, 0),
        ("chacha-masked", "chacha20-poly1305", "", 5, 4, 0),
        ("chacha-padded", "chacha20-poly1305", pad, 13, 4, 0),
        ("chacha-authenticated", "chacha20-poly1305", auth, 21, 4, 0),
        ("chacha-padded-authenticated", "chacha20-poly1305", pad + auth, 29, 4, 0),
        ("plaintext", "none", pad + auth, 0, 5, 0),
        ("legacy-aes", "aes-128-gcm", pad + auth, 29, 3, 1),
        ("legacy-chacha", "chacha20-poly1305", "", 5, 4, 16),
        ("legacy-plaintext", "none", "", 0, 5, 16),
        ("legacy-cfb", "aes-128-cfb", pad + auth, 1, 1, 16),
        ("aead-header-cfb", "aes-128-cfb", "", 1, 1, 0),
    ]
    ctl, mixed = udp["free_ports"](2)
    nodes = "".join(udp["node"](name, probe_port, cipher, options, alter_id=alter_id)
                    for name, cipher, options, _, _, alter_id in cases)
    config = f"""
mixed-port: {mixed}
mode: rule
log-level: warning
proxies:
{nodes}
proxy-groups:
  - {{name: Choose, type: select, proxies: [{", ".join(case[0] for case in cases)}]}}
rules: ["MATCH,Choose"]
"""
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-framing-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            for name, _, _, flags, security, alter_id in cases:
                assert udp["request"](ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                tcp_roundtrip(mixed, tcp_port)
                wire = read_probe(probe)
                assert wire == (flags, security, 1, alter_id > 0), (binary, name, "TCP", wire, flags)
                udp_roundtrip(ctl, mixed, udp_port)
                wire = read_probe(probe)
                assert wire == (flags or 1, security, 2, alter_id > 0), (binary, name, "UDP", wire, flags)
        assert not fallback.exists() or not fallback.read_bytes(), binary
    print(f"{binary}: {len(cases) * 2} VMess framing cases passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-vmess-probe-"))
        executable = Path(directory, "probe")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", executable, CASES.parent / "fixtures/vmess-framing-probe.go"],
            cwd=REFERENCE, check=True, timeout=60,
        )
        tcp_port = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), TcpEcho)))
        udp_port = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        ctl, mixed, relay = udp["free_ports"](3)
        relay_config = f"mixed-port: {mixed}\nmode: direct\nlog-level: warning\nlisteners:"
        relay_config += udp["listener"]("vmess", relay, alter_id=16)
        stack.enter_context(daemon(original, relay_config, ctl, mixed))
        probe, probe_port = stack.enter_context(wire_probe(executable, relay))
        for binary in (original, args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve()), probe, probe_port, tcp_port, udp_port)


if __name__ == "__main__":
    main()
