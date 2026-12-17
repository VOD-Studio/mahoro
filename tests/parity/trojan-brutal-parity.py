#!/usr/bin/env python3
"""Compare TCP Brutal exchanges on Trojan sing-mux carriers with reference mihomo."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import ssl
import struct
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
sing = runpy.run_path(str(CASES / "trojan-sing-mux-parity.py"))
ss = runpy.run_path(str(CASES / "trojan-ss-parity.py"))
trojan, smux, ws = (sing[name] for name in ("trojan", "smux", "ws"))
grpc = smux["grpc"]
LOOPBACK, daemon, free_ports, read, serving, target = (
    trojan[name] for name in ("LOOPBACK", "daemon", "free_ports", "read", "serving", "target")
)
REPLIES = {
    "disabled": "brutal is not enabled by the server",
    "grpc": ("*gun.h2ConnWrapper", "*gun.Conn"),
    "aead": ("*shadowaead.Conn", "*shadowaead.Conn"),
    "legacy": ("*shadowstream.Conn", "*shadowstream.Conn"),
    "smux": ("*smux.Stream", "*smux.Stream"),
    "smux-padded": ("*mux.paddingConn", "*smux.Stream"),
    "nested": ("*mux.serverConn", "*smux.Stream"),
    "nested-padded": ("*mux.paddingConn", "*smux.Stream"),
}
PHYSICAL = ("raw", "padded", "tls", "wss", "upgrade", "dummy")
CASES_BY_CARRIER = (*PHYSICAL, *REPLIES)


class Child:
    def __init__(self, session, stream_id, *, status=False):
        self.session = session
        self.stream_id = stream_id
        self.status = status

    def sendall(self, data):
        self.session.send(smux["PSH"], self.stream_id, data)

    def recv(self, size):
        if self.status:
            assert self.session.receive_data(self.stream_id, 1) == b"\0"
            self.status = False
        return self.session.receive_data(self.stream_id, size)


def exchange(session, tcp):
    sing["open_stream"](session, 3, 0, target("_BrutalBwExchange", 0))
    session.send(smux["PSH"], 3, struct.pack("!Q", 1_000_000))
    accepted, ok = session.receive_data(3, 2)
    assert accepted == 0 and ok in (0, 1), (accepted, ok)
    if ok:
        result = struct.unpack("!Q", session.receive_data(3, 8))[0]
    else:
        length = 0
        for shift in range(0, 35, 7):
            byte, = session.receive_data(3, 1)
            length |= (byte & 127) << shift
            if byte < 128:
                break
        else:
            raise AssertionError("invalid TCP Brutal message length")
        result = session.receive_data(3, length).decode()
    session.wait_closed(3)
    sing["open_stream"](session, 5, 0, target(LOOPBACK, tcp))
    session.send(smux["PSH"], 5, b"still multiplexed")
    assert session.receive_data(5, 19) == b"\0Tstill multiplexed"
    return result


def verify_reference(carrier, result):
    if carrier in PHYSICAL:
        if isinstance(result, int):
            assert result == 2_500_000, result
        else:
            assert result.startswith("enable TCP Brutal: setsockopt IPPROTO_TCP TCP_"), result
        return
    expected = REPLIES[carrier]
    if isinstance(expected, tuple):
        outer, top = expected
        expected = ("enable TCP Brutal: brutal: nested multiplexing is not supported: "
                    f"cannot convert {outer} to syscall.Conn, final type: {top}")
    assert result == expected, (carrier, result, expected)


def exercise(binary, tools, tcp, identity, expected=None):
    ctl, mixed, *bound_ports = free_ports(10)
    ports = dict(zip(("raw", "tls", "wss", "grpc", "aead", "legacy", "dummy", "disabled"), bound_ports, strict=True))
    cipher_names = {"aead": "AES-128-GCM", "legacy": "AES-128-CFB", "dummy": "DUMMY"}
    listeners = []
    for name, port in ports.items():
        listener = {
            "name": name, "type": "trojan", "listen": LOOPBACK, "port": port, "allow-insecure": True,
            "users": [{"username": "mux", "password": "local"}],
            "mux-option": {"brutal": {"enabled": name != "disabled", "up": "2 MBps", "down": "20 Mbps"}},
        }
        if name in ("tls", "wss"):
            listener.update({"certificate": "server.pem", "private-key": "server.key"})
        if name == "wss":
            listener["ws-path"] = "/bridge"
        if name == "grpc":
            listener["grpc-service-name"] = "Brutal"
        if name in cipher_names:
            listener["ss-option"] = ss["ss"](cipher_names[name])
        listeners.append(listener)
    config = f"""mixed-port: {mixed}
mode: rule
find-process-mode: off
log-level: warning
rules: ["IN-USER,mux,DIRECT", "MATCH,REJECT"]
listeners: {json.dumps(listeners)}
"""
    cert, key = identity
    fixtures = {"server.pem": cert.read_bytes(), "server.key": key.read_bytes()}
    result = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-trojan-brutal-") as directory:
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with daemon(binary, config, ctl, mixed, fixtures, env=env):
            for carrier in CASES_BY_CARRIER:
                name = "wss" if carrier == "upgrade" else carrier
                port = ports.get(name, ports["raw"])
                context = ssl._create_unverified_context() if name in ("tls", "wss") else None
                with ExitStack() as connections:
                    if carrier == "grpc":
                        _, port = connections.enter_context(grpc["probe"](tools["grpc"], port, "Brutal", False, ""))
                    if carrier in cipher_names:
                        port = connections.enter_context(ss["raw_bridge"](tools["ss"], port, cipher_names[carrier],
                                                                          ss["FRAME"]))
                    wire = connections.enter_context(trojan["connect"](port, context))
                    if name == "wss":
                        ws["upgrade"](wire, "/bridge", framed=carrier != "upgrade")
                        if carrier != "upgrade":
                            wire = ws["WebSocket"](wire)
                    if carrier.startswith("smux"):
                        trojan["handshake"](wire, "local", target("0.0.0.0", 0), command=127)
                        outer = smux["Session"](wire)
                        outer.open(3, 1, sing["MUX_ADDRESS"])
                        wire = Child(outer, 3)
                    else:
                        trojan["handshake"](wire, "local", sing["MUX_ADDRESS"])
                        if carrier.startswith("nested"):
                            wire.sendall(b"\0\0")
                            outer = smux["Session"](wire)
                            sing["open_stream"](outer, 3, 0, sing["MUX_ADDRESS"])
                            wire = Child(outer, 3, status=True)
                    if carrier.endswith("padded"):
                        wire.sendall(b"\x01\x00\x01\x00\x01x")
                        wire = sing["Padding"](wire)
                    else:
                        wire.sendall(b"\0\0")
                    result[carrier] = exchange(smux["Session"](wire), tcp)
                    if expected is None:
                        verify_reference(carrier, result[carrier])
                    else:
                        assert result[carrier] == expected[carrier], (carrier, result[carrier], expected[carrier])
        assert not fallback.exists() or not fallback.read_bytes(), binary
    summary = "kernel rate configured" if isinstance(result["raw"], int) else "kernel rejection matched"
    print(f"{binary}: {len(result)} TCP Brutal carriers passed ({summary})", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-brutal-probes-")))
        tools = {}
        for name in ("grpc", "ss"):
            tools[name] = directory / name
            source = CASES.parent / f"fixtures/trojan-{name}-probe.go"
            subprocess.run(["go", "build", "-mod=readonly", "-o", tools[name], source],
                           cwd=grpc["h2"]["REFERENCE"], check=True, timeout=60)
        identity = stack.enter_context(trojan["mtls"]["provider"]["loopback_certificate"]("localhost"))
        server = socketserver.ThreadingTCPServer((LOOPBACK, 0), trojan["tunnel"]["TcpEcho"])
        server.tag = b"T"
        tcp = stack.enter_context(serving(server))
        expected = exercise(str(Path(args.original).resolve()), tools, tcp, identity)
        for binary in (args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), tools, tcp, identity, expected)


if __name__ == "__main__":
    main()
