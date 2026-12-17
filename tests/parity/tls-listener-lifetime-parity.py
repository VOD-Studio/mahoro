#!/usr/bin/env python3
"""Compare accepted and pending connections on REALITY and TLSMirror listener replacement."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import queue
import runpy
import select
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading

CASES = Path(__file__).resolve().parent
REAL = runpy.run_path(str(CASES / "reality-parity.py"))
MIRROR = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
LOCAL = REAL["LOOPBACK"]
daemon, read, request, serving = (REAL[name] for name in ("daemon", "read", "request", "serving"))


class Link(socketserver.BaseRequestHandler):
    """Forward a local connection and make listener acceptance observable.

    A suspended link queues exactly one handshake until listener replacement.
    Close retries so a successful reconnect cannot hide the old socket's fate.
    """

    def handle(self):
        finished = threading.Event()
        try:
            if self.server.pending_handshake and self.server.release.is_set():
                return
            with socket.create_connection((LOCAL, self.server.forward), timeout=5) as upstream:
                self.server.opened.put(finished)
                client = self.request
                client.settimeout(10)
                if not self.server.release.wait(10):
                    return
                while True:
                    ready, _, _ = select.select([client, upstream], [], [], 15)
                    if not ready:
                        return
                    for source in ready:
                        data = source.recv(65535)
                        if not data:
                            return
                        (upstream if source == client else client).sendall(data)
        except OSError:
            pass
        finally:
            finished.set()


def bridge(stack, port, suspended=False):
    server = REAL["ThreadedTCPServer"]((LOCAL, 0), Link)
    server.forward = port
    server.pending_handshake = suspended
    server.opened = queue.Queue()
    server.release = threading.Event()
    if not suspended:
        server.release.set()
    bridge_port = stack.enter_context(serving(server))
    stack.callback(server.release.set)
    return server, bridge_port


def exchange(stream, data):
    stream.sendall(data)
    assert read(stream, len(data)) == data


def eof(conn):
    previous = conn.gettimeout()
    conn.settimeout(1)
    try:
        assert conn.recv(1) == b""
    except TimeoutError:
        return False
    except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
        pass
    finally:
        conn.settimeout(previous)
    return True


def configure(stack, work, original, peer, profile, port, buffered):
    if profile == "reality":
        private, public = REAL["generate_reality_keypair"](original)
        sni = REAL["COVER_SNI"]
        cert, key = REAL["make_sni_cert"](work, "server", sni)
        handler = REAL["tls_echo_handler"](cert, key, ssl.TLSVersion.TLSv1_3)
        cover = stack.enter_context(serving(REAL["ThreadedTCPServer"]((LOCAL, 0), handler)))
        tracer, upstream = bridge(stack, cover)

        def listener(rotated):
            sid = REAL["SID2" if rotated else "SID1"]
            return {"name": "Inside", "type": "vless", "listen": LOCAL, "port": port,
                    "users": [{"username": "user", "uuid": REAL["UUID1"], "flow": "xtls-rprx-vision"}],
                    "reality-config": {"dest": f"{LOCAL}:{upstream}", "private-key": private,
                                       "short-id": [sid], "server-names": [sni]}}

        def node(name, address, rotated):
            sid = REAL["SID2" if rotated else "SID1"]
            return {"name": name, "type": "vless", "server": LOCAL, "port": address, "uuid": REAL["UUID1"],
                    "udp": True, "tls": True, "flow": "xtls-rprx-vision", "servername": sni,
                    "client-fingerprint": "chrome", "reality-opts": {"public-key": public, "short-id": sid}}
    else:
        sni = "localhost"
        address, pin = MIRROR["cover"](stack, peer, "ca")
        tracer, upstream = bridge(stack, int(address.rsplit(":", 1)[1]))

        def listener(rotated):
            key = MIRROR["REPLACEMENT_KEY" if rotated else "KEY"]
            return {"name": "Inside", "type": "vmess", "listen": LOCAL, "port": port,
                    "users": [{"username": "user", "uuid": MIRROR["UUID"], "alterId": 16}],
                    "tlsmirror-config": {"dest": f"{LOCAL}:{upstream}", "primary-key": key}}

        def node(name, address, rotated):
            key = MIRROR["REPLACEMENT_KEY" if rotated else "KEY"]
            return MIRROR["node"](name, address) | {"tlsmirror-opts": {"primary-key": key}, "fingerprint": pin}

    nodes = [node("Before", port, False), node("Held", buffered, False), node("After", port, True)]
    return listener, nodes, tracer, sni


def exercise(label, binary, original, peer, profile, target):
    ctl, mixed, client_ctl, client_mixed, port = REAL["free_ports"](5)
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-tls-lifetime-")))
        fallback = work / "fallback.log"
        gate, buffered = bridge(stack, port, suspended=True)
        listener, nodes, tracer, sni = configure(stack, work, original, peer, profile, port, buffered)
        server = {"mixed-port": mixed, "mode": "direct", "log-level": "warning", "listeners": [listener(False)]}
        client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
                  "proxy-groups": [{"name": "Route", "type": "select", "proxies": ["Before", "Held", "After"]}],
                  "rules": ["MATCH,Route"]}
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(server), ctl, mixed, env=env))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed, env=env))

        def reload(rotated):
            config = server | {"listeners": [listener(rotated)]}
            status, _, _ = request(ctl, "PUT", "/configs?force=true", {"payload": json.dumps(config)})
            assert status == 204, status

        def authenticated(name):
            MIRROR["select"](client_ctl, name)
            return stack.enter_context(REAL["socks_tcp"](client_mixed, LOCAL, target))

        def raw():
            return stack.enter_context(socket.create_connection((LOCAL, port), timeout=4))

        def cover(connection):
            context = ssl._create_unverified_context()
            context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
            return stack.enter_context(context.wrap_socket(connection, server_hostname=sni))

        reload(False)
        trusted = cover(raw())
        ordinary_end = tracer.opened.get(timeout=3)
        exchange(trusted, b"ordinary before")
        active = authenticated("Before")
        exchange(active, b"authenticated before")
        auth_end = tracer.opened.get(timeout=3)
        pending = raw()
        pending_end = tracer.opened.get(timeout=3)
        held = authenticated("Held")
        held.settimeout(6)
        held.sendall(b"queued before")
        gate.opened.get(timeout=3)
        held_end = tracer.opened.get(timeout=3)
        reload(True)
        if profile == "tlsmirror":
            assert held_end.wait(3), "unactivated mirror was not closed"
        gate.release.set()
        try:
            reply = held.recv(64)
            assert reply in (b"", b"queued before"), reply
            held_closed = not reply
        except (BrokenPipeError, ConnectionResetError):
            held_closed = True
        pending_closed = eof(pending)
        if pending_closed:
            assert pending_end.wait(2)
        else:
            exchange(cover(pending), b"old pending connection after rotation")
        ordinary_closed = eof(trusted)
        if ordinary_closed:
            assert ordinary_end.wait(2)
        else:
            exchange(trusted, b"ordinary after")
        auth_closed = eof(active)
        if auth_closed:
            assert auth_end.wait(2)
        else:
            exchange(active, b"authenticated after")
        exchange(authenticated("After"), b"rotated credentials")
        exchange(cover(raw()), b"new ordinary")
        assert not fallback.exists() or not fallback.read_text()
        result = held_closed, pending_closed, ordinary_closed, auth_closed
        expected = (True, False, False, False) if profile == "reality" else (True, True, True, True)
        assert result == expected, (label, profile, result, expected)
        state = "remained open" if profile == "reality" else "closed"
        print(f"{label} {profile}: delayed authentication rejected, pending ordinary TLS, "
              f"active ordinary TLS and authenticated streams {state}, new credentials passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=CASES.parents[1] / "reference/mihomo/bin/mihomo")
    parser.add_argument("--peer", type=Path, help="prebuilt fixtures/tlsmirror-stream-probe.go")
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-lifetime-peer-") as home, ExitStack() as stack:
        peer = args.peer or Path(home, "tlsmirror-peer")
        if not args.peer:
            subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                            CASES.parent / "fixtures/tlsmirror-stream-probe.go"],
                           cwd=CASES.parents[1] / "reference/mihomo", check=True)
        target = stack.enter_context(serving(REAL["ThreadedTCPServer"]((LOCAL, 0), REAL["PlainEcho"])))
        for profile in ("reality", "tlsmirror"):
            for label in ("original", "build", "front_door"):
                if binary := getattr(args, label):
                    exercise(label, binary.resolve(), args.original.resolve(), peer.resolve(), profile, target)


if __name__ == "__main__":
    main()
