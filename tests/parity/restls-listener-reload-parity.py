#!/usr/bin/env python3
"""Compare ordinary TLS and authenticated Trojan during Restls listener replacement."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
from pathlib import Path
import queue
import runpy
import socket
import socketserver
import ssl
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
trojan = runpy.run_path(str(CASES / "trojan-restls-parity.py"))
jls_reload = runpy.run_path(str(CASES / "jls-listener-reload-parity.py"))
LOOPBACK, OUTER, INNER, GREETING, daemon, free_ports, proxy_client, read, request, serving, snapshot = (
    trojan[name] for name in ("LOOPBACK", "OUTER", "INNER", "GREETING", "daemon", "free_ports",
                             "proxy_client", "read", "request", "serving", "snapshot")
)
certificate, handshake_server, exchange, reload = (
    jls_reload[name] for name in ("certificate", "handshake_server", "exchange", "reload")
)
ConnectEcho = trojan["restls"]["ConnectEcho"]
NAME = "Restls"
ROTATED = "rotated-local-restls-password"


class TrackedCover(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            stream = self.server.context.wrap_socket(self.request, server_side=True)
        except ssl.SSLError:
            return
        closed = threading.Event()
        self.server.sessions.put(closed)
        with stream:
            try:
                while data := stream.recv(4096):
                    stream.sendall(data)
            except (ConnectionResetError, BrokenPipeError):
                pass
            finally:
                closed.set()


@contextmanager
def ordinary_tls(port, context):
    with socket.create_connection((LOOPBACK, port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as stream:
            assert stream.version() == "TLSv1.3"
            yield stream


def authenticated_flow(stack, mixed, target, marker):
    stream = stack.enter_context(proxy_client(mixed, target, "socks5"))
    assert read(stream, len(GREETING)) == GREETING
    exchange(stream, marker)
    return stream


def authenticated_ids(ctl, port, target):
    ids = set()
    for row in snapshot(ctl)["connections"] or []:
        metadata = row["metadata"]
        if metadata["inboundName"] != NAME:
            continue
        assert (metadata["type"], metadata["network"], metadata["inboundPort"],
                metadata["destinationPort"], metadata["inboundUser"]) == (
            "Trojan", "tcp", str(port), str(target), "inside",
        ), row
        assert row["chains"] == ["Relay"], row
        ids.add(row["id"])
    return ids


def wait_for_authentication(ctl, port, target, previous):
    deadline = time.monotonic() + 2
    while True:
        fresh = authenticated_ids(ctl, port, target) - previous
        if fresh:
            assert len(fresh) == 1, fresh
            return fresh.pop()
        assert time.monotonic() < deadline, "missing authenticated connection tracker"
        time.sleep(0.01)


def old_authentication_closed(stream):
    stream.settimeout(3)
    try:
        assert stream.recv(1) == b"", "unexpected data on the idle authenticated connection"
    except ConnectionResetError:
        return True
    except TimeoutError:
        exchange(stream, b"authenticated stream still active after replacement")
        return False
    return True


def verify(binary, original, target):
    ctl, mixed, client_ctl, client_mixed, port = free_ports(5)
    with tempfile.TemporaryDirectory(prefix="mahoro-restls-reload-") as directory, ExitStack() as stack:
        cert, key = stack.enter_context(certificate("localhost"))
        cover = handshake_server(stack, (cert, key), handler=TrackedCover)
        cover.context.minimum_version = cover.context.maximum_version = ssl.TLSVersion.TLSv1_3
        cover.sessions = queue.Queue()
        context = ssl.create_default_context(cafile=str(cert))
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        layer = {"enable": True, "dest": f"{LOOPBACK}:{cover.server_address[1]}",
                 "password": OUTER, "proxy": "DIRECT"}
        listener = {"name": NAME, "type": "trojan", "listen": LOOPBACK, "port": port,
                    "users": [{"username": "inside", "password": INNER}], "res-tls": layer}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "proxies": [{"name": "Relay", "type": "http", "server": LOOPBACK, "port": target}],
                  "rules": [f"AND,((IN-USER,inside),(DST-PORT,{target})),Relay", "MATCH,REJECT"]}
        node = {"type": "trojan", "server": LOOPBACK, "port": port, "password": INNER,
                "sni": "localhost", "fingerprint": pin}
        client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
                  "proxies": [node | {"name": name, "restls-opts": {"password": password, "version-hint": "tls13"}}
                              for name, password in (("Before", OUTER), ("After", ROTATED))],
                  "proxy-groups": [{"name": "Select", "type": "select", "proxies": ["Before", "After"]}],
                  "rules": ["MATCH,Select"]}
        fallback = Path(directory, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed, env=env))
        stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed, env=env))
        reload(ctl, config)
        reload(client_ctl, client)

        ordinary = stack.enter_context(ordinary_tls(port, context))
        exchange(ordinary, b"trusted TLS before listener replacement")
        ordinary_cover_closed = cover.sessions.get(timeout=5)
        old = authenticated_flow(stack, client_mixed, target, b"authenticated before listener replacement")
        old_id = wait_for_authentication(ctl, port, target, set())
        authenticated_cover_closed = cover.sessions.get(timeout=5)
        assert not authenticated_cover_closed.is_set(), "authenticated cover closed before replacement"

        replacement = listener | {"res-tls": layer | {"password": ROTATED}}
        reload(ctl, config | {"listeners": [replacement]})
        retired = old_authentication_closed(old)
        exchange(ordinary, b"existing trusted TLS after listener replacement")
        assert not ordinary_cover_closed.is_set(), "ordinary TLS cover closed on listener replacement"
        if retired:
            assert authenticated_cover_closed.wait(3), "authenticated cover still open after replacement"
            deadline = time.monotonic() + 3
            while old_id in authenticated_ids(ctl, port, target):
                assert time.monotonic() < deadline, "old connection tracker still present"
                time.sleep(0.01)
        else:
            assert old_id in authenticated_ids(ctl, port, target), "retained connection lost its tracker"

        assert request(client_ctl, "PUT", "/proxies/Select", {"name": "After"})[0] == 204
        with ExitStack() as new:
            authenticated_flow(new, client_mixed, target, b"authenticated using the rotated credential")
            wait_for_authentication(ctl, port, target, {old_id})
        with ordinary_tls(port, context) as stream:
            exchange(stream, b"new trusted TLS after listener replacement")
        assert not fallback.exists() or not fallback.read_bytes(), "unexpected Front Door fallback"
    authentication = "closed" if retired else "still echoed"
    print(f"{Path(binary).name}: old authenticated Restls {authentication} and its cover matched; "
          "old and new trusted TLS and rotated authentication echoed", flush=True)
    return retired


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(path).resolve()) for path in (args.original, args.build, args.front_door) if path]
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), ConnectEcho)) as target:
        results = [verify(binary, original, target) for binary in binaries]
    assert all(results), f"{sum(results)}/{len(results)} old authenticated streams closed on listener replacement"


if __name__ == "__main__":
    main()
