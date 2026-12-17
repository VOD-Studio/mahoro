#!/usr/bin/env python3
"""Compare ZeroTier with a generated planet, disposable identities and local echo stacks.

Linux only. The parent builds the pinned Go test peer, then starts an unprivileged
network namespace with no external links. No account or live ZeroTier network is used.
"""

import argparse
import concurrent.futures
import contextlib
import hashlib
import ipaddress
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

CASES = Path(__file__).resolve().parent
CONTROLLER = runpy.run_path(str(CASES / "controller-parity.py"))
SOCKS = runpy.run_path(str(CASES / "socks-udp-parity.py"))
TCP = runpy.run_path(str(CASES / "vless-vision-parity.py"))["socks_tcp"]
PORT = 51234


def environment(work):
    env = dict(os.environ)
    for key in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK", "RUST_ANYTHING_UNIT_CONFIG", "RUST_ANYTHING_UNIT_DAEMON"):
        env.pop(key, None)
    env.update(RUST_ANYTHING_MODE="native", RUST_ANYTHING_FALLBACK_LOG=str(work / "fallback.log"))
    return env


@contextlib.contextmanager
def peer(binary, work, dual=True, bind="192.0.2.1", relay_only=False):
    with (work / "peer.log").open("w+") as log:
        child = subprocess.Popen(
            [binary, "-directory", work, f"-dual={str(dual).lower()}",
             f"-bind={bind}", f"-relay-only={str(relay_only).lower()}"],
            stdout=subprocess.PIPE, stderr=log, text=True,
        )
        try:
            assert select.select([child.stdout], [], [], 20)[0], "peer timed out"
            result = json.loads(child.stdout.readline())
            yield result
            assert child.poll() is None, "peer stopped"
        except Exception:
            log.seek(0)
            print("Private peer log", log.read(), flush=True)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
            child.stdout.close()


@contextlib.contextmanager
def socks5_relay():
    """Minimal isolated SOCKS5 CONNECT + UDP ASSOCIATE proxy on 127.0.0.1."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(32)
    port = server.getsockname()[1]
    stats = {"tcp": 0, "udp": 0}
    lock = threading.Lock()
    stop = threading.Event()
    sockets = [server]

    def read_addr(conn):
        atyp = CONTROLLER["read_exact"](conn, 1)[0]
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, CONTROLLER["read_exact"](conn, 4))
        elif atyp == 3:
            length = CONTROLLER["read_exact"](conn, 1)[0]
            host = CONTROLLER["read_exact"](conn, length).decode()
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, CONTROLLER["read_exact"](conn, 16))
        else:
            raise ValueError(f"unsupported atyp {atyp}")
        dst_port = struct.unpack("!H", CONTROLLER["read_exact"](conn, 2))[0]
        return host, dst_port

    def parse_udp(packet):
        atyp = packet[3]
        if atyp == 1:
            host = socket.inet_ntop(socket.AF_INET, packet[4:8])
            dst_port = struct.unpack("!H", packet[8:10])[0]
            return (host, dst_port), packet[10:]
        if atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, packet[4:20])
            dst_port = struct.unpack("!H", packet[20:22])[0]
            return (host, dst_port), packet[22:]
        raise ValueError(f"unsupported udp atyp {atyp}")

    def pipe(src, dst):
        try:
            while True:
                data = src.recv(16384)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            with contextlib.suppress(OSError):
                dst.shutdown(socket.SHUT_WR)

    def handle(conn):
        try:
            ver, nmethods = CONTROLLER["read_exact"](conn, 2)
            assert ver == 5
            CONTROLLER["read_exact"](conn, nmethods)
            conn.sendall(b"\x05\x00")
            ver, cmd, _ = CONTROLLER["read_exact"](conn, 3)
            assert ver == 5
            host, dst_port = read_addr(conn)
            if cmd == 1:
                upstream = socket.create_connection((host, dst_port), timeout=5)
                upstream.settimeout(None)
                with lock:
                    stats["tcp"] += 1
                    sockets.append(upstream)
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 0))
                t1 = threading.Thread(target=pipe, args=(conn, upstream), daemon=True)
                t2 = threading.Thread(target=pipe, args=(upstream, conn), daemon=True)
                t1.start()
                t2.start()
                t1.join()
                t2.join()
                upstream.close()
            elif cmd == 3:
                relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                relay.bind(("127.0.0.1", 0))
                relay_port = relay.getsockname()[1]
                outbound = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                outbound.bind(("0.0.0.0", 0))
                with lock:
                    sockets.extend((relay, outbound))
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", relay_port))
                client_addr = [None]
                done = threading.Event()

                def wait_close():
                    try:
                        while conn.recv(64):
                            pass
                    except OSError:
                        pass
                    done.set()
                    for sock in (relay, outbound):
                        with contextlib.suppress(OSError):
                            sock.close()

                threading.Thread(target=wait_close, daemon=True).start()
                while not done.is_set() and not stop.is_set():
                    try:
                        readable, _, _ = select.select([relay, outbound], [], [], 0.2)
                    except (OSError, ValueError):
                        break
                    for ready in readable:
                        try:
                            data, sender = ready.recvfrom(65535)
                        except OSError:
                            continue
                        if ready is relay:
                            client_addr[0] = sender
                            target, payload = parse_udp(data)
                            with lock:
                                stats["udp"] += 1
                            outbound.sendto(payload, target)
                        elif client_addr[0] is not None:
                            packed = ipaddress.ip_address(sender[0]).packed
                            header = b"\x00\x00\x00\x01" + packed + struct.pack("!H", sender[1])
                            relay.sendto(header + data, client_addr[0])
        except (OSError, ValueError, AssertionError):
            pass
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def accept_loop():
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                break
            with lock:
                sockets.append(conn)
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    try:
        yield port, stats
    finally:
        stop.set()
        with lock:
            for sock in sockets:
                with contextlib.suppress(OSError):
                    sock.close()
        thread.join(timeout=2)


def udp_echo(mixed, host, origin=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.bind(("127.0.0.1", 0))
        client.settimeout(4)
        for length in (1, 508, 1023, 1216):
            data = os.urandom(length)
            client.sendto(b"\0\0\0" + SOCKS["target"](host, PORT) + data, ("127.0.0.1", mixed))
            wire, sender = client.recvfrom(65535)
            assert sender == ("127.0.0.1", mixed), sender
            assert wire == b"\0\0\0" + SOCKS["target"](origin or host, PORT) + data, (host, length, len(wire))


def tcp_echo(mixed, host):
    with TCP(mixed, host, PORT) as stream:
        for length in (1, 1231, 65535):
            data = os.urandom(length)
            stream.sendall(data)
            assert CONTROLLER["read_exact"](stream, length) == data, (host, length)


def run(label, binary, executable, profile):
    dual = profile != "encrypted"
    encrypted = profile == "encrypted"
    bind = "192.0.0.1" if profile == "tcpfallback" else "192.0.2.1"
    relay_only = profile == "tcpfallback"
    with tempfile.TemporaryDirectory(prefix="mahoro-zerotier-") as folder:
        work = Path(folder)
        env = environment(work)
        with contextlib.ExitStack() as stack:
            remote = stack.enter_context(peer(executable, work, dual, bind=bind, relay_only=relay_only))
            mixed, ctl, fixed_port = CONTROLLER["free_ports"](3)
            network = remote["network"]
            name = "Overlay"
            state = work / "zerotier" / (network + "-" + hashlib.sha256(name.encode()).hexdigest()[:12])
            node = {
                "name": name, "type": "zerotier", "network": network,
                "planet": "planet",
                "udp": True, "physical-mtu": 510, "mtu": 1280,
                "remote-dns-resolve": True, "dns": [remote["ipv4" if dual else "ipv6"]],
                "tcp-fallback-mode": "disable", "secondary-port": -1,
                "ip-version": "ipv4-prefer" if dual else "ipv6-prefer",
                "encrypted-hello": encrypted, "low-bandwidth": encrypted,
                "ip-stack": {"mode": "gvisor" if encrypted else "mips"},
            }
            if profile != "reload":
                node["identity-secret"] = (work / "client").read_text()
            proxies = [node]
            relay_stats = None
            if profile == "underlay":
                node.update({"dialer-proxy": "DIRECT", "physical-mtu": 1432, "mtu": 2800})
            elif profile in ("socks5", "tcpfallback"):
                socks_port, relay_stats = stack.enter_context(socks5_relay())
                proxies.append({
                    "name": "SocksUnderlay", "type": "socks5",
                    "server": "127.0.0.1", "port": socks_port, "udp": True,
                })
                node.update({"dialer-proxy": "SocksUnderlay", "physical-mtu": 1432, "mtu": 1400})
                if profile == "tcpfallback":
                    node.update({
                        "tcp-fallback-mode": "force",
                        "tcp-fallback-relay": remote["relay"],
                    })
            elif profile == "reload":
                node.update({"primary-port": fixed_port, "physical-mtu": 1432, "mtu": 1280})
            settings = {"mixed-port": mixed, "log-level": "debug", "ipv6": True, "proxies": proxies,
                        "rules": ["MATCH,Overlay"]}
            with CONTROLLER["daemon"](str(binary), json.dumps(settings), ctl, mixed, home=work, env=env):
                status, _, proxy = CONTROLLER["request"](ctl, "GET", "/proxies/Overlay")
                assert status == 200 and proxy["type"] == "ZeroTier" and proxy["udp"] is True
                assert not state.exists(), "node started before first dial"
                hosts = ([remote["ipv4"]] if dual else []) + [remote["ipv6"], "peer.test"]
                if profile == "tcpfallback":
                    # In force mode the first HELLO triggers the async TCP relay dial, so
                    # the node retries over the established relay on its next tick.
                    deadline = time.monotonic() + 12
                    while True:
                        try:
                            udp_echo(mixed, remote["ipv4"])
                            break
                        except (OSError, AssertionError):
                            if time.monotonic() >= deadline:
                                raise
                            time.sleep(0.25)
                for host in hosts:
                    tcp_echo(mixed, host)
                    udp_echo(mixed, host, remote["ipv4" if dual else "ipv6"] if host == "peer.test" else None)
                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                    tasks = [pool.submit(f, mixed, host) for host in hosts[:2] for f in (tcp_echo, udp_echo)
                             if host != "peer.test"]
                    for task in tasks:
                        task.result()
                assert state.is_dir(), "missing private state"
                if profile == "reload":
                    secret_file = state / "identity.secret"
                    assert secret_file.is_file(), "generated identity was not persisted"
                    generated = secret_file.read_text()
                    # Destination outside 10.0.0.0/8 managed routes must fail cleanly without harming the link.
                    try:
                        with TCP(mixed, "198.51.100.9", PORT) as bad:
                            bad.settimeout(2)
                            assert bad.recv(1) == b""
                    except (OSError, AssertionError):
                        pass
                    if label != "original":
                        # Native builds drop the retired ZeroTier worker synchronously on reload,
                        # releasing the fixed primary-port before the replacement node binds.
                        reloaded = json.loads(json.dumps(settings))
                        reloaded["proxies"][0]["mtu"] = 1400
                        status, _, body = CONTROLLER["request"](
                            ctl, "PUT", "/configs", {"payload": json.dumps(reloaded)}
                        )
                        assert status == 204, (label, status, body)
                        tcp_echo(mixed, remote["ipv4"])
                        udp_echo(mixed, remote["ipv6"])
                        assert secret_file.read_text() == generated, "identity changed across reload"
                else:
                    assert not (state / "identity.secret").exists(), "configured identity copied into state"
                if profile == "socks5":
                    assert relay_stats["udp"] > 0, ("SOCKS5 UDP underlay unused", relay_stats)
                elif profile == "tcpfallback":
                    assert relay_stats["tcp"] > 0, ("SOCKS5 TCP fallback relay unused", relay_stats)
            if profile == "reload":
                # Restart on the same state-dir and fixed primary-port across all three binaries.
                restarted = json.loads(json.dumps(settings))
                restarted["proxies"][0]["mtu"] = 1400
                with CONTROLLER["daemon"](str(binary), json.dumps(restarted), ctl, mixed, home=work, env=env):
                    tcp_echo(mixed, remote["ipv4"])
                    udp_echo(mixed, remote["ipv6"])
                    assert (state / "identity.secret").read_text() == generated, "identity changed across restart"
            fallback = work / "fallback.log"
            if label == "front-door":
                assert not fallback.exists() or fallback.stat().st_size == 0, (
                    "unexpected Front Door fallback", fallback.read_text() if fallback.exists() else None
                )
            else:
                assert not fallback.exists(), "unexpected fallback log"
            print(label, profile, "TCP, UDP, DNS, concurrent streams and packet sockets passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("original", "build", "front-door"):
        parser.add_argument("--" + flag, type=Path)
    parser.add_argument(
        "--profile",
        choices=("dual", "encrypted", "underlay", "socks5", "tcpfallback", "reload"),
        action="append",
    )
    parser.add_argument("--peer", type=Path, help="use a prebuilt test peer")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not args.isolated:
        with tempfile.TemporaryDirectory(prefix="mahoro-zerotier-build-") as folder:
            executable = args.peer or runpy.run_path(str(CASES / "zerotier-protocol-parity.py"))["build"](
                Path(folder), "zerotier-peer.go", "zerotier-stack.go")
            subprocess.run(["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                            "-B", *sys.argv, "--peer", executable, "--isolated"], check=True)
        return
    os.umask(0o077)
    assert socket.if_nameindex() == [(1, "lo")], "requires a new network namespace"
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["ip", "addr", "add", "192.0.2.1/24", "dev", "lo"], check=True)
    subprocess.run(["ip", "addr", "add", "192.0.0.1/24", "dev", "lo"], check=True)
    assert not subprocess.check_output(["ip", "route", "show", "default"])
    binaries = [(name, path.resolve(strict=True)) for name, path in [
        ("original", args.original), ("standalone", args.build), ("front-door", args.front_door)] if path]
    assert binaries, "supply at least one executable"
    for label, binary in binaries:
        for profile in args.profile or ("dual", "encrypted", "underlay", "socks5", "tcpfallback", "reload"):
            run(label, binary, args.peer, profile)


if __name__ == "__main__":
    main()
