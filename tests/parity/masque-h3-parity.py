#!/usr/bin/env python3
"""Replay HTTP/3 CONNECT-IP against a local TUN peer in a Linux network namespace."""

import argparse
from contextlib import ExitStack, contextmanager
from pathlib import Path
import runpy
import signal
import socketserver
import subprocess
import tempfile
import time


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
REFERENCE = ROOT / "reference/mihomo"
h2 = runpy.run_path(str(CASES / "masque-h2-parity.py"))
routed = runpy.run_path(str(CASES / "dns-quic-routing-parity.py"))
socks = h2["socks"]
FAR, LOOPBACK, daemon, exchange_tcp, free_ports, identity, request, serving, target, tun = (
    h2[name] for name in ("FAR", "LOOPBACK", "daemon", "exchange_tcp", "free_ports", "identity",
                         "request", "serving", "target", "tun")
)


class Tcp4(socketserver.ThreadingTCPServer):
    daemon_threads = True


class Tcp6(h2["TcpV6"]):
    daemon_threads = True


@contextmanager
def relay(probe, server, client, fd, *, port=0, status=200, datagrams=True,
          empty_client_cert=False, key_exchange=None, uri_fields=None):
    with tempfile.TemporaryFile() as logs:
        args = [probe, "-cert", server[0], "-key", server[1], "-client-spki", client[2],
                "-tun-fd", str(fd), "-port", str(port), "-status", str(status),
                f"-datagrams={str(datagrams).lower()}"]
        if empty_client_cert:
            args.append("-empty-client-cert")
        if key_exchange:
            args.extend(("-key-exchange", str(key_exchange)))
        if uri_fields is not None:
            authority, escaped_path, raw_path, raw_query = uri_fields
            args.extend(("-authority", authority, "-escaped-path", escaped_path,
                         "-raw-path", raw_path, "-raw-query", raw_query))
        with subprocess.Popen(args, pass_fds=(fd,), stdout=subprocess.PIPE, stderr=logs) as process:
            try:
                ready = process.stdout.readline()
                assert ready, "HTTP/3 relay did not start"
                yield int(ready), process
            except BaseException:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)
                print(process.stdout.read().decode(errors="replace"), flush=True)
                logs.seek(0)
                print(logs.read().decode(errors="replace"), flush=True)
                raise
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)


def config(mixed, port, client, server, *, hop=None, network="h3", **options):
    body = h2["config"](mixed, port, client, server, upstream=hop, network=network, **options)
    if hop is not None:
        body = body.replace('"type": "http"', '"type": "socks5", "udp": true')
    return body


def exercise(binary, probe, client, server, foreign, fallback):
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with ExitStack() as stack:
        fd = stack.enter_context(tun())
        tcp4 = stack.enter_context(Tcp4((FAR[0], 0), h2["TcpEcho"]))
        tcp6 = stack.enter_context(Tcp6((FAR[1], 0), h2["TcpEcho"]))
        udp4 = stack.enter_context(socketserver.UDPServer((FAR[0], 0), socks["Echo"]))
        udp6 = stack.enter_context(socks["EchoV6"]((FAR[1], 0), socks["Echo"]))
        dns = stack.enter_context(socketserver.UDPServer((FAR[0], 0), h2["DnsReply"]))
        dns.queries = []
        tcp_port, tcp6_port, udp_port, udp6_port, dns_port = (
            stack.enter_context(serving(service)) for service in (tcp4, tcp6, udp4, udp6, dns)
        )
        control, mixed = free_ports(2)
        with relay(probe, server, client, fd) as (port, process):
            gateway = stack.enter_context(socketserver.ThreadingTCPServer((LOOPBACK, 0), routed["Relay"]))
            gateway.upstream, gateway.associations, gateway.forwarded = (LOOPBACK, port), [], []
            hop = stack.enter_context(serving(gateway))
            body = config(mixed, port, client, server, hop=hop, **{
                "remote-dns-resolve": True, "dns": [f"udp://{FAR[0]}:{dns_port}"],
                "congestion-controller": "bbr_meta_v2", "cwnd": 32,
            })
            with daemon(binary, body, control, mixed, env=env):
                status, _, proxy = request(control, "GET", "/proxies/Link")
                assert (status, proxy["type"], proxy["udp"], proxy["dialer-proxy"]) == (200, "Masque", True, "Hop"), proxy
                exchange_tcp(mixed, FAR[0], tcp_port)
                exchange_tcp(mixed, FAR[1], tcp6_port)
                exchange_tcp(mixed, "echo.masque.test", tcp_port)
                assert 1 in dns.queries, dns.queries
                client_udp = socks["start_client"](stack, seconds=5)
                socks["exchange"](client_udp, mixed, target(FAR[0], udp_port), b"\x00" * 1000)
                socks["exchange"](client_udp, mixed, target(FAR[1], udp6_port), b"ipv6")
                socks["exchange"](client_udp, mixed, target("echo.masque.test", udp_port), b"domain",
                                  origin=target(FAR[0], udp_port))
                assert process.stdout.readline().strip() == b"CONNECT-IP"
                assert len(gateway.associations) == 1 and gateway.forwarded, gateway.associations
                process.send_signal(signal.SIGINT)
                process.wait(timeout=5)
                time.sleep(0.1)
                with relay(probe, server, client, fd, port=port) as (_, restarted):
                    exchange_tcp(mixed, FAR[0], tcp_port)
                    assert restarted.stdout.readline().strip() == b"CONNECT-IP"
                    assert len(gateway.associations) == 2, gateway.associations

        for pinned, expected_client, options, status, datagrams, accepted in (
            (foreign, client, {}, 200, True, False),
            (foreign, client, {"skip-cert-verify": True, "network": ""}, 200, True, True),
            (server, foreign, {}, 200, True, False),
            (server, client, {}, 403, True, False),
            (server, client, {}, 202, True, False),
            (server, client, {}, 200, False, False),
            (server, client, {"uri": "https://masque.example.test/{target}"}, 200, True, False),
        ):
            control, mixed = free_ports(2)
            with relay(probe, server, expected_client, fd, status=status, datagrams=datagrams) as (port, process):
                with daemon(binary, config(mixed, port, client, pinned, **options), control, mixed, env=env):
                    exchange_tcp(mixed, FAR[0], tcp_port, accepted=accepted)
                if not datagrams:
                    process.terminate()
                    process.wait(timeout=5)
                    assert not process.stdout.read(), "sent CONNECT without peer datagram support"

        for uri, fields in (
            ("https://masque.example.test/路径?query=1",
             ("masque.example.test", "/%E8%B7%AF%E5%BE%84", "", "query=1")),
            ("https://masque.example.test/%2f/路径?query=1",
             ("masque.example.test", "///%E8%B7%AF%E5%BE%84", "", "query=1")),
            ("https://[fe80::42%25eth0]:443/some/path?query=1",
             ("[fe80::42%eth0]:443", "/some/path", "", "query=1")),
            ("https://user:fixture@masque.example.test/some/path?query=1",
             ("masque.example.test", "/some/path", "", "query=1")),
            ("https://例子.test/some/path?query=1",
             ("xn--fsqu00a.test", "/some/path", "", "query=1")),
            ("https://masque.example.test:65536/some/path?query=1",
             ("masque.example.test:65536", "/some/path", "", "query=1")),
            ("https://masque.example.test/a/../b?query=1",
             ("masque.example.test", "/a/../b", "", "query=1")),
            ("https://masque.example.test/a%2fb?query=%2f",
             ("masque.example.test", "/a%2fb", "/a%2fb", "query=%2f")),
            ("https://masque.example.test?query=路径",
             ("masque.example.test", "/", "", "query=路径")),
        ):
            control, mixed = free_ports(2)
            with relay(probe, server, client, fd, uri_fields=fields) as (port, _):
                with daemon(binary, config(mixed, port, client, server, uri=uri), control, mixed, env=env):
                    exchange_tcp(mixed, FAR[0], tcp_port)

    assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: MASQUE HTTP/3 CONNECT-IP settings, capsules, IPv4/IPv6 TCP and UDP, DNS, "
          "dialer-proxy, reconnect, TLS and URI fields passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default=str(REFERENCE / "bin/mihomo"))
    parser.add_argument("--build", default=str(ROOT / "target/debug/mahoro"))
    parser.add_argument("--front-door")
    parser.add_argument("--curve", choices=("P-256", "P-384"), default="P-256")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-masque-h3-") as directory:
        directory = Path(directory)
        probe = directory / "relay"
        subprocess.run(["go", "build", "-mod=readonly", "-o", probe, CASES.parent / "fixtures/masque-h3-relay.go"],
                       cwd=REFERENCE, check=True, timeout=60)
        client = identity(directory, "client", args.curve)
        server = identity(directory, "relay-not-the-sni", args.curve)
        foreign = identity(directory, "wrong-pin", "P-384" if args.curve == "P-256" else "P-256")
        for binary in (args.original, args.build, args.front_door):
            if binary:
                exercise(str(Path(binary).resolve()), probe, client, server, foreign, directory / "fallback.jsonl")


if __name__ == "__main__":
    main()
