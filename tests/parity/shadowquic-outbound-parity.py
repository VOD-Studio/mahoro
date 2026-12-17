#!/usr/bin/env python3
"""Exercise ShadowQUIC outbounds against a pinned mihomo listener on loopback."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
import runpy
import socket
import socketserver
import tempfile


CASES = Path(__file__).resolve().parent
carrier = runpy.run_path(str(CASES / "shadowquic-carrier-parity.py"))
daemon, serving, free_ports, socks = (carrier[name] for name in ("daemon", "serving", "free_ports", "socks"))
LOOPBACK, USER, PASSWORD = (carrier[name] for name in ("LOOPBACK", "USER", "PASSWORD"))
request, snapshot = socks["request"], socks["snapshot"]


@contextmanager
def tunnel(port, target):
    with socket.create_connection((LOOPBACK, port), timeout=5) as client:
        client.sendall(b"\x05\x01\x00")
        assert socks["read"](client, 2) == b"\x05\x00"
        client.sendall(b"\x05\x01\x00" + target)
        assert socks["read"](client, 10).startswith(b"\x05\x00")
        yield client


def exchange_tcp(stream, payload):
    stream.sendall(payload)
    assert socks["read"](stream, len(payload)) == payload


def exchange_large_streams(*streams):
    chunks = 160

    def upload(stream, payload):
        for _ in range(chunks):
            stream.sendall(payload)

    def download(stream, payload):
        for _ in range(chunks):
            assert socks["read"](stream, len(payload)) == payload

    with ThreadPoolExecutor(max_workers=2 * len(streams)) as pool:
        transfers = []
        for index, stream in enumerate(streams):
            pattern = bytes([0x41 + index]) * (64 * 1024)
            transfers.append(pool.submit(upload, stream, pattern))
            transfers.append(pool.submit(download, stream, pattern))
        for transfer in transfers:
            transfer.result()


def verify(original, listener, binaries, tcp, udp, alternate, dialer_proxy,
           bbr=None, profile=None, bandwidth=False, receive_windows=False, cubic_reno=False,
           default_congestion=False):
    for version, version_label in (("v1", "1"), ("v2", " RFC_9369 ")):
        for over_stream in (False, True):
            server_ctl, server_mixed, inbound = free_ports(3)
            alpn = ["shadowquic-test"] if over_stream else ["h3"]
            standard_controller = "new_reno" if over_stream else "cubic"
            relay = {
                "mixed-port": server_mixed, "mode": "rule", "log-level": "warning",
                "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
                "listeners": [{"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                               "quic-versions": [version], "alpn": alpn, "max-datagram-frame-size": 1350,
                               "users": [{"username": USER, "password": PASSWORD}],
                               "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}],
            }
            if bbr:
                relay["listeners"][0].update({"congestion-controller": "bbr" if profile and over_stream else bbr,
                                               "cwnd": 8 if over_stream else 0})
                if profile:
                    relay["listeners"][0]["bbr-profile"] = profile
            if bandwidth:
                relay["listeners"][0].update({"ignore-client-bandwidth": True, "up": "2 MBps",
                                               "down": "16 Mbps" if over_stream else "0 Mbps",
                                               "cwnd": 8, "bbr-profile": "conservative"})
            if receive_windows and over_stream:
                relay["listeners"][0].update({"recv-window-conn": 524288, "recv-window": 1048576})
            if cubic_reno:
                relay["listeners"][0].update({"congestion-controller": standard_controller, "cwnd": 8})
            with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-listener-") as directory, ExitStack() as servers:
                listener_log = Path(directory, "fallback.log")
                servers.enter_context(daemon(listener, json.dumps(relay), server_ctl, server_mixed,
                                             env={"RUST_ANYTHING_FALLBACK_LOG": str(listener_log)}))
                assert request(server_ctl, "PUT", "/configs", {"payload": json.dumps(relay)})[0] == 204
                for binary in binaries:
                    existing = {row["id"] for row in snapshot(server_ctl)["connections"] or []}
                    ctl, mixed = free_ports(2)
                    proxy = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": inbound,
                             "username": USER, "password": PASSWORD, "sni": "localhost",
                             "udp-over-stream": over_stream, "keep-alive-interval": 150,
                             "max-datagram-frame-size": 1350, "max-open-streams": 16,
                             "recv-window-conn": 524288, "recv-window": 1048576,
                             "congestion-controller": standard_controller}
                    if version == "v2" or over_stream:
                        proxy.update({"quic-versions": [version_label, version], "alpn": alpn})
                    if bbr:
                        proxy.update({"congestion-controller": "bbr" if profile and not over_stream else bbr,
                                      "cwnd": 8 if over_stream else 0})
                        if profile:
                            proxy["bbr-profile"] = profile
                    if bandwidth:
                        proxy.update({"up": "2 MBps", "down": "16 Mbps", "cwnd": 8,
                                      "bbr-profile": "conservative"})
                    if receive_windows and not over_stream:
                        del proxy["recv-window-conn"], proxy["recv-window"]
                    if cubic_reno:
                        proxy["cwnd"] = 8
                    if default_congestion:
                        del proxy["congestion-controller"]
                    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                              "proxies": [proxy], "rules": ["MATCH,Peer"]}
                    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-") as directory, ExitStack() as proxies:
                        if dialer_proxy:
                            hop_ctl, hop_port = free_ports(2)
                            hop = {"mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
                            proxies.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_port))
                            config["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK,
                                                      "port": hop_port, "udp": True})
                            proxy["dialer-proxy"] = "Hop"
                        log = Path(directory, "fallback.log")
                        with (daemon(binary, json.dumps(config), ctl, mixed,
                                     env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}),
                              ExitStack() as flows):
                            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                            status, _, info = request(ctl, "GET", "/proxies/Peer")
                            assert status == 200 and info["type"] == "ShadowQuic" and info["udp"], info
                            first = flows.enter_context(tunnel(mixed, socks["target"]("localhost", tcp)))
                            exchange_tcp(first, b"first CONNECT")
                            if bbr:
                                for value in (b"a", b"b", b"c"):
                                    exchange_tcp(first, value * (256 * 1024))
                            if bandwidth:
                                exchange_tcp(first, b"a" * (256 * 1024))
                            second = flows.enter_context(tunnel(mixed, socks["target"](LOOPBACK, tcp)))
                            exchange_tcp(second, b"second CONNECT")
                            if receive_windows or cubic_reno or default_congestion:
                                exchange_large_streams(first, second)
                            tcp_rows = [row["metadata"] for row in snapshot(server_ctl)["connections"] or []
                                        if row["id"] not in existing and row["metadata"]["network"] == "tcp"]
                            assert len(tcp_rows) == 2, tcp_rows
                            assert {row["inboundUser"] for row in tcp_rows} == {USER}, tcp_rows
                            assert {row["inboundName"] for row in tcp_rows} == {"Relay"}, tcp_rows
                            assert {row["type"] for row in tcp_rows} == {"ShadowQuic"}, tcp_rows
                            assert len({row["sourcePort"] for row in tcp_rows}) == 1, tcp_rows

                            left = socks["start_client"](flows, seconds=5)
                            right = socks["start_client"](flows, seconds=5)
                            target = socks["target"](LOOPBACK, udp)
                            second_target = socks["target"]("::1", alternate)
                            payload = b"a" * (4096 if over_stream else 900)
                            left_port = socks["exchange"](left, mixed, target, payload)
                            right_port = socks["exchange"](right, mixed, target, b"separate UDP context")
                            assert left_port != right_port
                            assert socks["exchange"](left, mixed, second_target, b"IPv6") > 0
                            assert socks["exchange"](left, mixed, target, b"") == left_port
                            assert socks["exchange"](right, mixed, target, b"still separate") == right_port
                            entry = socks["connection"](ctl, left)
                            assert entry["chains"] == ["Peer"], entry
                            assert request(ctl, "DELETE", "/connections/" + entry["id"])[0] == 204
                            socks["connection"](ctl, left, wanted=False)
                            assert socks["exchange"](right, mixed, target, b"survives closed context") == right_port
                            exchange_tcp(first, b"TCP survives closed context")
                            socks["exchange"](left, mixed, target, b"reopened")
                            assert socks["connection"](ctl, left)["id"] != entry["id"]
                            if dialer_proxy:
                                hops = [row["metadata"] for row in snapshot(hop_ctl)["connections"] or []
                                        if row["metadata"]["network"] == "udp"]
                                assert len(hops) == 1 and hops[0]["destinationPort"] == str(inbound), hops
                        assert not log.exists() or not log.read_bytes(), log
                    route = " via SOCKS5" if dialer_proxy else ""
                    congestion = f" {bbr}" if bbr else ""
                    if profile:
                        congestion += f" {profile}"
                    if bandwidth:
                        congestion = " fixed bandwidth" if over_stream else " automatic bandwidth"
                    if receive_windows:
                        congestion = " fixed receive windows" if over_stream else " default receive windows"
                    if cubic_reno:
                        congestion = f" {standard_controller}"
                    if default_congestion:
                        congestion = " default congestion controller"
                    print(f"{binary} -> {listener}: {version}{congestion} TCP and UDP over {'stream' if over_stream else 'DATAGRAM'}{route} passed",
                          flush=True)
                assert not listener_log.exists() or not listener_log.read_bytes(), listener_log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--inbound", action="store_true", help="exercise each binary as the listener")
    parser.add_argument("--dialer-proxy", action="store_true", help="send QUIC through a SOCKS5 UDP relay")
    congestion = parser.add_mutually_exclusive_group()
    congestion.add_argument("--bbr-meta-v1", action="store_true", help="exercise BBR Meta v1 with default and explicit cwnd")
    congestion.add_argument("--bbr-meta-v2", nargs="?", const="all", choices=("all", "conservative", "standard", "aggressive"),
                            help="exercise one or all BBR Meta v2 profiles")
    congestion.add_argument("--brutal-bandwidth", action="store_true", help="negotiate fixed and automatic bandwidth")
    congestion.add_argument("--receive-windows", action="store_true", help="transfer 20 MiB across two concurrent streams")
    congestion.add_argument("--cubic-reno", action="store_true", help="test explicit CUBIC and NewReno in both directions")
    congestion.add_argument("--default-congestion", action="store_true", help="test the default sender on two concurrent long streams")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    binaries = [str(Path(path).resolve()) for path in (args.original, args.build, args.front_door) if path]
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), carrier["http"]["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), socks["Echo"])))
        alternate = stack.enter_context(serving(socks["EchoV6"](("::1", 0), socks["Echo"])))
        listeners = binaries if args.inbound else [original]
        controller = "bbr_meta_v1" if args.bbr_meta_v1 else "bbr_meta_v2" if args.bbr_meta_v2 else None
        profiles = ("conservative", "standard", "aggressive") if args.bbr_meta_v2 == "all" else (args.bbr_meta_v2,)
        for profile in profiles:
            for listener in listeners:
                verify(original, listener, binaries, tcp, udp, alternate, args.dialer_proxy,
                       controller, profile, args.brutal_bandwidth, args.receive_windows, args.cubic_reno,
                       args.default_congestion)


if __name__ == "__main__":
    main()
