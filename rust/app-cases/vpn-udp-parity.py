#!/usr/bin/env python3
"""Compare OpenVPN IP stacks and private tsnet UDP readers in a disposable Linux network.

Build fixtures/openvpn-outbound-peer.go and fixtures/tailscale/peer.go in the
pinned module. The optional Tailscale fixture needs static local Headscale 0.29.8.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import random
import runpy
import socket
import subprocess
import sys
import tempfile
import time

CASES = Path(__file__).resolve().parent
VPN = runpy.run_path(str(CASES / "openvpn-outbound-parity.py"))
TAIL = runpy.run_path(str(CASES / "tailscale-private-parity.py"))
SOCKS = runpy.run_path(str(CASES / "socks-udp-parity.py"))
IDLE = runpy.run_path(str(CASES / "udp-idle-deadline-parity.py"))


def packet(length, value, delay=0):
    return f"window {length} {value} {delay}".encode()


def client_for(stack, mixed):
    client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    client.connect(("127.0.0.1", mixed))
    client.settimeout(12)
    return client


def exchange(client, header, request, expected):
    client.send(header + request)
    reply = client.recv(65535)
    assert reply == header + expected, (request[:28], len(reply) - len(header), len(expected), reply[:26])


def verify_window(label, ctl, mixed, header, limit, ingress):
    with ExitStack() as stack:
        client = client_for(stack, mixed)
        exchange(client, header, packet(17, 121), bytes([121]) * 17)
        session = SOCKS["connection"](ctl, client)["id"]
        client.settimeout(3)
        # The tsnet peer uses a 1280-byte link without IPv6 fragmentation.
        # OpenVPN reassembles both families and supplies the full datagram.
        sizes = (0, 1, 1249, 1500, 4096, 8191, 8192, 8193, 16383, 16384, 16385,
                 17408, 32767, 47, 0, 71)
        if limit == 1232:
            sizes = (0, 1, 1231, 1232, 1233, 47, 0, 71)
        rng = random.Random(0x65535)
        sizes += tuple(rng.randrange(1233 if limit == 1232 else 32768) for _ in range(16))
        for turn, length in enumerate(sizes, start=1):
            if limit == 1232 and length > limit:
                client.settimeout(0.4)
                SOCKS["no_reply"](client, mixed, header + packet(length, turn))
                client.settimeout(3)
            else:
                exchange(client, header, packet(length, turn), bytes([turn]) * min(length, limit))

        lengths = (0, 1, 1231, 1232, 1233, 41) if limit == 1232 else (
            0, 1, 1252, 1253, 1472, 1473, 1500, 4096, 4097, 8191, 8192, 8193, 16384, 16500, 47,
        )
        lengths += tuple(rng.randrange(1233 if limit == 1232 else 16501) for _ in range(16))
        for length in lengths:
            payload = rng.randbytes(length)
            if limit == 1232 and length > limit:
                client.settimeout(0.4)
                SOCKS["no_reply"](client, mixed, header + payload)
                client.settimeout(3)
            else:
                exchange(client, header, payload, payload[:ingress - len(header)])
        assert SOCKS["connection"](ctl, client)["id"] == session
    print(f"{label}: {len(sizes)} UDP replies and {len(lengths)} uploads passed, including empty "
          "and fragmented datagrams where supported", flush=True)


def verify_deadline(label, ctl, mixed, header):
    with ExitStack() as stack:
        sessions = {}
        for purpose in ("idle", "upload", "download"):
            client = client_for(stack, mixed)
            first = packet(17, 121)
            exchange(client, header, first, bytes([121]) * 17)
            row = SOCKS["connection"](ctl, client)
            sessions[purpose] = IDLE["Association"](
                client, row["id"], client.getpeername(), time.monotonic(), len(first), 17)
        upload, download = sessions["upload"], sessions["download"]
        # Change the read deadline while an answer is already pending.
        delayed, silent = packet(51, 203, 600), packet(0, 0, -1)
        upload.client.send(header + delayed)
        for _ in range(3):
            time.sleep(0.08)
            upload.client.send(header + silent)
        assert upload.client.recv(2048) == header + bytes([203]) * 51
        upload.upload += len(delayed) + 3 * len(silent)
        upload.download += 51
        # A response eight seconds later renews only the download session.
        # A concurrent unanswered upload must renew the other session.
        later = packet(7, 151, 8000)
        download.client.send(header + later)
        download.upload += len(later)
        assert download.client.recv(2048) == header + bytes([151]) * 7
        download.activity = time.monotonic()
        download.download += 7
        upload.client.send(header + silent)
        upload.activity = time.monotonic()
        upload.upload += len(silent)
        for session in sessions.values():
            IDLE["wait_for_totals"](ctl, session)
        expired = IDLE["expiries"](ctl, sessions)
        for session in sessions.values():
            exchange(session.client, header, packet(11, 97), b"a" * 11)
            assert SOCKS["connection"](ctl, session.client)["id"] != session.identifier
        elapsed = ", ".join(f"{key} {value:.2f}s" for key, value in sorted(expired.items()))
        print(f"{label}: pending reply, separate renewals, expiry and reuse passed ({elapsed})", flush=True)


def run_app(args, scope, flavor, binary, route, config, endpoints, limit, env, seed_tcp=None):
    directory = scope / f"{flavor}-{route}"
    directory.mkdir()
    fallback = directory / "fallback.log"
    ctl, mixed = VPN["free_ports"](2)
    config = config | {"mixed-port": mixed}
    with VPN["daemon"](binary, json.dumps(config), ctl, mixed, home=directory,
                       env=env | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
        if seed_tcp is not None:
            def warmup():
                with VPN["socks_tcp"](mixed, endpoints[0][0], seed_tcp) as stream:
                    stream.sendall(b"ready")
                    assert VPN["read"](stream, 5) == b"ready"
            TAIL["wait_until"](warmup, "tailnet registration", timeout=38)
        with ThreadPoolExecutor(max_workers=2 if args.deadline else 1) as pool:
            jobs = []
            for ip, port in endpoints:
                label = f"{flavor} {route} {ip}"
                header = b"\0\0\0" + VPN["target"](ip, port)
                if args.deadline:
                    jobs.append(pool.submit(verify_deadline, label, ctl, mixed, header))
                else:
                    receive = 1232 if seed_tcp and ":" in ip else limit
                    verify_window(label, ctl, mixed, header, receive, args.limit)
            for job in jobs:
                job.result()
    TAIL["assert_no_fallback"](fallback)


def run_tailnet(args, scope, builds):
    with ExitStack() as stack:
        home, url, keyfile, env, _ = stack.enter_context(TAIL["local_headscale"](
            scope, args.headscale, "100.66.77.250", scope / "control.sock"))
        log = stack.enter_context((scope / "peer.log").open("wb"))
        seed = subprocess.Popen(
            [args.tailnet_peer, home / "seed-state", url, "seed", keyfile],
            env=env | {"MAHORO_TAIL_IPV6": "1"}, stdout=subprocess.PIPE, stderr=log, text=True)
        stack.callback(TAIL["stop"], seed)
        node = TAIL["read_text_from"](seed, 45)
        endpoints = [(node[f"ipv{v}"], int(node[k].rsplit(":", 1)[1]))
                     for v, k in ((4, "udp"), (6, "udp6"))]
        for label, binary in builds:
            config = {
                "mode": "rule", "ipv6": True, "log-level": "warning",
                "proxies": [{"name": "Private", "type": "tailscale", "hostname": f"{label}-udp",
                             "control-url": url, "auth-key": keyfile.read_text().strip(),
                             "state-dir": "state", "udp": True, "ip-version": "dual"}],
                "rules": ["MATCH,Private"],
            }
            run_app(args, scope, label, binary, "tailnet", config, endpoints, args.limit, {
                "SSL_CERT_FILE": env["SSL_CERT_FILE"], "TS_RS_EXTRA_CA_PEM": env["SSL_CERT_FILE"],
                "TS_RS_EXPERIMENT": "this_is_unstable_software", "TS_NO_LOGS_NO_SUPPORT": "true"},
                seed_tcp=int(node["tcp"].rsplit(":", 1)[1]))


def run_openvpn(args, scope, builds, transport, mode):
    route = f"{mode}-{transport}"
    folder = scope / route
    folder.mkdir()
    for label, binary in builds:
        with VPN["peer"](args.openvpn_peer, transport, folder) as (_, details):
            config = VPN["make_config"](0, details, transport, None)
            config["proxies"][0].update({"ip-stack": {"mode": mode}, "ping": 0, "ping-restart": 0})
            endpoints = [(row["ip"], row["udp"]) for row in details["targets"]]
            run_app(args, scope, label, binary, route, config, endpoints, 65507, {})


def run(args):
    TAIL["setup_network"]()
    os.umask(0o077)
    os.environ["MAHORO_PACKET_PROBE"] = "1"
    builds = [(label, value.resolve(strict=True)) for label in ("original", "native", "front")
              if (value := getattr(args, label))]
    with tempfile.TemporaryDirectory(prefix="mahoro-vpn-udp-") as temp:
        scope = Path(temp)
        with ThreadPoolExecutor(max_workers=5 if args.deadline else 1) as pool:
            jobs = []
            if args.openvpn_peer:
                for transport in ("tcp", "udp"):
                    for mode in ("mips", "gvisor"):
                        jobs.append(pool.submit(run_openvpn, args, scope, builds, transport, mode))
            if args.tailnet_peer:
                jobs.append(pool.submit(run_tailnet, args, scope, builds))
            for job in jobs:
                job.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("original", "native", "front", "openvpn-peer", "tailnet-peer", "headscale"):
        parser.add_argument(f"--{flag}", type=Path)
    parser.add_argument("--deadline", action="store_true",
                        help="Exercise real 60-second UDP idle deadlines instead of receive windows.")
    parser.add_argument("--limit", type=int, choices=[8192, 16384], default=16384)
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not (args.original or args.native or args.front):
        parser.error("provide at least one executable")
    if not (args.openvpn_peer or args.tailnet_peer):
        parser.error("provide a local fixture")
    if args.tailnet_peer and not args.headscale:
        parser.error("--tailnet-peer requires --headscale")
    if args.in_namespace:
        run(args)
    else:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                        *sys.argv[1:], "--in-namespace"], check=True,
                       env=dict(os.environ, MAHORO_TAIL_PARENT_NET=os.readlink("/proc/self/ns/net")))


if __name__ == "__main__":
    main()
