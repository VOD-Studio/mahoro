#!/usr/bin/env python3
"""Compare ShadowQUIC listener statistics, fallback routing and reload with pinned mihomo."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack, suppress
import json
from pathlib import Path
import runpy
import select
import socket
import socketserver
import ssl
import subprocess
import tempfile
import time


carrier = runpy.run_path(str(Path(__file__).resolve().with_name("shadowquic-carrier-parity.py")))
outbound = runpy.run_path(str(Path(__file__).resolve().with_name("shadowquic-outbound-parity.py")))
daemon, free_ports, serving = (carrier[name] for name in ("daemon", "free_ports", "serving"))
LOOPBACK, USER, PASSWORD = (carrier[name] for name in ("LOOPBACK", "USER", "PASSWORD"))
request, snapshot = (carrier["socks"][name] for name in ("request", "snapshot"))


@contextmanager
def cover_listener(probe, version, certificate, *options, long_idle=False):
    mode = "cover-idle-listener" if long_idle else "cover-listener"
    with subprocess.Popen([probe, mode, version, certificate, *options],
                          stdout=subprocess.PIPE, text=True) as process:
        try:
            assert select.select([process.stdout], [], [], 5)[0], "cover listener is not ready"
            yield int(process.stdout.readline())
        finally:
            process.terminate()
            process.wait(timeout=5)


def verify(probe, binary, original, version, target):
    with tempfile.TemporaryDirectory(prefix="shadowquic-inbound-") as directory, ExitStack() as stack:
        certificate = str(Path(directory, "cover.der"))
        cover = stack.enter_context(cover_listener(probe, version, certificate))
        hop_ctl, hop_port = free_ports(2)
        hop = {"mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
        stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_port))
        ctl, mixed, inbound = free_ports(3)
        peer = f"{LOOPBACK}:{inbound}"
        options = {"addr": f"cover.test:{cover}", "sni": "localhost", "rate-limit": 8_000_000}
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "max-idle-time": 12_000, "recv-window-conn": 524288, "recv-window": 1048576,
                    "disable-mtu-discovery": True, "jls-upstream": options}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                  "hosts": {"cover.test": LOOPBACK}, "listeners": [listener],
                  "proxies": [{"name": "Hop", "type": "socks5", "server": LOOPBACK, "port": hop_port, "udp": True}],
                  "rules": [f"IN-USER,{USER},DIRECT", "DOMAIN,cover.test,Hop", "MATCH,REJECT"]}
        log = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
        command = [probe, "client", version, peer, str(target)]
        cover_command = [probe, "cover-client", version, peer, certificate]
        stats_command = [probe, "stats", version, peer, str(target), PASSWORD]
        deadline = time.monotonic() + 6
        while True:
            stats = subprocess.run(stats_command, capture_output=True, text=True, timeout=6)
            if stats.returncode == 0:
                print(stats.stdout, end="", flush=True)
                break
            if time.monotonic() >= deadline:
                print(stats.stdout + stats.stderr, end="", flush=True)
                stats.check_returncode()
            time.sleep(0.025)
        subprocess.run(cover_command, check=True, timeout=6)
        upstream = [row for row in snapshot(ctl)["connections"] or []
                    if row["metadata"]["destinationPort"] == str(cover)]
        assert len(upstream) == 1, upstream
        assert upstream[0]["chains"] == ["Hop"], upstream
        assert upstream[0]["metadata"]["type"] == "Inner", upstream

        # The configured upstream proxy also applies when normal rules reject the cover.
        options["proxy"] = "Hop"
        config["rules"].remove("DOMAIN,cover.test,Hop")
        listener["users"][0]["password"] = "replacement"
        result = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
        assert result[0] == 204, result
        subprocess.run([*command, "replacement"], check=True, timeout=6)
        subprocess.run([*cover_command, PASSWORD], check=True, timeout=6)
        subprocess.run(cover_command, check=True, timeout=6)
        upstream = [row for row in snapshot(hop_ctl)["connections"] or []
                    if row["metadata"]["destinationPort"] == str(cover)]
        assert upstream, snapshot(hop_ctl)
        assert not log.exists() or not log.read_bytes(), log
    print(f"{binary}: {version} stats, ordinary QUIC, rule-based and explicit upstream, stale credential and reload passed",
          flush=True)


def verify_brutal(probe, binary, version, target):
    for name, options, rx, tx in (
        ("default", {}, 0, 0),
        ("fixed", {"ignore-client-bandwidth": True, "down": "8 Mbps"}, 1_000_000, 0),
        ("capped", {"ignore-client-bandwidth": True, "down": "8 Mbps", "up": "512 KBps"},
         1_000_000, 512_000),
        ("up only", {"up": "128 KBps"}, 0, 128_000),
        ("down only", {"down": "8 Mbps"}, 1_000_000, 0),
        ("up and down", {"up": "512 KBps", "down": "8 Mbps"}, 1_000_000, 512_000),
        ("automatic", {"ignore-client-bandwidth": True}, 0, 0),
        ("automatic with up", {"ignore-client-bandwidth": True, "up": "512 KBps"}, 0, 512_000),
    ):
        ctl, mixed, port = free_ports(3)
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": port,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "disable-mtu-discovery": True, "cwnd": 8, "bbr-profile": "conservative",
                    "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}, **options}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"]}
        with tempfile.TemporaryDirectory(prefix="shadowquic-brutal-") as directory:
            log = Path(directory, "fallback.log")
            with daemon(binary, json.dumps(config), ctl, mixed,
                        env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
                subprocess.run([probe, "brutal-inbound", version, f"{LOOPBACK}:{port}",
                                str(target), str(rx), str(tx),
                                str(options.get("ignore-client-bandwidth", False)).lower()], check=True, timeout=6)
                assert not log.exists() or not log.read_bytes(), log
        print(f"{binary}: {version} {name} Brutal negotiation passed", flush=True)


def verify_brutal_outbound(probe, binary, original, version, via_socks, timeout_only):
    cases = (
        # name, up, down, wire request, peer rx, reply, expected upload rate, connections
        ("local cap and reconnect", "250 KBps", "2 Mbps", 250_000, 600_000, "fixed", 250_000, 2),
        ("lower peer cap", "1 MBps", "", 0, 200_000, "fixed", 200_000, 1),
        ("unspecified peer cap", "250 KBps", "", 0, 0, "fixed", 250_000, 1),
        ("download only", "", "2 Mbps", 250_000, 128_000, "fixed", 0, 1),
        ("automatic", "128 KBps", "2 Mbps", 250_000, 128_000, "auto", 0, 1),
        ("rejected", "128 KBps", "", 0, 0, "rejected", 0, 1),
        ("unknown version", "128 KBps", "", 0, 128_000, "bad-version", 0, 1),
        ("truncated response", "128 KBps", "", 0, 128_000, "short", 0, 1),
        ("oversized response", "128 KBps", "", 0, 128_000, "oversized", 0, 1),
        ("disabled", "0 Mbps", "invalid", 0, 0, "disabled", 0, 1),
    )
    if timeout_only:
        cases = (("timeout", "128 KBps", "", 0, 128_000, "stall", 0, 1),)
    payload = b"B" * (128 * 1024)
    for name, up, down, expected, advertised, reply, fixed, count in cases:
        args = [probe, "brutal-peer", version, str(expected), str(advertised), reply, str(count)]
        with subprocess.Popen(args, stdout=subprocess.PIPE, bufsize=0) as peer:
            def event(seconds=5):
                assert select.select([peer.stdout], [], [], seconds)[0], (binary, name, "no peer event")
                message = peer.stdout.readline().strip()
                assert message, (binary, name, "peer exited", peer.poll())
                return message

            try:
                port = int(event())
                ctl, mixed = free_ports(2)
                proxy = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": port,
                         "username": USER, "password": PASSWORD, "quic-versions": [version],
                         "up": up, "down": down, "bbr-profile": "conservative", "cwnd": 8,
                         "zero-rtt": count > 1}
                config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                          "proxies": [proxy], "rules": ["MATCH,Peer"]}
                with tempfile.TemporaryDirectory(prefix="shadowquic-brutal-outbound-") as directory, ExitStack() as stack:
                    if via_socks:
                        hop_ctl, hop_port = free_ports(2)
                        hop = {"mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
                        stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_port))
                        config["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK,
                                                  "port": hop_port, "udp": True})
                        proxy["dialer-proxy"] = "Hop"
                    log = Path(directory, "fallback.log")
                    stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                               env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
                    target = carrier["socks"]["target"](LOOPBACK, 8080)
                    read = carrier["socks"]["read"]
                    for _ in range(count):
                        with outbound["tunnel"](mixed, target) as stream:
                            outbound["exchange_tcp"](stream, b"warmup")
                            assert event() == b"ready", name
                            time.sleep(0.05)  # Let the negotiated controller take over before timing the upload.
                            started = time.monotonic()
                            stream.sendall(payload)
                            assert read(stream, 1) == b"+", name
                            elapsed = time.monotonic() - started
                            if fixed:
                                assert elapsed >= (len(payload) - 14_000) / fixed * 0.65, (name, elapsed, fixed)
                            else:
                                assert elapsed < 0.55, (name, elapsed)
                            if timeout_only:
                                assert event(13) == b"expired", name
                                assert time.monotonic() - started >= 8.0, name
                                outbound["exchange_tcp"](stream, b"after")
                        assert event() == b"closed", name
                        time.sleep(0.05)  # Let CONNECTION_CLOSE reach the pool before redialing.
                    assert peer.wait(timeout=5) == 0, name
                    assert not log.exists() or not log.read_bytes(), log
            finally:
                if peer.poll() is None:
                    peer.terminate()
                    peer.wait(timeout=5)
        route = " via SOCKS5" if via_socks else ""
        print(f"{binary}: {version} outbound Brutal {name}{route} passed", flush=True)


def verify_key_updates(probe, binary, binaries, version, target):
    original = binaries[0]
    ctl, mixed, listener_port = free_ports(3)
    listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": listener_port,
                "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}
    server = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
              "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"]}
    with tempfile.TemporaryDirectory(prefix="shadowquic-key-update-") as directory:
        server_log = Path(directory, "server-fallback.log")
        with daemon(binary, json.dumps(server), ctl, mixed,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(server_log)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(server)})[0] == 204
            for suite in ("aes128", "aes256", "chacha20"):
                command = [probe, "key-update-client", version, f"{LOOPBACK}:{listener_port}", str(target), suite]
                if binary != original:
                    command.append("standard")
                subprocess.run(command, check=True, timeout=6)
                print(f"{binary}: {version} {suite} forced key updates passed", flush=True)
            for index, client in enumerate(binaries[1:] if binary == original else [original]):
                client_ctl, client_port = free_ports(2)
                proxy = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": listener_port,
                         "username": USER, "password": PASSWORD, "sni": "localhost", "quic-versions": [version]}
                outbound_config = {"mixed-port": client_port, "mode": "rule", "log-level": "warning",
                                   "rules": ["MATCH,Peer"], "proxies": [proxy]}
                client_log = Path(directory, f"client-{index}-fallback.log")
                with daemon(client, json.dumps(outbound_config), client_ctl, client_port,
                            env={"RUST_ANYTHING_FALLBACK_LOG": str(client_log)}):
                    assert request(client_ctl, "PUT", "/configs", {"payload": json.dumps(outbound_config)})[0] == 204
                    with outbound["tunnel"](client_port, carrier["socks"]["target"](LOOPBACK, target)) as stream:
                        for value in (b"a", b"b"):
                            outbound["exchange_tcp"](stream, value * (384 * 1024))
                    assert not client_log.exists() or not client_log.read_bytes(), client_log
                print(f"{client} -> {binary}: {version} 768 KiB echoed across key updates", flush=True)
            assert not server_log.exists() or not server_log.read_bytes(), server_log


def verify_fragmented_initials(probe, binary, version, target):
    cases = [(sequence, authentication)
             for sequence in ((0, 1, 2), (1, 0, 1, 2))
             for authentication in ("authenticated", "ordinary", "wrong password")]
    cases.append(((0, *(1,) * 131, 2), "ordinary"))
    for sequence, authentication in cases:
        with tempfile.TemporaryDirectory(prefix="shadowquic-initials-") as directory, ExitStack() as stack:
            certificate = str(Path(directory, "cover.der"))
            cover_port = stack.enter_context(cover_listener(probe, version, certificate))
            cover = (LOOPBACK, cover_port)
            upstream = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            upstream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            upstream.bind((LOOPBACK, 0))
            relay = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            relay.bind((LOOPBACK, 0))
            ctl, mixed, port = free_ports(3)
            peer = (LOOPBACK, port)
            listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": port,
                        "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                        "jls-upstream": {"addr": f"{LOOPBACK}:{upstream.getsockname()[1]}", "sni": "localhost"}}
            config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                      "rules": [f"IN-USER,{USER},DIRECT", f"DST-PORT,{upstream.getsockname()[1]},DIRECT",
                                "MATCH,REJECT"]}
            log = Path(directory, "fallback.log")
            stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                       env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
            via = f"{LOOPBACK}:{relay.getsockname()[1]}"
            if authentication == "authenticated":
                command = [probe, "fragmented-client", version, via, str(target), PASSWORD]
            else:
                command = [probe, "fragmented-cover-client", version, via, certificate]
                if authentication == "wrong password":
                    command.append("wrong-password")
            with subprocess.Popen(command) as client:
                try:
                    check_fragmented_initials(relay, upstream, peer, cover, client, sequence,
                                              forwards=authentication != "authenticated")
                finally:
                    if client.poll() is None:
                        client.terminate()
                        client.wait(timeout=2)
            assert not log.exists() or not log.read_bytes(), log
        case = {3: "ordered", 4: "reordered and duplicated"}.get(len(sequence), "replay queue saturation")
        print(f"{binary}: {version} {case} Initials, {authentication} passed", flush=True)


def check_fragmented_initials(relay, upstream, peer, cover, process, sequence, forwards):
    relay.settimeout(2)
    initial = [relay.recvfrom(65535) for _ in range(3)]
    client = initial[0][1]
    assert all(address == client and packet[0] & 0x80 and len(packet) >= 1200
               for packet, address in initial), initial
    wire = [initial[index][0] for index in sequence]
    for packet in wire[:-1]:
        relay.sendto(packet, peer)
        if len(wire) > 4:
            time.sleep(0.0005)
    ready, _, _ = select.select([relay, upstream], [], [], 0.08)
    assert not ready, "listener sent a packet or opened a fallback before the last ClientHello fragment"
    relay.sendto(wire[-1], peer)

    replay = []
    upstream_peer = None
    deadline = time.monotonic() + 5
    while process.poll() is None and time.monotonic() < deadline:
        ready, _, _ = select.select([relay, upstream], [], [], 0.05)
        for incoming in ready:
            data, address = incoming.recvfrom(65535)
            if incoming == relay:
                assert address in (client, peer), address
                relay.sendto(data, peer if address == client else client)
            elif address == cover:
                assert upstream_peer is not None
                upstream.sendto(data, upstream_peer)
            else:
                assert forwards, "authenticated ClientHello reached the cover upstream"
                if len(replay) < len(wire):
                    replay.append(data)
                upstream_peer = address
                upstream.sendto(data, cover)
    assert process.poll() == 0, "fragmented ClientHello round trip failed"
    if len(wire) > 4:
        # The upstream's live UDP queue may shed part of the burst. Timing determines how much
        # is admitted. Verify the original prefix and the completed handshake after saturation.
        assert replay[:2] == wire[:2], "replay did not start with the original Initials"
    else:
        assert replay == (wire if forwards else []), "forwarding changed the original datagrams"


def verify_version_probe(probe, binary, client_binary, version, tcp, udp, behavior, hop_binary=None):
    other = "v2" if version == "v1" else "v1"
    with tempfile.TemporaryDirectory(prefix="shadowquic-version-probe-") as directory, ExitStack() as stack:
        certificate = str(Path(directory, "cover.der"))
        cover = stack.enter_context(cover_listener(
            probe, other if behavior == "ordinary upstream" else version, certificate))
        ctl, mixed, inbound = free_ports(3)
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "jls-upstream": {"addr": f"{LOOPBACK}:{cover}", "sni": "localhost"}}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "rules": [f"IN-USER,{USER},DIRECT", f"DST-PORT,{cover},DIRECT", "MATCH,REJECT"]}
        log = Path(directory, "listener-fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
        if behavior == "ordinary upstream":
            subprocess.run([probe, "cover-client", other, f"{LOOPBACK}:{inbound}", certificate],
                           check=True, timeout=6)
        else:
            client_ctl, client_mixed = free_ports(2)
            versions = [version, other] if behavior == "configured preference" else [other, version]
            repeated = " RFC_9369 " if versions[0] == "v2" else " RFC_9000 "
            proxy = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": inbound,
                     "username": USER, "password": PASSWORD, "sni": "localhost",
                     "quic-versions": [*versions, repeated], "udp-over-stream": version == "v2"}
            client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
                      "rules": ["MATCH,Peer"], "proxies": [proxy]}
            if hop_binary:
                hop_ctl, hop_port = free_ports(2)
                hop = {"mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
                stack.enter_context(daemon(hop_binary, json.dumps(hop), hop_ctl, hop_port))
                assert request(hop_ctl, "PUT", "/configs", {"payload": json.dumps(hop)})[0] == 204
                client["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK,
                                          "port": hop_port, "udp": True})
                proxy["dialer-proxy"] = "Hop"
            client_log = Path(directory, "client-fallback.log")
            stack.enter_context(daemon(client_binary, json.dumps(client), client_ctl, client_mixed,
                                       env={"RUST_ANYTHING_FALLBACK_LOG": str(client_log)}))
            assert request(client_ctl, "PUT", "/configs", {"payload": json.dumps(client)})[0] == 204
            socks = carrier["socks"]
            address = socks["target"](LOOPBACK, tcp)
            with outbound["tunnel"](client_mixed, address) as stream:
                outbound["exchange_tcp"](stream, b"JLS after upstream version negotiation")
                datagrams = socks["start_client"](stack, seconds=5)
                udp_address = socks["target"](LOOPBACK, udp)
                assert socks["exchange"](datagrams, client_mixed, udp_address, b"UDP through selected QUIC")
                connections = snapshot(ctl)["connections"] or []
                assert any(row["metadata"]["inboundUser"] == USER for row in connections), connections
                if hop_binary:
                    hops = [row["metadata"] for row in snapshot(hop_ctl)["connections"] or []
                            if row["metadata"]["network"] == "udp"]
                    assert len(hops) == 1 and hops[0]["destinationPort"] == str(inbound), hops
            assert not client_log.exists() or not client_log.read_bytes(), client_log
        connections = snapshot(ctl)["connections"] or []
        probed = any(row["metadata"]["destinationPort"] == str(cover) and
                     row["metadata"]["type"] == "Inner" for row in connections)
        assert probed == (behavior != "configured preference"), connections
        assert not log.exists() or not log.read_bytes(), log
    route = " via SOCKS5" if hop_binary else ""
    print(f"{client_binary} -> {binary}: {version} listener, {behavior}{route} passed", flush=True)


def verify_path_migration(probe, binary, original, version, via_socks):
    with tempfile.TemporaryDirectory(prefix="shadowquic-migration-") as directory, ExitStack() as stack:
        certificate = str(Path(directory, "cover.der"))
        cover = stack.enter_context(cover_listener(probe, version, certificate))
        upstream = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        upstream.bind((LOOPBACK, 0))
        upstream_port = upstream.getsockname()[1]
        ctl, mixed, inbound = free_ports(3)
        options = {"addr": f"{LOOPBACK}:{upstream_port}", "sni": "localhost"}
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "jls-upstream": options}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "rules": [f"DST-PORT,{upstream_port},DIRECT", "MATCH,REJECT"]}
        if via_socks:
            hop_ctl, hop_port = free_ports(2)
            hop = {"mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
            stack.enter_context(daemon(original, json.dumps(hop), hop_ctl, hop_port))
            options["proxy"] = "Hop"
            config["rules"] = ["MATCH,REJECT"]
            config["proxies"] = [{"name": "Hop", "type": "socks5", "server": LOOPBACK,
                                  "port": hop_port, "udp": True}]
        log = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))

        # Preserve a distinct socket towards the cover server for each upstream source address.
        paths, clients, replied = {}, {}, set()
        command = [probe, "migrate-cover-client", version, f"{LOOPBACK}:{inbound}", certificate]
        with subprocess.Popen(command) as process:
            try:
                deadline = time.monotonic() + 6
                while process.poll() is None and time.monotonic() < deadline:
                    for sock in select.select([upstream, *clients], [], [], 0.05)[0]:
                        payload, address = sock.recvfrom(65535)
                        if sock is upstream:
                            if address not in paths:
                                relay = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                                relay.connect((LOOPBACK, cover))
                                paths[address] = relay
                                clients[relay] = address
                            paths[address].send(payload)
                        else:
                            client = clients[sock]
                            upstream.sendto(payload, client)
                            replied.add(client)
                assert process.wait(timeout=0.1) == 0, command
            finally:
                if process.poll() is None:
                    process.kill()
        assert set(paths) == replied and len(paths) == 3, (list(paths), replied)
        connections = [row for row in snapshot(ctl)["connections"] or []
                       if row["metadata"]["destinationPort"] == str(upstream_port)]
        assert len(connections) == 3, connections
        assert all(row["chains"] == (["Hop"] if via_socks else ["DIRECT"]) for row in connections), connections
        assert not log.exists() or not log.read_bytes(), log
    route = "SOCKS5 UDP" if via_socks else "direct UDP"
    print(f"{binary}: {version} same stream across two UDP port changes via {route} passed", flush=True)


def verify_upstream_idle(probe, binary, version):
    with tempfile.TemporaryDirectory(prefix="shadowquic-idle-") as directory, ExitStack() as stack:
        certificate = str(Path(directory, "cover.der"))
        cover = stack.enter_context(cover_listener(probe, version, certificate, long_idle=True))
        upstream = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        upstream.bind((LOOPBACK, 0))
        port = upstream.getsockname()[1]
        cover_route = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        cover_route.connect((LOOPBACK, cover))
        ctl, mixed, inbound = free_ports(3)
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "jls-upstream": {"addr": f"{LOOPBACK}:{port}", "sni": "localhost"}}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "rules": [f"DST-PORT,{port},DIRECT", "MATCH,REJECT"]}
        log = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204

        def associations():
            return [row for row in snapshot(ctl)["connections"] or []
                    if row["metadata"]["type"] == "Inner"
                    and row["metadata"]["destinationPort"] == str(port)]

        command = [probe, "cover-idle-client", version, f"{LOOPBACK}:{inbound}", certificate]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as client:
            source = first_packet = last_packet = last_reply = None

            def pump(timeout):
                nonlocal source, first_packet, last_packet, last_reply
                ready, _, _ = select.select([upstream, cover_route, client.stdout], [], [], timeout)
                if upstream in ready:
                    data, source = upstream.recvfrom(65535)
                    last_packet = time.monotonic()
                    if first_packet is None:
                        first_packet = last_packet
                    # The cover server sees one path even if the tunnel reopens its UDP socket.
                    cover_route.send(data)
                if cover_route in ready:
                    data = cover_route.recv(65535)
                    assert source is not None
                    upstream.sendto(data, source)
                    last_reply = last_packet = time.monotonic()
                return client.stdout.readline().strip() if client.stdout in ready else None

            def wait_for(event):
                deadline = time.monotonic() + 6
                while time.monotonic() < deadline:
                    seen = pump(0.1)
                    if seen is not None:
                        assert seen == event, (binary, version, event, seen)
                        return
                raise AssertionError((binary, version, "client event timed out", event))

            try:
                wait_for("ready")
                assert first_packet is not None and last_reply is not None
                initial, = associations()
                assert initial["chains"] == ["DIRECT"] and initial["download"] > 0, initial
                identifier = initial["id"]
                expired = False
                deadline = time.monotonic() + 69
                while time.monotonic() < deadline:
                    assert pump(0.1) is None, (binary, version, "client exited while idle")
                    idle = time.monotonic() - last_packet
                    if idle >= 58:
                        expired = all(row["id"] != identifier for row in associations())
                        if expired or idle >= 63:
                            break
                assert 59.5 <= idle <= 64, (binary, version, "idle observation", idle)
                reply_time = last_reply - first_packet

                client.stdin.write("resume\n")
                client.stdin.flush()
                wait_for("resumed")
                assert client.wait(timeout=3) == 0, command
                resumed, = associations()
                assert (resumed["id"] != identifier) == expired, (initial, resumed)
                assert resumed["download"] > 0, resumed
                assert not log.exists() or not log.read_bytes(), log
            finally:
                if client.poll() is None:
                    client.kill()

    state = "expired" if expired else "still active"
    print(f"{binary}: {version} Inner UDP {state} after {idle:.2f}s idle, "
          f"last reply {reply_time:.3f}s after start, same QUIC stream echoed after idle", flush=True)
    return expired


def verify_native_migration(probe, binary, version, target, marker, controller):
    ctl, mixed, inbound = free_ports(3)
    listener = {"name": "Migrating", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}
    if controller:
        listener["congestion-controller"] = controller
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
              "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"]}
    command = [probe, "migrate-jls-client", version, f"{LOOPBACK}:{inbound}", str(target), str(marker)]
    with tempfile.TemporaryDirectory(prefix="shadowquic-native-migration-") as directory, ExitStack() as stack:
        log = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
        process = stack.enter_context(subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
        try:
            original_stream = None
            ports = set()
            for host in (LOOPBACK, "127.0.0.2", "127.0.0.2"):
                assert select.select([process.stdout], [], [], 5)[0], "authenticated stream did not migrate"
                prefix, address = process.stdout.readline().strip().split()
                ip, port = address.rsplit(":", 1)
                assert prefix == "path" and ip == host and port not in ports, address
                ports.add(port)
                rows = snapshot(ctl)["connections"] or []
                streams = {row["metadata"]["destinationPort"]: row for row in rows
                           if row["metadata"].get("inboundName") == "Migrating"}
                main, opened_here = streams[str(target)], streams[str(marker)]
                original_stream = original_stream or main["id"]
                assert main["id"] == original_stream, streams
                metadata = opened_here["metadata"]
                assert (metadata["sourceIP"], metadata["sourcePort"], metadata["inboundUser"]) == (ip, port, USER), metadata
                process.stdin.write("continue\n")
                process.stdin.flush()
            assert process.wait(timeout=5) == 0, command
        finally:
            if process.poll() is None:
                process.kill()
        assert not log.exists() or not log.read_bytes(), log
    print(f"{binary}: {version} {controller or 'default'} native JLS stream across address and port changes passed",
          flush=True)


def verify_dual_listener(probe, binary, target):
    ctl, mixed, inbound = free_ports(3)
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
              "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"],
              "listeners": [{"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                             "quic-versions": ["v2", "v1", "RFC_9369"],
                             "users": [{"username": USER, "password": PASSWORD}],
                             "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}]}
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-dual-") as directory:
        log = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            for version in ("v1", "v2"):
                subprocess.run([probe, "stats", version, f"{LOOPBACK}:{inbound}", str(target), PASSWORD],
                               check=True, timeout=6)
        assert not log.exists() or not log.read_bytes(), log
    print(f"{binary}: v1 and v2 accepted by the same listening endpoint", flush=True)


def verify_early_data(probe, binary, version, target, scenario, *, zero_rtt):
    ctl, mixed, inbound = free_ports(3)
    versions = ["v1", "v2"] if scenario == "cross-version" else [version]
    listener = {"name": "Early", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                "quic-versions": versions,
                "users": [{"username": USER, "password": PASSWORD}],
                "jls-upstream": {"addr": f"{LOOPBACK}:1", "sni": "localhost"}}
    if zero_rtt is not None:
        listener["zero-rtt"] = zero_rtt
    config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
              "rules": [f"IN-USER,{USER},DIRECT", "MATCH,REJECT"], "listeners": [listener]}
    peer = f"{LOOPBACK}:{inbound}"
    command = [probe, "early-client", version, peer, str(target)]
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-early-") as directory:
        log = Path(directory, "fallback.log")
        with daemon(binary, json.dumps(config), ctl, mixed, env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
            # Controller readiness can precede routing. The standalone client probe
            # has its own ticket cache, leaving the resumed connection under test cold.
            deadline = time.monotonic() + 5
            while True:
                ready = subprocess.run([probe, "client", version, peer, str(target), PASSWORD],
                                       capture_output=True, text=True, timeout=5)
                if ready.returncode == 0:
                    break
                assert time.monotonic() < deadline, ready.stderr
                time.sleep(0.025)

            if scenario == "reload":
                with subprocess.Popen([*command, scenario], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      text=True) as process:
                    try:
                        assert select.select([process.stdout], [], [], 5)[0], "ticket was not received"
                        assert process.stdout.readline().strip() == "ticket ready"
                        if zero_rtt is None:
                            listener["zero-rtt"] = False
                        else:
                            listener["max-idle-time"] = 15000
                        result = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
                        assert result[0] == 204, result
                        process.communicate(input="continue\n", timeout=6)
                        assert process.returncode == 0
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=5)
                if zero_rtt is None:
                    subprocess.run([*command, "disabled"], check=True, timeout=6)
                    del listener["zero-rtt"]
                    result = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
                    assert result[0] == 204, result
                    subprocess.run([*command, "resume"], check=True, timeout=6)
            else:
                subprocess.run([*command, scenario], check=True, timeout=6)
        assert not log.exists() or not log.read_bytes(), log
    option = "omitted" if zero_rtt is None else str(zero_rtt).lower()
    print(f"{binary}: {version} 0-RTT {scenario} (zero-rtt {option}) passed", flush=True)


def verify_early_outbound(probe, binary, version, scenario, hop_binary=None):
    command = [probe, "early-listener", version, scenario]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as server:
        try:
            assert select.select([server.stdout], [], [], 5)[0], "early listener not ready"
            port = int(server.stdout.readline())
            ctl, mixed = free_ports(2)
            proxy = {"name": "Early", "type": "shadowquic", "server": LOOPBACK, "port": port,
                     "quic-versions": [version], "zero-rtt": True, "sni": "localhost",
                     "udp-over-stream": scenario == "udp-stream",
                     "username": USER, "password": PASSWORD}
            config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                      "proxies": [proxy], "rules": ["MATCH,Early"]}
            target = carrier["socks"]["target"](LOOPBACK, 8080)
            with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-early-client-") as directory, ExitStack() as stack:
                log = Path(directory, "fallback.log")
                if hop_binary:
                    hop_ctl, hop_port = free_ports(2)
                    hop = {"mixed-port": hop_port, "mode": "direct", "log-level": "warning"}
                    stack.enter_context(daemon(hop_binary, json.dumps(hop), hop_ctl, hop_port))
                    assert request(hop_ctl, "PUT", "/configs", {"payload": json.dumps(hop)})[0] == 204
                    config["proxies"].append({"name": "Hop", "type": "socks5", "server": LOOPBACK,
                                              "port": hop_port, "udp": True})
                    proxy["dialer-proxy"] = "Hop"
                with daemon(binary, json.dumps(config), ctl, mixed,
                            env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
                    assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
                    with outbound["tunnel"](mixed, target) as stream:
                        outbound["exchange_tcp"](stream, carrier["MESSAGE"])
                    assert select.select([server.stdout], [], [], 5)[0], "initial session did not complete"
                    assert server.stdout.readline().strip() == "initial session complete"
                    # Allow the loopback CONNECTION_CLOSE to reach the pooled client.
                    time.sleep(0.05)
                    if scenario == "reload":
                        with outbound["tunnel"](mixed, target) as stream:
                            # The replacement must only carry the next request.
                            stream.sendall(b"rejected early bytes")
                            assert stream.recv(len(carrier["MESSAGE"])) == b""
                    if scenario.startswith("udp-"):
                        socks = carrier["socks"]
                        client = socks["start_client"](stack, seconds=5)
                        assert socks["exchange"](client, mixed, target, carrier["MESSAGE"]) == 8080
                    else:
                        with outbound["tunnel"](mixed, target) as stream:
                            outbound["exchange_tcp"](stream, carrier["MESSAGE"])
                    assert server.wait(timeout=6) == 0
                assert not log.exists() or not log.read_bytes(), log
        finally:
            if server.poll() is None:
                server.terminate()
                server.wait(timeout=5)
    route = " via SOCKS5" if hop_binary else ""
    print(f"{binary}: {version} outbound 0-RTT {scenario}{route} passed", flush=True)


def verify_unverified_ticket(probe, binary, version):
    with tempfile.TemporaryDirectory(prefix="mahoro-shadowquic-cover-ticket-") as directory:
        certificate = Path(directory, "cover.der")
        command = [probe, "cover-listener", version, certificate, "no-proxy-traffic"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as server:
            try:
                assert select.select([server.stdout], [], [], 5)[0], "cover listener not ready"
                port = int(server.stdout.readline())
                ctl, mixed = free_ports(2)
                proxy = {"name": "Early", "type": "shadowquic", "server": LOOPBACK, "port": port,
                         "quic-versions": [version], "zero-rtt": True, "sni": "localhost",
                         "username": USER, "password": PASSWORD}
                certificate_pem = ssl.DER_cert_to_PEM_cert(certificate.read_bytes())
                config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning",
                          "proxies": [proxy], "rules": ["MATCH,Early"],
                          "tls": {"custom-certifactes": [certificate_pem]}}
                target = carrier["socks"]["target"](LOOPBACK, 8080)
                log = Path(directory, "fallback.log")
                with daemon(binary, json.dumps(config), ctl, mixed,
                            env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
                    for _ in range(2):
                        with outbound["tunnel"](mixed, target) as stream:
                            # Let the proxy's five-second outbound retry deadline expire first.
                            stream.settimeout(6)
                            with suppress(BrokenPipeError, ConnectionResetError):
                                stream.sendall(carrier["MESSAGE"])
                                assert stream.recv(len(carrier["MESSAGE"])) == b""
                    assert server.wait(timeout=6) == 0
                assert not log.exists() or not log.read_bytes(), log
            finally:
                if server.poll() is None:
                    server.terminate()
                    server.wait(timeout=5)
    print(f"{binary}: {version} ordinary TLS cannot seed ShadowQUIC early data passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--probe", default="target/quinn-proto-jls/debug/mahoro-shadowquic-carrier-probe")
    parser.add_argument("--version-probes", action="store_true", help="include locally unsupported QUIC versions")
    test_mode = parser.add_mutually_exclusive_group()
    test_mode.add_argument("--negotiate", action="store_true", help="compare the configured version order and retry")
    test_mode.add_argument("--early-data", action="store_true", help="test 0-RTT and ticket rejection")
    test_mode.add_argument("--early-outbound", action="store_true", help="verify outbound early streams")
    test_mode.add_argument("--brutal", action="store_true", help="verify fixed and automatic negotiation on named listeners")
    test_mode.add_argument("--brutal-outbound", action="store_true", help="verify outbound negotiation and pacing")
    test_mode.add_argument("--brutal-timeout", action="store_true", help="verify the outbound negotiation deadline")
    test_mode.add_argument("--key-updates", action="store_true", help="verify long streams across QUIC key changes")
    test_mode.add_argument("--fragmented-initials", action="store_true", help="verify ClientHello across several datagrams")
    test_mode.add_argument("--path-migration", action="store_true", help="verify two UDP path changes on a live stream")
    test_mode.add_argument("--native-migration", action="store_true", help="verify native authenticated address and port changes")
    test_mode.add_argument("--upstream-idle", action="store_true", help="verify the inner UDP idle timer with a live QUIC stream")
    parser.add_argument("--dialer-proxy", action="store_true", help="run outbound negotiation through SOCKS5 UDP")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve()) for path in (args.original, args.build, args.front_door) if path]
    probe = str(Path(args.probe).resolve())
    original = binaries[0]
    if args.upstream_idle:
        with ThreadPoolExecutor() as tasks:
            checks = [tasks.submit(verify_upstream_idle, probe, binary, version)
                      for binary in binaries for version in ("v1", "v2")]
            results = [check.result() for check in checks]
        assert all(results), f"{sum(results)}/{len(results)} Inner UDP associations expired after 60s idle"
        return
    with ExitStack() as stack:
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), carrier["http"]["shared"]["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), carrier["socks"]["Echo"])))
        if args.native_migration:
            marker = stack.enter_context(serving(socketserver.ThreadingTCPServer(
                (LOOPBACK, 0), carrier["http"]["shared"]["TcpEcho"])))
        for version in ("v1", "v2"):
            for binary in binaries:
                if args.fragmented_initials:
                    verify_fragmented_initials(probe, binary, version, tcp)
                elif args.path_migration:
                    for via_socks in (False, True):
                        verify_path_migration(probe, binary, original, version, via_socks)
                elif args.native_migration:
                    for controller in (None, "cubic", "bbr_meta_v2"):
                        verify_native_migration(probe, binary, version, tcp, marker, controller)
                elif args.brutal:
                    verify_brutal(probe, binary, version, tcp)
                elif args.brutal_outbound or args.brutal_timeout:
                    verify_brutal_outbound(probe, binary, original, version, args.dialer_proxy, args.brutal_timeout)
                elif args.key_updates:
                    verify_key_updates(probe, binary, binaries, version, tcp)
                elif args.early_outbound:
                    scenarios = ["resume", "disabled", "udp-datagram", "udp-stream", "reload"]
                    for scenario in scenarios:
                        verify_early_outbound(probe, binary, version, scenario,
                                              original if args.dialer_proxy else None)
                    if binary != original and not args.dialer_proxy:
                        verify_unverified_ticket(probe, binary, version)
                elif args.early_data:
                    scenarios = [("resume", None), ("resume", True), ("disabled", False),
                                 ("reload", True), ("reload", None)]
                    if binary != original:
                        scenarios.extend([("cross-version", True), ("cross-version", None)])
                    for scenario, zero_rtt in scenarios:
                        verify_early_data(probe, binary, version, tcp, scenario, zero_rtt=zero_rtt)
                elif args.negotiate:
                    for client in binaries:
                        for behavior in ("configured preference", "negotiated retry"):
                            verify_version_probe(probe, binary, client, version, tcp, udp, behavior,
                                                 original if args.dialer_proxy else None)
                else:
                    verify(probe, binary, original, version, tcp)
                    if args.version_probes:
                        for behavior in ("ordinary upstream", "negotiated retry"):
                            verify_version_probe(probe, binary, original, version, tcp, udp, behavior)
        if args.negotiate:
            for binary in binaries:
                verify_dual_listener(probe, binary, tcp)


if __name__ == "__main__":
    main()
