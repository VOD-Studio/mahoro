#!/usr/bin/env python3
"""Offline Tailscale parity for ephemeral, accept-routes, exit-node, and exit-node DNS.

Uses the self-contained Go control/DERP/STUN/peer fixture built directly from
reference/mihomo (no external headscale binary required). Runs inside an isolated
Linux user/network namespace with no default route.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import runpy
import select
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import urllib.request

CASES = Path(__file__).resolve().parent
REPO = CASES.parent.parent
LOCAL_IP = "10.84.50.1"
DOMAIN = "peers.mahoro.test"
AUTH_KEY = "mahoro-offline-tailscale-key"

controller = runpy.run_path(str(CASES / "controller-parity.py"))
tail_helpers = runpy.run_path(str(CASES / "tailscale-private-parity.py"))
vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))


def free_port(host="127.0.0.1", kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)


def read_json_line(proc, label, timeout=30):
    assert select.select([proc.stdout], [], [], timeout)[0], f"{label} readiness timed out"
    line = proc.stdout.readline()
    assert line, f"{label} closed stdout before readiness"
    return json.loads(line)


def read_events(path):
    if not path.exists():
        return []
    events = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return events


def socks_tcp_echo(mixed_port, host, port, payload, timeout=10):
    with vision["socks_tcp"](mixed_port, host, port) as stream:
        stream.settimeout(timeout)
        stream.sendall(payload)
        got = socks["read"](stream, len(payload))
        assert got == payload, (host, port, got, payload)


def socks_tcp_expect_fail(mixed_port, host, port, timeout=6):
    try:
        with vision["socks_tcp"](mixed_port, host, port) as stream:
            stream.settimeout(2)
            stream.sendall(b"probe")
            data = stream.recv(64)
            assert not data, f"unexpectedly succeeded dialing {host}:{port}: {data!r}"
    except (AssertionError, OSError, TimeoutError):
        return


def socks_udp_echo(mixed_port, host, port, payload, timeout=8):
    with contextlib.ExitStack() as stack:
        client = socks["start_client"](stack, seconds=timeout)
        assoc = stack.enter_context(socket.create_connection(("127.0.0.1", mixed_port), timeout=5))
        assoc.sendall(b"\x05\x01\x00")
        assert socks["read"](assoc, 2) == b"\x05\x00"
        assoc.sendall(b"\x05\x03\x00" + socks["target"]("0.0.0.0", 0))
        reply = socks["read"](assoc, 4)
        assert reply[:3] == b"\x05\x00\x00", reply
        addr_len = {1: 4, 4: 16}[reply[3]]
        raw_addr = socks["read"](assoc, addr_len)
        relay_port = struct.unpack("!H", socks["read"](assoc, 2))[0]
        relay_host = socket.inet_ntop(socket.AF_INET if addr_len == 4 else socket.AF_INET6, raw_addr)
        if relay_host in ("0.0.0.0", "::"):
            relay_host = "127.0.0.1"
        packet = b"\x00\x00\x00" + socks["target"](host, port) + payload
        client.sendto(packet, (relay_host, relay_port))
        wire, _ = client.recvfrom(65536)
        assert wire[:3] == b"\x00\x00\x00", wire[:8]
        atyp = wire[3]
        if atyp == 1:
            offset = 4 + 4 + 2
        elif atyp == 4:
            offset = 4 + 16 + 2
        else:
            offset = 4 + 1 + wire[4] + 2
        assert wire[offset:] == payload, (host, port, wire[offset:], payload)


def dns_expect_ip(dns_port, name, qtype, ip_text, timeout=15):
    expected = socket.inet_pton(socket.AF_INET if qtype == 1 else socket.AF_INET6, ip_text)
    tail_helpers["wait_until"](
        lambda: tail_helpers["dns_query"](dns_port, name, qtype, expected),
        f"DNS {name} ({qtype}) -> {ip_text}",
        timeout=timeout,
    )


def dns_expect_rcode(dns_port, name, qtype, rcode, timeout=15):
    tail_helpers["wait_until"](
        lambda: tail_helpers["dns_query"](dns_port, name, qtype, rcode=rcode),
        f"DNS {name} ({qtype}) rcode={rcode}",
        timeout=timeout,
    )


@contextlib.contextmanager
def start_network(work, fixture, name, dns_spec, node_routes, suggest_exit_nodes,
                  node_peerapi_ports, node_exit_dns=None, node_wg_only=None, node_cap=None, peers=()):
    net_dir = work / name
    net_dir.mkdir(mode=0o700)
    ca = tail_helpers["control_certificates"](net_dir)
    ctrl_port = free_port("127.0.0.1", socket.SOCK_STREAM)
    stun_port = free_port(LOCAL_IP, socket.SOCK_DGRAM)
    events_log = net_dir / "events.jsonl"
    cfg_path = net_dir / "control.json"
    cfg_path.write_text(json.dumps({
        "listen": f"0.0.0.0:{ctrl_port}",
        "cert": str(net_dir / "cert.pem"),
        "key": str(net_dir / "key.pem"),
        "derp_ipv4": LOCAL_IP,
        "derp_port": ctrl_port,
        "stun_addr": f"{LOCAL_IP}:{stun_port}",
        "auth_key": AUTH_KEY,
        "domain": DOMAIN,
        "events_log": str(events_log),
        "dns": dns_spec,
        "node_routes": node_routes,
        "suggest_exit_nodes": suggest_exit_nodes,
        "node_peerapi_ports": node_peerapi_ports,
        "node_exit_dns": node_exit_dns or {},
        "node_wireguard_only": node_wg_only or {},
        "node_cap": node_cap or {},
    }))
    url = f"https://127.0.0.1:{ctrl_port}"
    with contextlib.ExitStack() as stack:
        ctrl_err = stack.enter_context((net_dir / "control.log").open("wb"))
        ctrl = subprocess.Popen(
            [str(fixture), "-mode=control", f"-config={cfg_path}"],
            stdout=subprocess.PIPE, stderr=ctrl_err, text=True,
        )
        stack.callback(stop, ctrl)
        read_json_line(ctrl, f"{name} control")

        trust = ssl.create_default_context(cafile=str(ca))
        tail_helpers["wait_until"](
            lambda: urllib.request.urlopen(url + "/health", context=trust, timeout=1).status == 200,
            f"{name} control health",
        )
        base_env = os.environ | {
            "SSL_CERT_FILE": str(ca),
            "TS_RS_EXTRA_CA_PEM": str(ca),
            "TS_NO_LOGS_NO_SUPPORT": "true",
        }

        peer_info = {}
        peer_logs = {}
        for spec in peers:
            hostname = spec["hostname"]
            log_path = net_dir / f"peer-{hostname}.log"
            err_file = stack.enter_context(log_path.open("wb"))
            argv = [
                str(fixture), "-mode=peer",
                f"-state={net_dir}/state-{hostname}",
                f"-control={url}",
                f"-hostname={hostname}",
                f"-auth-key={AUTH_KEY}",
            ]
            if spec.get("advertise"):
                argv.append(f"-advertise-routes={spec['advertise']}")
            if spec.get("echo"):
                argv.append(f"-echo-prefixes={spec['echo']}")
            if spec.get("subnet_dns"):
                argv.append(f"-subnet-dns={spec['subnet_dns']}")
            if spec.get("exit_doh_port"):
                argv.append(f"-exit-doh-port={spec['exit_doh_port']}")
            if spec.get("peer_dns"):
                argv.append("-peer-dns")
            proc = subprocess.Popen(argv, env=base_env, stdout=subprocess.PIPE, stderr=err_file, text=True)
            stack.callback(stop, proc)
            peer_info[hostname] = read_json_line(proc, f"{name} peer {hostname}")
            peer_logs[hostname] = log_path
        yield {
            "dir": net_dir,
            "url": url,
            "env": base_env,
            "events": events_log,
            "peers": peer_info,
            "logs": peer_logs,
        }


def run_daemon_case(label, binary, work, net, profile_name, proxy_extra, check_fn, original_path):
    ctl, mixed, dns_port, guard = controller["free_ports"](4)
    home = work / f"{label}-{profile_name}"
    home.mkdir(mode=0o700)
    hostname = f"{label}-{profile_name.replace('_', '-')}"
    proxy = {
        "name": "Tail",
        "type": "tailscale",
        "hostname": hostname,
        "control-url": net["url"],
        "auth-key": AUTH_KEY,
        "state-dir": "ts-state",
        "udp": True,
        "ip-version": "dual",
        **proxy_extra,
    }
    config = {
        "mixed-port": mixed,
        "ipv6": True,
        "log-level": "warning",
        "proxies": [proxy],
        "rules": ["MATCH,Tail"],
        "dns": {
            "enable": True,
            "listen": f"127.0.0.1:{dns_port}",
            "enhanced-mode": "redir-host",
            "ipv6": True,
            "nameserver": ["ts://Tail"],
            "default-nameserver": [f"127.0.0.1:{guard}"],
        },
    }
    env = dict(net["env"])
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bootstrap:
        bootstrap.bind(("127.0.0.1", guard))
        with controller["daemon"](str(binary), json.dumps(config), ctl, mixed, home=home, env=env):
            check_fn(hostname, ctl, mixed, dns_port)
    print(f"{label}/{profile_name}: passed", flush=True)


def check_peer_family(net, ctl, mixed, dns_port):
    dns_expect_ip(dns_port, "sub.route.mahoro.test", 1, "10.90.0.10")
    # Both answers exist on the overlay. Change only the application's
    # global switch, not the peer DNS transport or the adapter.
    for index, enabled in enumerate((True, False, True)):
        if index:
            assert controller["request"](ctl, "PATCH", "/configs", {"ipv6": enabled})[0] == 204
        name = f"sub.family{index}.route.mahoro.test"
        port = 9050 + index
        before = len(read_events(net["logs"]["router"]))
        socks_udp_echo(mixed, name, port, b"peer-family")
        flows = {e["dst"] for e in read_events(net["logs"]["router"])[before:]
                 if e.get("event") == "flow"}
        expected = "[fd42:90::10]" if enabled else "10.90.0.10"
        assert f"{expected}:{port}" in flows, (name, enabled, flows)
    dns_expect_ip(dns_port, "sub.peer.route.mahoro.test", 28, "fd42:90::10")


def run_suite(args):
    tail_helpers["setup_network"](ipv6_control=False)
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="tailscale-routes-parity-", dir=args.work))
    print(f"Offline Tailscale routes parity workspace: {work}", flush=True)

    binaries = [
        (label, getattr(args, label))
        for label in ("original", "native")
        if getattr(args, label)
    ]

    # Network 1: subnet router + full exit node with peerAPI DoH.
    dns_main = {
        "magic_dns": True,
        "domains": [DOMAIN],
        "resolvers": [{"addr": "100.66.77.1:53", "use_with_exit_node": False}],
        "routes": {
            "route.mahoro.test": [{"addr": "10.90.0.53:53", "use_with_exit_node": False}],
            "keep.mahoro.test": [{"addr": "100.66.77.1:53", "use_with_exit_node": True}],
            "drop.mahoro.test": [{"addr": "100.66.77.1:53", "use_with_exit_node": False}],
            "blocked.mahoro.test": [],
        },
    }
    peers_main = [
        {
            "hostname": "router",
            "advertise": "10.90.0.0/24,203.0.113.0/24,fd42:90::/64",
            "echo": "10.90.0.0/24,203.0.113.0/24,fd42:90::/64",
            "subnet_dns": "10.90.0.53:53",
            "peer_dns": True,
        },
        {
            "hostname": "exit-node",
            "advertise": "0.0.0.0/0,::/0",
            "echo": "203.0.113.0/24,198.51.100.0/24,2001:db8:90::/48",
            "exit_doh_port": 15355,
        },
    ]

    with start_network(
        work, args.fixture, "net-main",
        dns_spec=dns_main,
        node_routes={
            "router": ["10.90.0.0/24", "203.0.113.0/24", "fd42:90::/64"],
            "exit-node": ["0.0.0.0/0", "::/0"],
        },
        suggest_exit_nodes=["exit-node"],
        node_peerapi_ports={"exit-node": 15355},
        peers=peers_main,
    ) as net:
        router = net["peers"]["router"]
        exit_peer = net["peers"]["exit-node"]
        assert (router["ipv4"], exit_peer["ipv4"]) == ("100.66.77.1", "100.66.77.2"), (router, exit_peer)
        router_tcp_port = int(router["tcp"].rsplit(":", 1)[1])
        router_udp4_port = int(router["udp"].rsplit(":", 1)[1])
        router_udp6_port = int(router["udp6"].rsplit(":", 1)[1])

        for label, binary in binaries:
            if args.only_peer_family:
                # Match hosts with a usable IPv6 interface without changing the
                # underlay topology of the exit-node and subnet tests.
                peer_net = {**net, "env": net["env"] | {"SKIP_SYSTEM_IPV6_CHECK": "true"}}
                run_daemon_case(
                    label, binary, work, peer_net, "peer_family",
                    {"ip-version": "ipv6-prefer", "accept-routes": True},
                    lambda _host, ctl, mixed, dns: check_peer_family(net, ctl, mixed, dns),
                    args.original,
                )
                continue
            # 1. ephemeral: true + accept-routes: false
            def check_ephemeral(hostname, _ctl, mixed, dns_port):
                dns_expect_ip(dns_port, f"router.{DOMAIN}", 1, router["ipv4"])
                reg = [e for e in read_events(net["events"]) if e.get("event") == "register" and e.get("hostname") == hostname]
                assert reg and reg[-1]["ephemeral"] is True, (hostname, reg)
                socks_tcp_echo(mixed, router["ipv4"], router_tcp_port, b"v4-direct-ok")
                socks_tcp_echo(mixed, router["ipv6"], router_tcp_port, b"v6-direct-ok")
                socks_udp_echo(mixed, router["ipv4"], router_udp4_port, b"u4-direct-ok")
                socks_udp_echo(mixed, router["ipv6"], router_udp6_port, b"u6-direct-ok")
                before_router = len(read_events(net["logs"]["router"]))
                before_exit = len(read_events(net["logs"]["exit-node"]))
                socks_tcp_expect_fail(mixed, "10.90.0.10", 9001)
                socks_tcp_expect_fail(mixed, "198.51.100.10", 9001)
                assert not [e for e in read_events(net["logs"]["router"])[before_router:] if e.get("event") == "flow"]
                assert not [e for e in read_events(net["logs"]["exit-node"])[before_exit:] if e.get("event") == "flow"]

            run_daemon_case(
                label, binary, work, net, "ephemeral_and_subnet_off",
                {"ephemeral": True, "accept-routes": False},
                check_ephemeral, args.original,
            )

            # 2. accept-routes: true (IPv4 + IPv6 subnet TCP/UDP + subnet DNS + external fail-closed)
            def check_accept_routes(hostname, _ctl, mixed, dns_port):
                dns_expect_ip(dns_port, "sub.route.mahoro.test", 1, "10.90.0.10")
                dns_expect_ip(dns_port, "sub.route.mahoro.test", 28, "fd42:90::10")
                reg = [e for e in read_events(net["events"]) if e.get("event") == "register" and e.get("hostname") == hostname]
                assert reg and reg[-1]["ephemeral"] is False, (hostname, reg)
                sub_dns = [e for e in read_events(net["logs"]["router"]) if e.get("event") == "subnet_dns"]
                assert sub_dns, "router subnet DNS never queried"
                before_router = len(read_events(net["logs"]["router"]))
                socks_tcp_echo(mixed, "10.90.0.11", 9001, b"subnet-tcp4")
                socks_udp_echo(mixed, "10.90.0.11", 9002, b"subnet-udp4")
                socks_tcp_echo(mixed, "fd42:90::11", 9001, b"subnet-tcp6")
                socks_udp_echo(mixed, "fd42:90::11", 9002, b"subnet-udp6")
                socks_tcp_echo(mixed, "sub.route.mahoro.test", 9003, b"subnet-host")
                flows = [e for e in read_events(net["logs"]["router"])[before_router:] if e.get("event") == "flow"]
                dsts = {f["dst"] for f in flows}
                assert {"10.90.0.11:9001", "10.90.0.11:9002", "[fd42:90::11]:9001", "[fd42:90::11]:9002"}.issubset(dsts), dsts
                assert dsts & {"10.90.0.10:9003", "[fd42:90::10]:9003"}, dsts
                before_exit = len(read_events(net["logs"]["exit-node"]))
                socks_tcp_expect_fail(mixed, "198.51.100.10", 9001)
                assert not [e for e in read_events(net["logs"]["exit-node"])[before_exit:] if e.get("event") == "flow"]

            run_daemon_case(
                label, binary, work, net, "accept_routes",
                {"ephemeral": False, "accept-routes": True},
                check_accept_routes, args.original,
            )

            # 3. exit-node by IP + exit-node-allow-lan-access: true + exit-node DNS + shadowed subnet
            def check_exit_by_ip(_hostname, _ctl, mixed, dns_port):
                # Exit-node DoH resolves external names and non-UseWithExitNode split domains.
                dns_expect_ip(dns_port, "ext.exit.mahoro.test", 1, "198.51.100.10")
                dns_expect_ip(dns_port, "ext.exit.mahoro.test", 28, "2001:db8:90::10")
                # UseWithExitNode: true split resolver stays on router (198.51.100.21).
                dns_expect_ip(dns_port, "keep.mahoro.test", 1, "198.51.100.21")
                # UseWithExitNode: false split resolver falls through to exit-node DoH (198.51.100.32).
                dns_expect_ip(dns_port, "drop.mahoro.test", 1, "198.51.100.32")
                # Explicitly empty split route stays authoritative NXDOMAIN without hitting exit DoH.
                before_doh = len(read_events(net["logs"]["exit-node"]))
                dns_expect_rcode(dns_port, "nope.blocked.mahoro.test", 1, 3)
                assert not [
                    e for e in read_events(net["logs"]["exit-node"])[before_doh:]
                    if e.get("event") == "exit_doh" and "blocked.mahoro.test" in e.get("name", "")
                ]

                before_router = len(read_events(net["logs"]["router"]))
                before_exit = len(read_events(net["logs"]["exit-node"]))
                socks_tcp_echo(mixed, "198.51.100.11", 9001, b"exit-tcp4")
                socks_udp_echo(mixed, "198.51.100.11", 9002, b"exit-udp4")
                socks_tcp_echo(mixed, "2001:db8:90::11", 9001, b"exit-tcp6")
                socks_udp_echo(mixed, "2001:db8:90::11", 9002, b"exit-udp6")
                socks_tcp_echo(mixed, "ext.exit.mahoro.test", 9003, b"exit-host")
                # With accept-routes: false, router's 203.0.113.0/24 is not accepted, so
                # 203.0.113.10 routes via exit-node (/0), NOT router.
                socks_tcp_echo(mixed, "203.0.113.10", 9004, b"shadowed-via-exit")
                exit_flows = {e["dst"] for e in read_events(net["logs"]["exit-node"])[before_exit:] if e.get("event") == "flow"}
                router_flows = [e for e in read_events(net["logs"]["router"])[before_router:] if e.get("event") == "flow"]
                assert {"198.51.100.11:9001", "198.51.100.11:9002", "[2001:db8:90::11]:9001",
                        "[2001:db8:90::11]:9002", "203.0.113.10:9004"}.issubset(exit_flows), exit_flows
                assert exit_flows & {"198.51.100.10:9003", "[2001:db8:90::10]:9003"}, exit_flows
                assert not router_flows, router_flows

            run_daemon_case(
                label, binary, work, net, "exit_node_by_ip",
                {"accept-routes": False, "exit-node": exit_peer["ipv4"], "exit-node-allow-lan-access": True},
                check_exit_by_ip, args.original,
            )

            # 4. exit-node by FQDN + accept-routes: true (LPM splits subnet vs default route)
            def check_exit_by_name(_hostname, _ctl, mixed, dns_port):
                dns_expect_ip(dns_port, "ext.exit.mahoro.test", 1, "198.51.100.10")
                before_router = len(read_events(net["logs"]["router"]))
                before_exit = len(read_events(net["logs"]["exit-node"]))
                socks_tcp_echo(mixed, "10.90.0.11", 9010, b"lpm-subnet")
                socks_tcp_echo(mixed, "203.0.113.11", 9012, b"lpm-public-subnet")
                socks_tcp_echo(mixed, "198.51.100.11", 9011, b"lpm-exit")
                router_flows = {e["dst"] for e in read_events(net["logs"]["router"])[before_router:] if e.get("event") == "flow"}
                exit_flows = {e["dst"] for e in read_events(net["logs"]["exit-node"])[before_exit:] if e.get("event") == "flow"}
                assert {"10.90.0.11:9010", "203.0.113.11:9012"}.issubset(router_flows), router_flows
                assert "198.51.100.11:9011" in exit_flows, exit_flows

            run_daemon_case(
                label, binary, work, net, "exit_node_by_name",
                {"accept-routes": True, "exit-node": f"exit-node.{DOMAIN}.", "exit-node-allow-lan-access": False},
                check_exit_by_name, args.original,
            )

            # 5. exit-node: auto:any
            def check_exit_auto(_hostname, _ctl, mixed, dns_port):
                dns_expect_ip(dns_port, "ext.exit.mahoro.test", 1, "198.51.100.10")
                socks_tcp_echo(mixed, "198.51.100.11", 9020, b"auto-exit-tcp4")
                socks_udp_echo(mixed, "2001:db8:90::11", 9021, b"auto-exit-udp6")

            run_daemon_case(
                label, binary, work, net, "exit_node_auto",
                {"accept-routes": False, "exit-node": "auto:any"},
                check_exit_auto, args.original,
            )

            # 6. exit-node pointing to non-exit peer fails closed while direct peer stays reachable
            def check_non_exit(_hostname, _ctl, mixed, dns_port):
                dns_expect_ip(dns_port, f"router.{DOMAIN}", 1, router["ipv4"])
                socks_tcp_echo(mixed, router["ipv4"], router_tcp_port, b"direct-still-ok")
                before_exit = len(read_events(net["logs"]["exit-node"]))
                socks_tcp_expect_fail(mixed, "198.51.100.10", 9030)
                assert not [e for e in read_events(net["logs"]["exit-node"])[before_exit:] if e.get("event") == "flow"]

            run_daemon_case(
                label, binary, work, net, "exit_node_non_exit_fail_closed",
                {"accept-routes": False, "exit-node": "router"},
                check_non_exit, args.original,
            )

    if args.only_peer_family:
        return

    # Network 2: Non-peerAPI exit node falling back to DNSConfig.FallbackResolvers + exit data path.
    dns_fallback = {
        "magic_dns": True,
        "domains": [DOMAIN],
        "resolvers": [],
        "fallback_resolvers": [{"addr": "100.66.77.1:53"}],
        "routes": {},
    }
    peers_fallback = [
        {"hostname": "router", "peer_dns": True},
        {
            "hostname": "legacy-exit",
            "advertise": "0.0.0.0/0,::/0",
            "echo": "198.51.100.0/24",
        },
    ]
    with start_network(
        work, args.fixture, "net-fallback-dns",
        dns_spec=dns_fallback,
        node_routes={"legacy-exit": ["0.0.0.0/0", "::/0"]},
        suggest_exit_nodes=[],
        node_peerapi_ports={"legacy-exit": 0},
        node_cap={"legacy-exit": 10},
        peers=peers_fallback,
    ) as net_fb:
        for label, binary in binaries:
            def check_fallback_exit_dns(_hostname, _ctl, mixed, dns_port):
                before_dns = len(read_events(net_fb["logs"]["router"]))
                dns_expect_ip(dns_port, "wgexit.example.test", 1, "198.51.100.41")
                assert [
                    e for e in read_events(net_fb["logs"]["router"])[before_dns:]
                    if e.get("event") == "peer_dns" and "wgexit.example.test" in e.get("name", "")
                ]
                before_exit = len(read_events(net_fb["logs"]["legacy-exit"]))
                socks_tcp_echo(mixed, "198.51.100.42", 9040, b"legacy-exit-ok")
                exit_flows = {
                    e["dst"] for e in read_events(net_fb["logs"]["legacy-exit"])[before_exit:]
                    if e.get("event") == "flow"
                }
                assert "198.51.100.42:9040" in exit_flows, exit_flows

            run_daemon_case(
                label, binary, work, net_fb, "exit_node_fallback_dns",
                {"accept-routes": False, "exit-node": "legacy-exit"},
                check_fallback_exit_dns, args.original,
            )

    # Network 3: WireGuard-only exit node (no peerAPI, empty Resolvers/FallbackResolvers)
    # verifying both per-peer ExitNodeDNSResolvers and direct WireGuard-only TCP/UDP forwarding
    # without DISCO or DERP.
    dns_wg = {
        "magic_dns": True,
        "domains": [DOMAIN],
        "resolvers": [],
        "routes": {},
    }
    peers_wg = [
        {"hostname": "router", "peer_dns": True},
        {
            "hostname": "wg-exit",
            "advertise": "0.0.0.0/0,::/0",
            "echo": "198.51.100.0/24",
        },
    ]
    with start_network(
        work, args.fixture, "net-wg-dns",
        dns_spec=dns_wg,
        node_routes={"wg-exit": ["0.0.0.0/0", "::/0"]},
        suggest_exit_nodes=[],
        node_peerapi_ports={},
        node_exit_dns={"wg-exit": [{"addr": "100.66.77.1:53"}]},
        node_wg_only={"wg-exit": True},
        peers=peers_wg,
    ) as net_wg:
        for label, binary in binaries:
            def check_wg_exit_dns(_hostname, _ctl, mixed, dns_port):
                before_dns = len(read_events(net_wg["logs"]["router"]))
                dns_expect_ip(dns_port, "wgexit.example.test", 1, "198.51.100.41")
                assert [
                    e for e in read_events(net_wg["logs"]["router"])[before_dns:]
                    if e.get("event") == "peer_dns" and "wgexit.example.test" in e.get("name", "")
                ]
                before_wg = len(read_events(net_wg["logs"]["wg-exit"]))
                socks_tcp_echo(mixed, "198.51.100.43", 9050, b"wg-exit-tcp")
                socks_udp_echo(mixed, "198.51.100.43", 9051, b"wg-exit-udp")
                wg_flows = [
                    e for e in read_events(net_wg["logs"]["wg-exit"])[before_wg:]
                    if e.get("event") == "flow"
                ]
                assert any(e.get("proto") == "tcp" and e.get("dst") == "198.51.100.43:9050" for e in wg_flows), wg_flows
                assert any(e.get("proto") == "udp" and e.get("dst") == "198.51.100.43:9051" for e in wg_flows), wg_flows

            run_daemon_case(
                label, binary, work, net_wg, "exit_node_wg_dns",
                {"accept-routes": False, "exit-node": "wg-exit"},
                check_wg_exit_dns, args.original,
            )

    print(f"All {8 * len(binaries)} offline Tailscale route/exit-node runs passed!", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", dest="native", type=Path)
    parser.add_argument("--fixture", type=Path)
    parser.add_argument("--only-peer-family", action="store_true", help="compare live IPv6 changes for peer names")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    for attr in ("original", "native", "fixture"):
        val = getattr(args, attr)
        if val is not None:
            setattr(args, attr, val.resolve(strict=True))

    if args.in_namespace:
        run_suite(args)
        return

    with tempfile.TemporaryDirectory(prefix="mahoro-ts-routes-") as tmp:
        tmp_path = Path(tmp)
        fixture = args.fixture
        if fixture is None:
            fixture = tmp_path / "mahoro-tail-control"
            subprocess.run(
                ["go", "build", "-o", str(fixture), "../../tests/fixtures/tailscale/control.go"],
                cwd=REPO / "reference/mihomo",
                check=True,
                timeout=120,
            )
        argv = [
            "unshare", "--user", "--map-root-user", "--net",
            sys.executable, str(Path(__file__).resolve()),
            "--original", str(args.original),
            "--fixture", str(fixture),
            "--work", str(args.work.resolve() if args.work else tmp_path),
            "--in-namespace",
        ]
        if args.native:
            argv += ["--build", str(args.native)]
        if args.only_peer_family:
            argv.append("--only-peer-family")
        env = dict(os.environ) | {"MAHORO_TAIL_PARENT_NET": os.readlink("/proc/self/ns/net")}
        subprocess.run(argv, env=env, check=True, timeout=360)


if __name__ == "__main__":
    main()
