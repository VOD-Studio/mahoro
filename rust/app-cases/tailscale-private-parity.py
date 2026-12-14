#!/usr/bin/env python3
"""Named Tailscale parity using two real, offline Headscale nodes.

Build the seed with the pinned Go module, e.g. from reference/mihomo:
    go build -o /var/tmp/mahoro-tail-peer ../../rust/app-cases/fixtures/tailscale/peer.go

Pass locally available Headscale 0.29.8, pinned Go, and opt-in Rust binaries.
The Linux live test re-execs in a private user/network namespace without default
routes. Use --validate-only on any supported host for offline CLI checks.
"""
import argparse
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import select
import runpy
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

CASES = Path(__file__).resolve().parent
LOCAL_IP = "10.84.50.1"
DOMAIN = "peers.mahoro.test"
V6_PEER = "fd7a:115c:a1e0:84::1"
SPLIT_DOMAIN = "split.mahoro.test"
GLOBAL_DOMAIN = "global.mahoro.test"
SEARCH_SPLIT_DOMAIN = "search.mahoro.test"


def port(bind=LOCAL_IP):
    with socket.socket() as sock:
        sock.bind((bind, 0))
        return sock.getsockname()[1]


def wait_until(operation, name, timeout=30):
    deadline = time.monotonic() + timeout
    error = None
    while time.monotonic() < deadline:
        try:
            return operation()
        except (OSError, AssertionError, ValueError) as exc:
            error = exc
            time.sleep(0.25)
    raise RuntimeError(f"{name} timed out") from error


def command(args, **options):
    return subprocess.run(args, check=True, **options)


def read_text_from(child, timeout):
    assert select.select([child.stdout], [], [], timeout)[0], "peer readiness timed out"
    line = child.stdout.readline()
    assert line, "peer closed before readiness"
    return json.loads(line)


def dns_reply(port, name, qtype, rcode, identifier):
    labels = [part.encode("ascii") for part in name.split(".")]
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    request = struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0)
    wire = request + qname + struct.pack("!HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.sendto(wire, ("127.0.0.1", port))
        response, _ = client.recvfrom(4096)
    dns_id, flags = struct.unpack_from("!HH", response)
    assert (dns_id, flags & 0x820F) == (identifier, 0x8000 | rcode), (name, qtype, response.hex())
    return response


def dns_query(port, name, qtype, expected=None, rcode=0):
    response = dns_reply(port, name, qtype, rcode, 0x6A14)
    answers = struct.unpack_from("!H", response, 6)[0]
    if expected is None:
        assert answers == 0, response.hex()
    else:
        assert answers == 1 and expected in response, (expected, response.hex())


def wire_name(wire, offset):
    labels = []
    end = None
    while (size := wire[offset]) != 0:
        if size & 0xC0 == 0xC0:
            target = struct.unpack_from("!H", wire, offset)[0] & 0x3FFF
            assert target < offset, (target, offset)
            if end is None:
                end = offset + 2
            offset = target
        else:
            assert size <= 63, size
            labels.append(wire[offset + 1:offset + 1 + size].decode("ascii"))
            offset += size + 1
    return ".".join(labels) + ".", end if end is not None else offset + 1


def check_split_record(port, owner, kind, identifier, expected):
    wire = dns_reply(port, owner, kind, 0, identifier)
    assert struct.unpack_from("!4H", wire, 4) == (1, 1, 0, 0), wire.hex()
    queried, offset = wire_name(wire, 12)
    assert (queried, *struct.unpack_from("!2H", wire, offset)) == (owner + ".", kind, 1)
    answered, offset = wire_name(wire, offset + 4)
    answer_kind, klass, ttl, size = struct.unpack_from("!HHIH", wire, offset)
    assert (answered, answer_kind, klass, ttl) == (owner + ".", kind, 1, 13), wire.hex()
    offset += 10
    assert offset + size == len(wire), wire.hex()
    if kind == 16:
        actual = wire[offset:]
    elif kind == 33:
        values = struct.unpack_from("!3H", wire, offset)
        target, end = wire_name(wire, offset + 6)
        assert end == len(wire), wire.hex()
        actual = (*values, target)
    else:
        preference = struct.unpack_from("!H", wire, offset)[0]
        target, end = wire_name(wire, offset + 2)
        assert end == len(wire), wire.hex()
        actual = (preference, target)
    assert actual == expected, (owner, actual, expected)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(5)


def control_certificates(directory):
    cert, private_key = directory / "cert.pem", directory / "key.pem"
    authority, authority_key = directory / "ca.pem", directory / "ca.key"
    request = directory / "server.csr"
    cert_options = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    command(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=Private interop fixture CA",
         "-addext", "basicConstraints=critical,CA:true,pathlen:0",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-keyout", authority_key, "-out", authority],
        **cert_options,
    )
    command(
        ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
         "-addext", f"subjectAltName=DNS:localhost,IP:127.0.0.1,IP:{LOCAL_IP},IP:::1,IP:fd53:ad00:f77::1",
         "-addext", "basicConstraints=critical,CA:false",
         "-addext", "extendedKeyUsage=serverAuth",
         "-keyout", private_key, "-out", request],
        **cert_options,
    )
    command(
        ["openssl", "x509", "-req", "-days", "1", "-sha256", "-CAcreateserial",
         "-in", request, "-CA", authority, "-CAkey", authority_key,
         "-copy_extensions", "copy", "-out", cert],
        **cert_options,
    )
    return authority


def headscale_settings(directory, listen, grpc_port, stun_port, marker, socket_path, *, split=None,
                       search_split=False, global_servers=None, magic_dns=True, extra_records=(),
                       dual_control=False):
    url = f"https://127.0.0.1:{listen}"
    return {
        "server_url": url, "listen_addr": f"[::]:{listen}" if dual_control else f"0.0.0.0:{listen}",
        "tls_cert_path": str(directory / "cert.pem"), "tls_key_path": str(directory / "key.pem"),
        "grpc_listen_addr": f"127.0.0.1:{grpc_port}", "metrics_listen_addr": "",
        "database": {"type": "sqlite", "sqlite": {"path": str(directory / "headscale.sqlite")}},
        "noise": {"private_key_path": str(directory / "noise.key")},
        "unix_socket": str(socket_path),
        "unix_socket_permission": "0700",
        "derp": {
            "urls": [], "paths": [], "auto_update_enabled": False,
            "server": {"enabled": True, "region_id": 901, "region_code": "private",
                       "region_name": "Private replay relay", "verify_clients": True,
                       "stun_listen_addr": f"{LOCAL_IP}:{stun_port}",
                       "private_key_path": str(directory / "derp.key"),
                       "automatically_add_embedded_derp_region": True, "ipv4": LOCAL_IP},
        },
        "prefixes": {"v4": "100.66.77.0/24", "v6": "fd7a:115c:a1e0:84::/64"},
        "dns": {"magic_dns": magic_dns, "base_domain": DOMAIN, "override_local_dns": True,
                "nameservers": {"global": global_servers or [LOCAL_IP], "split": split or {}},
                "search_domains": [SEARCH_SPLIT_DOMAIN] if search_split else [],
                "extra_records": [
                    *extra_records,
                    {"name": f"{'static' if marker.endswith('.250') else 'second'}.{DOMAIN}",
                     "type": "A", "value": marker},
                    {"name": f"vpn.{DOMAIN}", "type": "A", "value": "10.42.9.1"},
                    {"name": f"vpn6.{DOMAIN}", "type": "AAAA", "value": "fd42:9::1"},
                    *([{"name": f"retained.{SEARCH_SPLIT_DOMAIN}", "type": "A",
                       "value": "100.66.77.247"}] if search_split else []),
                ]},
        "policy": {"mode": "file", "path": ""},
        "logtail": {"enabled": False},
        "log": {"level": "info"},
    }


@contextlib.contextmanager
def local_headscale(work, headscale, marker, socket_path, split=None, search_split=False,
                    global_servers=None, magic_dns=True, extra_records=(), dual_control=False):
    directory = Path(tempfile.mkdtemp(prefix="headscale-", dir=work))
    print(f"Headscale runtime files at {directory}", flush=True)
    listen = port()
    url = f"https://127.0.0.1:{listen}"
    authority = control_certificates(directory)
    config = headscale_settings(directory, listen, port("127.0.0.1"), port(), marker, socket_path,
                                split=split, search_split=search_split, global_servers=global_servers,
                                magic_dns=magic_dns, extra_records=extra_records, dual_control=dual_control)
    config_file = directory / "headscale.json"
    config_file.write_text(json.dumps(config))
    cli = [str(headscale), "--config", str(config_file)]
    command(cli + ["configtest"], cwd=directory)
    # The explicit SSL context is private to this test. No system trust modification.
    trust = ssl.create_default_context(cafile=str(authority))
    with contextlib.ExitStack() as stack:
        log = stack.enter_context((directory / "headscale.log").open("wb"))
        server = subprocess.Popen(cli + ["serve"], cwd=directory, stdout=log, stderr=subprocess.STDOUT)
        stack.callback(stop, server)

        def ping():
            with urllib.request.urlopen(url + "/health", context=trust, timeout=1) as response:
                assert response.status == 200
        wait_until(ping, "Headscale health")

        def json_cli(*args):
            result = command(cli + [*args, "--output", "json"], cwd=directory,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return json.loads(result.stdout)

        user = json_cli("users", "create", "replay")
        uid = user.get("id") or user.get("ID")
        assert uid is not None, list(user)
        key_file = directory / "preauth.key"
        key = json_cli("preauthkeys", "create", "--user", str(uid), "--reusable", "--expiration", "20m")
        credential = key.get("key") or key.get("Key")
        assert isinstance(credential, str), list(key)
        key_file.write_text(credential)
        env = dict(os.environ, SSL_CERT_FILE=str(authority), TS_NO_LOGS_NO_SUPPORT="true")
        yield directory, url, key_file, env, json_cli



def udp_association(stack, mixed, socks):
    client = socks["start_client"](stack, seconds=3)
    association = stack.enter_context(socket.create_connection(("127.0.0.1", mixed), timeout=5))
    association.sendall(b"\x05\x01\x00")
    assert socks["read"](association, 2) == b"\x05\x00"
    association.sendall(b"\x05\x03\x00" + socks["target"]("0.0.0.0", 0))
    reply = socks["read"](association, 4)
    assert reply[:3] == b"\x05\x00\x00", reply
    socks["read"](association, {1: 4, 4: 16}[reply[3]] + 2)
    return client


def config_checks(label, binary, app_home, config, env):
    version = subprocess.run([binary, "-v"], env=env, check=True,
                             capture_output=True, text=True, timeout=10)
    tags = version.stdout.splitlines()[1].removeprefix("Use tags: ").split(", ")
    assert "with_gvisor" in tags and "no_tailscale" not in tags, (label, tags)
    valid_overrides = [
        (False, None, None),
        (False, "ephemeral", True),
        (False, "accept-routes", True),
        (False, "exit-node", "seed"),
        (False, "exit-node", "auto:any"),
        (False, "exit-node-allow-lan-access", True),
        (False, "dialer-proxy", "DIRECT"),
        (False, "routing-mark", 73),
        (False, "interface-name", "probe-net"),
        (False, "tfo", True),
        (False, "mptcp", True),
        (False, "control-url", "https://controlplane.tailscale.com"),
        (False, "control-url", "http://127.0.0.1:8080"),
        (False, "state-dir", ""),
        (False, "hostname", ""),
        (False, "auth-key", ""),
        (True, "routing-mark", 73),
        (True, "interface-name", "probe-net"),
        (True, "tun", {"enable": True}),
    ]
    invalid_settings = [
        (False, "control-url", "ftp://control.example.test"),
        (False, "control-url", "https://"),
        (False, "routing-mark", -1),
        (False, "state-dir", str(app_home.parent / "outside")),
    ]
    settings = app_home / "standalone-validation.json"
    for expect_ok, entries in [(True, valid_overrides), (False, invalid_settings)]:
        for global_setting, key, value in entries:
            conf = {**config, "proxies": [proxy.copy() for proxy in config["proxies"]]}
            if key:
                target = conf if global_setting else conf["proxies"][0]
                target[key] = value
            settings.write_text(json.dumps(conf))
            check = subprocess.run([binary, "-d", app_home, "-f", settings, "-t"], env=env,
                                   check=False, capture_output=True, text=True, timeout=10)
            if expect_ok:
                assert check.returncode == 0, (label, key, value, check.stdout, check.stderr)
            else:
                assert check.returncode != 0, (label, key, check.stdout, check.stderr)
                expected_hint = "path is not subpath" if key == "state-dir" else "Tailscale"
                assert expected_hint in check.stdout + check.stderr, (label, key, check.stdout, check.stderr)
    assert not (app_home / "state-alpha").exists(), "validation opened node state"
    assert not (app_home / "state-beta").exists(), "validation opened node state"
    assert not (app_home / "tailscale").exists(), "validation opened default state"
    print(f"{label}: validation accepts {len(valid_overrides)} profiles and rejects {len(invalid_settings)} invalid profiles", flush=True)


def exercise(label, binary, work, contexts, identity, fixture_env, lifecycle, provider_dns, split_logs,
             search_split, recursive_dns):
    controller = runpy.run_path(str(CASES / "controller-parity.py"))
    vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
    socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
    control, mixed, dns, bootstrap = controller["free_ports"](4)
    app_home = work / label
    app_home.mkdir(mode=0o700)
    fallback = app_home / "fallback.log"
    environment = fixture_env | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    settings = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
        "proxies": [
            {"name": name, "type": "tailscale", "hostname": f"{label}-{name.lower()}",
             "control-url": domain[1], "auth-key": domain[2].read_text().strip(),
             "state-dir": f"state-{name.lower()}", "udp": name == "Alpha",
             "accept-routes": False, "ip-version": "ipv4"}
            for name, domain in zip(("Alpha", "Beta"), contexts)
        ],
        "rules": ["MATCH,Alpha"],
        "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "ipv6": True,
                "enhanced-mode": "redir-host", "nameserver": ["ts://Alpha"],
                "default-nameserver": [f"127.0.0.1:{bootstrap}"],
                "nameserver-policy": {f"second.{DOMAIN}": ["TAILSCALE://Beta"]}},
    }
    if provider_dns:
        settings["proxy-providers"] = {
            "local-dns-node": {"type": "inline", "payload": [settings["proxies"].pop()]},
        }
    if label != "original":
        config_checks(label, binary, app_home, settings, environment)
    document = json.dumps(settings)
    port_tcp = int(identity["tcp"].rsplit(":", 1)[1])
    port_udp = int(identity["udp"].rsplit(":", 1)[1])
    seed_name = f"seed.{DOMAIN}"
    with contextlib.ExitStack() as stack:
        if split_logs and label != "original":
            host_dns = tuple(stack.enter_context(socket.socket(socket.AF_INET, kind))
                             for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM))
            for listener in host_dns:
                listener.bind((LOCAL_IP, 53))
            host_dns[1].listen()
        host_udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        host_udp.bind(("127.0.0.1", bootstrap))
        stack.enter_context(controller["daemon"](str(binary), document, control, mixed, home=app_home, env=environment))
        status, _, reply = controller["request"](control, "PUT", "/configs", {"payload": document})
        assert status == 204, (label, status, reply)
        status, _, proxies = controller["request"](control, "GET", "/proxies")
        assert status == 200 and proxies["proxies"]["Alpha"]["type"] == "Tailscale", proxies
        assert proxies["proxies"]["Alpha"]["udp"] is True
        if not provider_dns:
            assert proxies["proxies"]["Beta"]["udp"] is False

        for name, qtype, expected in [
            (seed_name, 1, socket.inet_aton(identity["ipv4"])),
            (seed_name, 28, None),
            (seed_name, 16, None),
            (f"static.{DOMAIN}", 1, socket.inet_aton("100.66.77.250")),
            (f"second.{DOMAIN}", 1, socket.inet_aton("100.66.77.251")),
            (".".join(reversed(identity["ipv4"].split("."))) + ".in-addr.arpa", 12, b"\x04seed"),
        ]:
            wait_until(lambda: dns_query(dns, name, qtype, expected), f"{label}: DNS {name}/{qtype}")
        print(f"{label}: named DNS A/AAAA/PTR/TXT, transaction ID, and independent control instances passed", flush=True)
        if provider_dns:
            print(f"{label}: authoritative DNS selected the inline provider instance", flush=True)

        def tcp_echo(host):
            with vision["socks_tcp"](mixed, host, port_tcp) as stream:
                payload = (f"{label} local tailnet TCP echo ".encode()) * 256
                stream.sendall(payload)
                assert socks["read"](stream, len(payload)) == payload

        for host in [identity["ipv4"], seed_name]:
            wait_until(lambda: tcp_echo(host), f"{label} TCP echo to {host}", timeout=45)
        print(f"{label}: local peer TCP echo by tailnet address and MagicDNS name passed", flush=True)

        associations = [udp_association(stack, mixed, socks) for _ in range(2)]
        header = b"\x00\x00\x00" + socks["target"](identity["ipv4"], port_udp)
        for index, client in enumerate(associations):
            client.sendto(header + f"{label} local tailnet UDP echo {index}".encode(), ("127.0.0.1", mixed))
        for index, client in enumerate(associations):
            expected = header + f"{label} local tailnet UDP echo {index}".encode()
            assert client.recvfrom(8192)[0] == expected, (label, index)
        print(f"{label}: concurrent local peer UDP associations passed", flush=True)

        if split_logs:
            exercise_split(label, dns, split_logs)
            exercise_split_records(label, dns, split_logs)
            if search_split:
                exercise_search_split(label, dns, split_logs)
            if recursive_dns:
                exercise_global(label, dns, split_logs)
                assert not select.select([host_udp], [], [], 0.1)[0], "host bootstrap DNS was contacted"

        if split_logs:
            for zone, peer_index in [(SPLIT_DOMAIN, 0), *([(GLOBAL_DOMAIN, 1)] if recursive_dns else [])]:
                host = f"stream.{zone}"
                positions = [file.stat().st_size for file in split_logs]
                wait_until(lambda: tcp_echo(host), f"{label}: TCP DNS for {host}", timeout=15)
                check_split_traces(host, {peer_index}, split_logs, positions)
                positions = [file.stat().st_size for file in split_logs]
                tcp_echo(host)
                check_split_traces(host, set(), split_logs, positions)
                host = f"packet.{zone}"
                positions = [file.stat().st_size for file in split_logs]
                packet = udp_association(stack, mixed, socks)
                target = socks["target"](host, port_udp)
                payload = f"echo {host}".encode()
                packet.sendto(b"\0\0\0" + target + payload, ("127.0.0.1", mixed))
                actual = packet.recvfrom(8192)[0]
                assert actual == header + payload, (label, host, actual)
                check_split_traces(host, {peer_index}, split_logs, positions)
                positions = [file.stat().st_size for file in split_logs]
                second = udp_association(stack, mixed, socks)
                second.sendto(b"\0\0\0" + target + payload, ("127.0.0.1", mixed))
                assert second.recvfrom(8192)[0] == header + payload
                check_split_traces(host, set(), split_logs, positions)
                print(f"{label}: TCP and UDP peer names used and cached {zone} DNS", flush=True)
            assert not select.select([host_udp], [], [], 0.1)[0], "host bootstrap DNS was contacted"

        if lifecycle:
            with vision["socks_tcp"](mixed, seed_name, port_tcp) as old:
                payload = b"tailnet TCP remains active during reload"
                old.sendall(payload)
                assert socks["read"](old, len(payload)) == payload
                key_file = app_home / "state-alpha" / "keys.json"
                old_keys = key_file.read_bytes() if key_file.exists() else None
                status, _, reply = controller["request"](control, "PUT", "/configs", {"payload": document})
                assert status == 204, (label, status, reply)
                old.sendall(payload)
                assert socks["read"](old, len(payload)) == payload
                associations[0].sendto(header + payload, ("127.0.0.1", mixed))
                assert associations[0].recvfrom(8192)[0] == header + payload
                wait_until(lambda: tcp_echo(seed_name), f"{label}: new TCP after reload", timeout=20)
                wait_until(lambda: dns_query(dns, seed_name, 1, socket.inet_aton(identity["ipv4"])),
                           f"{label}: DNS after reload", timeout=20)
                if old_keys:
                    assert key_file.read_bytes() == old_keys
            print(f"{label}: same-config reload preserved live TCP/UDP and admitted new TCP/DNS", flush=True)

        if label != "original":
            if split_logs:
                before = [log.read_text() for log in split_logs]
                for name in [
                    f"forward.encrypted.{SPLIT_DOMAIN}",
                    f"forward.invalid.{SPLIT_DOMAIN}",
                    *([f"forward.invalid.{SEARCH_SPLIT_DOMAIN}"] if search_split else []),
                ]:
                    dns_query(dns, name, 1, rcode=2)
                    dns_query(dns, name, 16, rcode=2)
                assert not select.select(host_dns, [], [], 0.1)[0], "host split/global DNS was contacted"
                # Explicit LAN resolvers are reachable through host sockets. Close
                # the probes to exercise connection refusal without a DNS timeout.
                for listener in host_dns:
                    listener.close()
                for name in [
                    *([] if recursive_dns else ["forward.notsplit.mahoro.test"]),
                    f"forward.outside.{SPLIT_DOMAIN}",
                    *([f"forward.outside.{SEARCH_SPLIT_DOMAIN}"] if search_split else []),
                ]:
                    dns_query(dns, name, 1, rcode=2)
                    dns_query(dns, name, 16, rcode=2)
                assert [log.read_text() for log in split_logs] == before, "wrong tailnet resolver contacted"
            if not recursive_dns:
                dns_query(dns, "ordinary.outside.test", 1, rcode=2)
            assert not select.select([host_udp], [], [], 0.1)[0], "host bootstrap DNS was contacted"
            print(f"{label}: off-authority DNS failed without looping through host bootstrap", flush=True)
    assert not fallback.exists() or not fallback.read_text().strip(), (label, fallback.read_text())


def exercise_split(label, dns, logs):
    for prefix, result, peers in [
        ("forward", "100.66.77.240", {0}),
        ("truncate", "100.66.77.241", {0}),
        ("forward.deep", "100.66.77.242", {1}),
        ("forward.raced", "100.66.77.244", {0, 1}),
        ("missing", None, {0}),
    ]:
        name = f"{prefix}.{SPLIT_DOMAIN}"
        offsets = [log.stat().st_size for log in logs]
        address = socket.inet_aton(result) if result else None
        wait_until(lambda: dns_query(dns, name, 1, address, 0 if result else 3),
                   f"{label}: split DNS {name}", timeout=10)
        check_split_traces(name, peers, logs, offsets)
    print(f"{label}: split DNS used TCP and UDP, recovered truncation, selected the deeper route, "
          "raced two resolvers, and preserved NXDOMAIN", flush=True)


def exercise_global(label, dns, logs):
    for name, answer in [
        (f"forward.{GLOBAL_DOMAIN}", "100.66.77.248"),
        (f"truncate.{GLOBAL_DOMAIN}", "100.66.77.248"),
        ("forward.notsplit.mahoro.test", "100.66.77.248"),
        (f"absent.{GLOBAL_DOMAIN}", None),
    ]:
        offsets = [log.stat().st_size for log in logs]
        expected = socket.inet_aton(answer) if answer else None
        wait_until(lambda: dns_query(dns, name, 1, expected, 0 if answer else 3),
                   f"{label}: global DNS {name}", timeout=10)
        check_split_traces(name, {1}, logs, offsets)
    print(f"{label}: global DNS selected the configured peer, including suffix boundaries, "
          "UDP truncation and NXDOMAIN", flush=True)


def check_split_traces(name, peers, logs, offsets):
    for index, (log, offset) in enumerate(zip(logs, offsets)):
        traces = {line for line in log.read_bytes()[offset:].decode().splitlines()
                  if line.startswith("split DNS ")}
        expected = {f"split DNS {transport} {name}." for transport in ("udp", "tcp")} if index in peers else set()
        assert traces == expected, (log, traces, expected)


def exercise_split_records(label, dns, logs):
    cases = [
        ("text", 16, 0, b"\x05proof\x08peer-one"),
        ("mail.deep", 15, 1, (17, f"mx.deep.{SPLIT_DOMAIN}.")),
        ("_echo._tcp", 33, 0, (3, 21, 8443, f"service.{SPLIT_DOMAIN}.")),
    ]
    for identifier, (prefix, kind, peer, expected) in enumerate(cases, start=0x6A15):
        name = f"{prefix}.{SPLIT_DOMAIN}"
        offsets = [log.stat().st_size for log in logs]
        wait_until(lambda: check_split_record(dns, name, kind, identifier, expected),
                   f"{label}: split DNS type {kind} for {name}", timeout=10)
        check_split_traces(name, {peer}, logs, offsets)
    for prefix, kind in [("web.deep", 65), ("svc.deep", 64)]:
        name = f"{prefix}.{SPLIT_DOMAIN}"
        offsets = [log.stat().st_size for log in logs]
        dns_query(dns, name, kind, rcode=2)
        check_split_traces(name, set(), logs, offsets)
    print(f"{label}: TXT, MX and SRV preserved owner, class, TTL, ID and data. "
          "HTTPS and SVCB returned SERVFAIL without reaching either peer.", flush=True)


def exercise_search_split(label, dns, logs):
    for prefix, kind, check in [
        ("forward", 1, lambda name: dns_query(dns, name, 1, socket.inet_aton("100.66.77.245"))),
        ("text.deep", 16, lambda name: check_split_record(dns, name, 16, 0x6A18, b"\x06search\x08peer-two")),
    ]:
        name = f"{prefix}.{SEARCH_SPLIT_DOMAIN}"
        offsets = [log.stat().st_size for log in logs]
        wait_until(lambda: check(name), f"{label}: search/split DNS {name}/{kind}", timeout=10)
        check_split_traces(name, {1}, logs, offsets)

    for name, kind, expected, code in [
        (f"retained.{SEARCH_SPLIT_DOMAIN}", 1, socket.inet_aton("100.66.77.247"), 0),
        (f"absent.negative.{SEARCH_SPLIT_DOMAIN}", 1, None, 3),
        (f"absent.redirect.negative.{SEARCH_SPLIT_DOMAIN}", 1, None, 3),
        (f"absent.child.{DOMAIN}", 1, None, 3),
        ("1.77.66.100.in-addr.arpa", 12, b"\x04seed", 0),
        ("248.77.66.100.in-addr.arpa", 12, None, 3),
    ]:
        offsets = [log.stat().st_size for log in logs]
        dns_query(dns, name, kind, expected, code)
        check_split_traces(name, set(), logs, offsets)
    print(f"{label}: custom search and split suffixes coexist with protected MagicDNS, static, negative and IPv4 PTR answers",
          flush=True)


def exercise_ipv6(label, binary, work, first, identity, environment, logs, preference):
    controller = runpy.run_path(str(CASES / "controller-parity.py"))
    vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
    socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
    control, mixed, dns, bootstrap = controller["free_ports"](4)
    home = work / f"{label}-v6"
    home.mkdir(mode=0o700)
    fallback = home / "fallback.log"
    env = dict(os.environ) | environment | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    # A pure IPv6 profile must also reach the control plane over IPv6.
    origin = first[1].replace("127.0.0.1", "[::1]") if preference == "ipv6" else first[1]
    proxy = {
        "name": "IPv6", "type": "tailscale", "hostname": f"{label}-v6", "control-url": origin,
        "auth-key": first[2].read_text().strip(), "state-dir": "v6-state", "udp": True,
        "ip-version": preference, "accept-routes": False,
    }
    settings = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
        "proxies": [proxy], "rules": ["MATCH,IPv6"],
        "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "ipv6": True,
                "enhanced-mode": "redir-host", "nameserver": ["ts://IPv6"],
                "default-nameserver": [f"127.0.0.1:{bootstrap}"]},
    }
    document = json.dumps(settings)
    peer_address = identity["ipv6"]
    tcp = int(identity["tcp"].rsplit(":", 1)[1])
    udp = int(identity["udp6"].rsplit(":", 1)[1])
    assert peer_address == V6_PEER, (peer_address, V6_PEER)
    with contextlib.ExitStack() as stack:
        host_udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        host_udp.bind(("127.0.0.1", bootstrap))
        stack.enter_context(controller["daemon"](str(binary), document, control, mixed, home=home, env=env))
        status, _, reply = controller["request"](control, "PUT", "/configs", {"payload": document})
        assert status == 204, (label, status, reply)
        reverse = ipaddress.ip_address(peer_address).reverse_pointer
        wait_until(lambda: dns_query(dns, reverse, 12, b"\x04seed"), f"{label}: peer IPv6 PTR", timeout=20)
        owner = "forward.v6split.mahoro.test"
        offsets = [log.stat().st_size for log in logs]
        wait_until(lambda: dns_query(dns, owner, 28, socket.inet_pton(socket.AF_INET6, peer_address)),
                   f"{label}: IPv6 split DNS", timeout=20)
        check_split_traces(owner, {0}, logs, offsets)

        def tcp_echo(host):
            with vision["socks_tcp"](mixed, host, tcp) as stream:
                payload = (f"{label} IPv6 direct peer {host} ".encode()) * 180
                stream.sendall(payload)
                assert socks["read"](stream, len(payload)) == payload

        for host in [peer_address, "stream.v6split.mahoro.test"]:
            wait_until(lambda: tcp_echo(host), f"{label}: IPv6 TCP peer {host}", timeout=20)
        for host in [peer_address, "packet.v6split.mahoro.test"]:
            client = udp_association(stack, mixed, socks)
            header = b"\0\0\0"
            payload = f"{label} IPv6 peer {host}".encode()
            client.sendto(header + socks["target"](host, udp) + payload, ("127.0.0.1", mixed))
            packet = client.recvfrom(8192)[0]
            assert packet == header + socks["target"](peer_address, udp) + payload, (host, packet)
        assert not select.select([host_udp], [], [], 0.1)[0], "host bootstrap DNS was contacted"
    assert_no_fallback(fallback)
    print(f"{label}: {preference} overlay IPv6 PTR, simultaneous UDP/TCP split DNS, peer TCP and UDP by address and AAAA alias passed",
          flush=True)


def exercise_openvpn(label, binary, work, first, environment, peer_binary, transport, split,
                     recursive_dns, ipv6_overlay=False, dual_targets=False):
    vpn = runpy.run_path(str(CASES / "openvpn-outbound-parity.py"))
    wg = runpy.run_path(str(CASES / "wireguard-parity.py"))
    ctl, mixed, bootstrap = vpn["free_ports"](3)
    scratch = work / f"{label}-openvpn-{transport}"
    scratch.mkdir()
    fallback = scratch / "fallback.log"
    env = dict(os.environ) | environment | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    with contextlib.ExitStack() as stack:
        process, details = stack.enter_context(vpn["peer"](peer_binary, transport, scratch, "dns"))
        v4, v6 = details["targets"]
        assert (v4["ip"], v6["ip"]) == ("10.42.9.1", "fd42:9::1"), (v4, v6)
        targets = [("vpn", v4)]
        if dual_targets:
            targets.append(("vpn6", v6))
        config = vpn["make_config"](mixed, details, transport, None)
        config["proxies"][0].update({"remote-dns-resolve": True,
                                     "ip-version": "dual" if dual_targets else "ipv4",
                                     "ping": 0, "ping-restart": 0, "dns": ["ts://View"]})
        config["proxies"].append({
            "name": "View", "type": "tailscale", "hostname": f"{label}-vpn-{transport}",
            "control-url": first[1], "auth-key": first[2].read_text().strip(),
            "state-dir": "overlay-state", "ip-version": "ipv4", "accept-routes": False,
        })
        dns_guard = f"127.0.0.1:{bootstrap}"
        config["dns"] = {"enable": True, "ipv6": dual_targets,
                         "nameserver": [dns_guard], "default-nameserver": [dns_guard]}
        host_udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        host_udp.bind(("127.0.0.1", bootstrap))
        stack.enter_context(vpn["daemon"](binary, json.dumps(config), ctl, mixed, home=scratch, env=env))
        vpn["reload"](ctl, config)

        def echo(hostname, destination):
            with vpn["socks_tcp"](mixed, hostname, destination["tcp"]) as stream:
                vpn["echo_tcp"](stream, b"Tailscale authoritative DNS selects the OpenVPN endpoint")

        echo(v4["ip"], v4)
        assert vpn["line"](process) == "authenticated"
        domains = [DOMAIN]
        if split:
            domains.append(SPLIT_DOMAIN)
        if recursive_dns:
            domains.append(GLOBAL_DOMAIN)
        if ipv6_overlay:
            domains.append("v6split.mahoro.test")
        for prefix, target in targets:
            for domain in domains:
                name = f"{prefix}.{domain}"
                if ipv6_overlay:
                    logs = [work / "seed.log", work / "seed-deep.log"]
                    positions = [log.stat().st_size for log in logs]
                wait_until(lambda: echo(name, target), f"{label} OpenVPN {transport} Tailscale DNS for {name}")
                wg["check_udp"](mixed, [dict(target, ip=name, answer=target["ip"])])
                if ipv6_overlay:
                    expected = {DOMAIN: set(), SPLIT_DOMAIN: {0}, GLOBAL_DOMAIN: {1}, "v6split.mahoro.test": {0}}
                    check_split_traces(name, expected[domain], logs, positions)
        peer_log = scratch / f"peer-{transport}.log"
        assert not any(line.startswith("dns ") for line in peer_log.read_text().splitlines())
        assert not select.select([host_udp], [], [], 0.1)[0], "host bootstrap DNS was contacted"
    assert not fallback.exists() or not fallback.read_text().strip(), (label, fallback.read_text())
    families = "IPv4/IPv6" if dual_targets else "IPv4"
    print(f"{label}: {transport.upper()} OpenVPN resolves named Tailscale DNS for {families} TCP/UDP "
          "without other DNS", flush=True)


def directory_locked(path):
    import fcntl

    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(fd)


def exercise_directory_ownership(label, binary, work, first, identity, environment):
    controller = runpy.run_path(str(CASES / "controller-parity.py"))
    scope = work / f"{label}-lease"
    scope.mkdir()
    shared = scope / "shared-state"
    failure = scope / "failed-state"
    sentinel = scope / "unrelated.txt"
    sentinel.write_bytes(b"unrelated private fixture state")
    environment |= {"SAFE_PATHS": os.pathsep.join(map(str, (shared, failure)))}
    seed = f"seed.{DOMAIN}"
    answer = socket.inet_aton(identity["ipv4"])

    def launch(stack, suffix, state, *, alias=None, auth=None, same_process_competitor=False):
        home = scope / suffix
        home.mkdir()
        control, mixed, dns, bootstrap = controller["free_ports"](4)
        proxy = {
            "name": alias or "Overlay", "type": "tailscale", "hostname": f"{label}-{state.name}",
            "control-url": first[1], "state-dir": str(state),
            "auth-key": first[2].read_text().strip() if auth is None else auth,
            "ip-version": "ipv4", "accept-routes": False, "udp": True,
        }
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning", "ipv6": True,
            "proxies": [proxy], "rules": [f"MATCH,{proxy['name']}"],
            "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "enhanced-mode": "redir-host",
                    "nameserver": [f"ts://{proxy['name']}"],
                    "default-nameserver": [f"127.0.0.1:{bootstrap}"]},
        }
        if same_process_competitor:
            settings["proxies"].append({**proxy, "name": "AlsoConfigured", "hostname": f"{label}-duplicate"})
            settings["dns"]["nameserver-policy"] = {f"static.{DOMAIN}": ["ts://AlsoConfigured"]}
        fallback = home / "fallback.log"
        env = environment | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        document = json.dumps(settings)
        stack.enter_context(controller["daemon"](str(binary), document, control, mixed, home=home, env=env))
        status, _, reply = controller["request"](control, "PUT", "/configs", {"payload": document})
        assert status == 204, (label, suffix, reply)
        stack.callback(lambda: assert_no_fallback(fallback))
        return control, dns, mixed, settings

    with contextlib.ExitStack() as contender:
        with contextlib.ExitStack() as owner:
            _, dns, _, _ = launch(owner, "owner", shared, same_process_competitor=True)
            wait_until(lambda: dns_query(dns, seed, 1, answer), f"{label}: directory owner DNS")
            assert directory_locked(shared)
            key_file = shared / "keys.json"
            keys = key_file.read_bytes()
            dns_query(dns, f"static.{DOMAIN}", 1, rcode=2)
            dns_query(dns, seed, 1, answer)

            _, new_dns, _, _ = launch(contender, "other-process", shared, alias="OtherConfig")
            dns_query(new_dns, seed, 1, rcode=2)
            assert directory_locked(shared)
            assert key_file.read_bytes() == keys
            dns_query(dns, seed, 1, answer)
        wait_until(lambda: dns_query(new_dns, seed, 1, answer), f"{label}: directory handed to contender")
        assert key_file.read_bytes() == keys
    print(f"{label}: one state owner per path within and across processes, with reuse after release", flush=True)

    vision = runpy.run_path(str(CASES / "vless-vision-parity.py"))
    socks = runpy.run_path(str(CASES / "socks-udp-parity.py"))
    with contextlib.ExitStack() as stack:
        control, dns, mixed, settings = launch(stack, "changed-config", shared)
        wait_until(lambda: dns_query(dns, seed, 1, answer), f"{label}: first generation DNS")
        port = int(identity["tcp"].rsplit(":", 1)[1])
        with vision["socks_tcp"](mixed, seed, port) as old:
            payload = b"old generation stays alive until last stream closes"
            old.sendall(payload)
            assert socks["read"](old, len(payload)) == payload
            settings["proxies"][0]["udp"] = False
            status, _, reply = controller["request"](control, "PUT", "/configs",
                                                      {"payload": json.dumps(settings)})
            assert status == 204, (label, reply)
            _, _, listed = controller["request"](control, "GET", "/proxies")
            assert listed["proxies"]["Overlay"]["udp"] is False, listed
            dns_query(dns, seed, 1, rcode=2)
            assert directory_locked(shared)
            old.sendall(payload)
            assert socks["read"](old, len(payload)) == payload
        wait_until(lambda: dns_query(dns, seed, 1, answer), f"{label}: changed generation takes state")
        assert key_file.read_bytes() == keys
    print(f"{label}: changed same-name reload waits for the live generation to release its directory",
          flush=True)

    cli = first[4]
    user = cli("users", "create", f"{label}-expired")
    expired = cli("preauthkeys", "create", "--user", str(user["id"]), "--expiration", "20m")
    cli("preauthkeys", "expire", "--id", str(expired["id"]))
    with contextlib.ExitStack() as stack:
        failed_control, failed_dns, _, _ = launch(stack, "failed", failure, auth=expired["key"])
        dns_query(failed_dns, seed, 1, rcode=2)

        def failed_start_released():
            assert (failure / "keys.json").is_file(), "failed request never started the device"
            assert not directory_locked(failure), "failed startup still owns state"

        wait_until(failed_start_released, f"{label}: failed startup releases state", timeout=38)
        assert controller["request"](failed_control, "GET", "/configs")[0] == 200
        _, recovered_dns, _, _ = launch(stack, "recovered", failure)
        wait_until(lambda: dns_query(recovered_dns, seed, 1, answer), f"{label}: valid launch takes released failed state")
    assert sentinel.read_bytes() == b"unrelated private fixture state"
    print(f"{label}: expired authentication released state while the failed daemon stayed live", flush=True)


def assert_no_fallback(path):
    assert not path.exists() or not path.read_text().strip(), path


def validate_only(label, binary):
    with tempfile.TemporaryDirectory(prefix="mahoro-private-node-") as path:
        home = Path(path)
        fallback = home / "fallback.log"
        env = dict(os.environ, RUST_ANYTHING_MODE="native", RUST_ANYTHING_FALLBACK_LOG=str(fallback))
        for key in ("SAFE_PATHS", "SKIP_SAFE_PATH_CHECK"):
            env.pop(key, None)
        alpha, beta = [
            {"name": name, "type": "tailscale", "hostname": f"local-{name.lower()}",
             "control-url": f"https://{address}:9443", "auth-key": "fixture",
             "state-dir": f"state-{name.lower()}", "ip-version": family, "udp": True}
            for name, address, family in [("Alpha", "127.0.0.1", "ipv4"), ("Beta", "[::1]", "ipv6")]
        ]
        config_checks(label, binary, home, {
            "proxies": [alpha],
            "proxy-providers": {"local": {"type": "inline", "payload": [beta]}},
            "dns": {"enable": True, "ipv6": True, "nameserver": ["ts://Alpha"],
                    "nameserver-policy": {"dns.mahoro.test": ["tailscale://Beta"]}},
        }, env)
        assert_no_fallback(fallback)


def setup_network(ipv6_control=False):
    assert os.readlink("/proc/self/ns/net") != os.environ["MAHORO_TAIL_PARENT_NET"]
    for command_argv in (
        ["ip", "link", "set", "lo", "up"],
        ["ip", "link", "add", "probe-net", "type", "veth", "peer", "name", "probe-peer"],
        ["ip", "link", "set", "probe-net", "up"],
        ["ip", "link", "set", "probe-peer", "up"],
        ["ip", "addr", "add", f"{LOCAL_IP}/24", "dev", "probe-net"],
        *([["ip", "-6", "addr", "add", "fd53:ad00:f77::1/64", "dev", "probe-net", "nodad"]]
          if ipv6_control else []),
    ):
        command(command_argv, timeout=4)
    assert not subprocess.check_output(["ip", "route", "show", "default"], text=True)
    assert not subprocess.check_output(["ip", "-6", "route", "show", "default"], text=True)


def run_in_namespace(args):
    setup_network(args.ipv6_overlay == "ipv6")
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="tailnet-parity-", dir=args.work))
    print(f"Private replay files in {work}", flush=True)
    with contextlib.ExitStack() as stack:
        socket_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-tail-", dir="/tmp")))
        contexts = [
            stack.enter_context(local_headscale(
                work, args.headscale, marker, socket_dir / f"headscale-{index}.sock",
                {
                    SPLIT_DOMAIN: ["100.66.77.1"],
                    **({"v6split.mahoro.test": [V6_PEER]} if args.ipv6_overlay else {}),
                    f"deep.{SPLIT_DOMAIN}": ["100.66.77.2"],
                    f"raced.{SPLIT_DOMAIN}": ["100.66.77.1", "100.66.77.2"],
                    f"outside.{SPLIT_DOMAIN}": [LOCAL_IP],
                    f"encrypted.{SPLIT_DOMAIN}": ["https://100.66.77.1/dns-query"],
                    f"invalid.{SPLIT_DOMAIN}": ["100.66.77.247"],
                    **({
                        SEARCH_SPLIT_DOMAIN: ["100.66.77.2"],
                        f"negative.{SEARCH_SPLIT_DOMAIN}": [],
                        f"redirect.negative.{SEARCH_SPLIT_DOMAIN}": ["100.66.77.2"],
                        f"outside.{SEARCH_SPLIT_DOMAIN}": [LOCAL_IP],
                        f"invalid.{SEARCH_SPLIT_DOMAIN}": ["100.66.77.247"],
                        f"child.{DOMAIN}": ["100.66.77.2"],
                        "77.66.100.in-addr.arpa": ["100.66.77.2"],
                    } if args.split_search else {}),
                } if args.split_dns and index == 0 else None,
                args.split_search and index == 0,
                ["100.66.77.2"] if args.global_dns and index == 0 else None,
                dual_control=args.ipv6_overlay == "ipv6",
            ))
            for index, marker in enumerate(["100.66.77.250", "100.66.77.251"])
        ]
        first = contexts[0]

        def start_seed(name):
            path = work / f"{name}.log"
            log = stack.enter_context(path.open("wb"))
            child = subprocess.Popen(
                [args.peer, first[0] / f"{name}-state", first[1], name, first[2]],
                env=first[3] | ({"MAHORO_TAIL_SPLIT_DNS": "1"} if args.split_dns else {})
                | ({"MAHORO_TAIL_IPV6": "1"} if args.ipv6_overlay else {}),
                stdout=subprocess.PIPE, stderr=log, text=True,
            )
            stack.callback(stop, child)
            return read_text_from(child, 40), path

        seed, seed_log = start_seed("seed")
        split_logs = None
        if args.split_dns:
            deep, deep_log = start_seed("seed-deep")
            assert (seed["ipv4"], deep["ipv4"]) == ("100.66.77.1", "100.66.77.2"), (seed, deep)
            split_logs = [seed_log, deep_log]
        ca = work / "private-control-ca-bundle.pem"
        ca.write_bytes(b"".join(Path(context[3]["SSL_CERT_FILE"]).read_bytes() for context in contexts))
        env = {"SSL_CERT_FILE": str(ca), "TS_RS_EXTRA_CA_PEM": str(ca),
               "TS_RS_EXPERIMENT": "this_is_unstable_software", "TS_NO_LOGS_NO_SUPPORT": "true",
               "RUST_ANYTHING_ORIGINAL_BASE": str(args.original)}
        for label in ["original", "native", "front"]:
            binary = getattr(args, label)
            if binary:
                exercise(label, binary, work, contexts, seed, dict(os.environ) | env,
                         args.lifecycle, args.provider_dns, split_logs, args.split_search, args.global_dns)
                if args.ipv6_overlay:
                    exercise_ipv6(label, binary, work, first, seed, env, split_logs, args.ipv6_overlay)
                if args.lifecycle and label != "original":
                    exercise_directory_ownership(label, binary, work, first, seed, dict(os.environ) | env)
                if args.openvpn_peer:
                    for transport in ("tcp", "udp"):
                        exercise_openvpn(label, binary, work, first, env, args.openvpn_peer, transport,
                                         args.split_dns, args.global_dns, args.ipv6_overlay,
                                         dual_targets=bool(args.ipv6_overlay))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ["original", "headscale", "peer", "work", "native", "front", "openvpn-peer"]:
        parser.add_argument(f"--{flag}", type=Path)
    parser.add_argument("--validate-only", action="store_true",
                        help="Test opt-in --native and/or --front configuration without starting a node.")
    parser.add_argument("--lifecycle", action="store_true")
    parser.add_argument("--provider-dns", action="store_true",
                        help="Select the second private instance from an inline provider.")
    parser.add_argument("--split-dns", action="store_true",
                        help="Exercise explicit split DNS over authenticated tailnet peers.")
    parser.add_argument("--split-search", action="store_true",
                        help="Advertise one explicit split suffix as a DNS search domain.")
    parser.add_argument("--global-dns", action="store_true",
                        help="Use the second private peer as a recursive resolver outside explicit routes.")
    parser.add_argument("--ipv6-overlay", nargs="?", const="dual",
                        choices=["dual", "ipv4-prefer", "ipv6-prefer", "ipv6"],
                        help="Exercise peer IPv6 traffic and a split resolver on the IPv6 overlay.")
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.validate_only:
        if not (args.native or args.front):
            parser.error("--validate-only requires --native and/or --front")
        for label in ("native", "front"):
            if binary := getattr(args, label):
                validate_only(label, binary.resolve(strict=True))
        return
    if not all([args.original, args.headscale, args.peer, args.work]):
        parser.error("live tests require --original, --headscale, --peer and --work")
    if args.ipv6_overlay:
        args.split_dns = True
    if (args.split_search or args.global_dns) and not args.split_dns:
        parser.error("--split-search and --global-dns require --split-dns")
    for key in ["original", "native", "front", "headscale", "peer", "openvpn_peer", "work"]:
        value = getattr(args, key)
        if value:
            setattr(args, key, value.resolve(strict=True))
    if args.in_namespace:
        run_in_namespace(args)
    else:
        environment = dict(os.environ) | {"MAHORO_TAIL_PARENT_NET": os.readlink("/proc/self/ns/net")}
        command(["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                 *sys.argv[1:], "--in-namespace"], env=environment, timeout=320)


if __name__ == "__main__":
    main()
