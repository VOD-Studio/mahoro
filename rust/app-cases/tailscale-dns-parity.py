#!/usr/bin/env python3
"""Compare private Headscale resolver selection with all network access isolated.

Build the local DNS server from reference/mihomo with
    go build -o /var/tmp/mahoro-tail-dns ../../rust/app-cases/fixtures/tailscale/dns/main.go

The test puts mock resolver addresses on a private loopback interface. No default
route is installed and the test CA is confined to processes in this replay.
"""
import argparse
import contextlib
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
import urllib.parse

CASES = Path(__file__).resolve().parent
tail = runpy.run_path(str(CASES / "tailscale-private-parity.py"))
controller = runpy.run_path(str(CASES / "controller-parity.py"))
LOCAL_IP = tail["LOCAL_IP"]
command = tail["command"]


def mock_certificate(home):
    key = home / "resolver.key"
    csr = home / "resolver.csr"
    cert = home / "resolver.pem"
    options = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    command(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
             "-subj", "/CN=Offline resolver fixture", "-keyout", key, "-out", csr,
             "-addext", "subjectAltName=DNS:dns.google,DNS:cloudflare-dns.com,DNS:dns.mullvad.net,"
                        "DNS:dns.nextdns.io,DNS:dns.controld.com",
             "-addext", "basicConstraints=critical,CA:false", "-addext", "extendedKeyUsage=serverAuth"],
            **options)
    command(["openssl", "x509", "-req", "-days", "1", "-sha256", "-CAcreateserial",
             "-in", csr, "-CA", home / "ca.pem", "-CAkey", home / "ca.key",
             "-copy_extensions", "copy", "-out", cert], **options)
    return cert, key


def check_local_records(dns, label, magic):
    static = "static.peers.mahoro.test"
    for name, qtype, raw in [
        ("retained.search.mahoro.test", 1, socket.inet_aton("100.66.77.247")),
        ("manual.host.mahoro.test", 1, socket.inet_aton("100.66.77.249")),
        ("manual.host.mahoro.test", 28, socket.inet_pton(socket.AF_INET6, "fd53:abcd::99")),
        ("magicdns.localhost-tailscale-daemon", 1, socket.inet_aton("100.100.100.100")),
        ("magicdns.localhost-tailscale-daemon", 28, socket.inet_pton(socket.AF_INET6, "fd7a:115c:a1e0::53")),
        ("100.100.100.100.in-addr.arpa", 12, b"\x08magicdns"),
        ("249.77.66.100.in-addr.arpa", 12, b"\x06manual"),
        (ipaddress.ip_address("fd53:abcd::99").reverse_pointer, 12, b"\x06manual"),
    ]:
        tail["dns_query"](dns, name, qtype, raw)

    for qtype in (2, 6, 13):
        tail["dns_query"](dns, static, qtype, rcode=4)
    for qtype in (5, 14, 15, 16, 33, 41):
        tail["dns_query"](dns, static, qtype)
    for qtype in (11, 64, 65, 255):
        tail["dns_query"](dns, static, qtype, rcode=2)
    for qtype in (2, 5, 6, 13, 14, 15, 16, 28, 33, 41):
        tail["dns_query"](dns, "record.split.mahoro.test", qtype)
    missing = "unknown.peers.mahoro.test"
    if magic:
        for name, zone in [(missing, "peers.mahoro.test."), ("248.77.66.100.in-addr.arpa", "66.100.in-addr.arpa.")]:
            kind = 12 if name.endswith(".arpa") else 1
            wire = tail["dns_reply"](dns, name, kind, 3, 0xBEEF)
            assert struct.unpack_from("!4H", wire, 4) == (1, 0, 1, 0), wire.hex()
            _, offset = tail["wire_name"](wire, 12)
            owner, offset = tail["wire_name"](wire, offset + 4)
            rrtype, rrclass, ttl, size = struct.unpack_from("!HHIH", wire, offset)
            # Headscale also advertises individual reverse routes. The Go
            # resolver uses the first matching local zone in map order.
            zones = {zone, name + "."} if kind == 12 else {zone}
            assert owner in zones and (rrtype, rrclass) == (6, 1) and 8 <= ttl <= 10, wire.hex()
            assert offset + 10 + size == len(wire), wire.hex()
            ns, offset = tail["wire_name"](wire, offset + 10)
            mbox, offset = tail["wire_name"](wire, offset)
            assert ns == mbox == owner, wire.hex()
            assert struct.unpack_from("!4I", wire, offset + 4) == (10, 10, 10, 10), wire.hex()
    else:
        tail["dns_query"](dns, missing, 1, socket.inet_aton("100.66.77.212"))
    print(f"{label}: MagicDNS {'on' if magic else 'off'}, static A/AAAA/PTR and local versus forwarded records passed",
          flush=True)


def exercise(label, binary, work, context, env, log, magic):
    ctl, mixed, dns, guard = controller["free_ports"](4)
    home = work / label
    home.mkdir(mode=0o700)
    fallback = home / "fallback.log"
    env = dict(os.environ) | env | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    config = {
        "mixed-port": mixed, "log-level": "silent", "rules": ["MATCH,DIRECT"],
        "proxies": [{"name": "private", "type": "tailscale", "hostname": f"resolver-{label}",
                     "control-url": context[1], "auth-key": context[2].read_text().strip(),
                     "state-dir": "state", "accept-routes": False, "ip-version": "ipv4"}],
        "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "enhanced-mode": "redir-host", "ipv6": True,
                "nameserver": ["ts://private"], "default-nameserver": [f"127.0.0.1:{guard}"]},
    }
    offset = log.stat().st_size
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bootstrap:
        bootstrap.bind(("127.0.0.1", guard))
        document = json.dumps(config)
        with controller["daemon"](str(binary), document, ctl, mixed, home=home, env=env):
            status, _, result = controller["request"](ctl, "PUT", "/configs", {"payload": document})
            assert status == 204, result
            for name, answer in [
                ("static.peers.mahoro.test", "100.66.77.250"),
                ("first.split.mahoro.test", "100.66.77.213"),
                ("second.split.mahoro.test", "100.66.77.213"),
                ("compressed.split.mahoro.test", "100.66.77.213"),
                ("members.split.mahoro.test", "100.66.77.213"),
                ("moved.split.mahoro.test", "100.66.77.213"),
                ("temporary.split.mahoro.test", "100.66.77.213"),
                ("see-other.split.mahoro.test", "100.66.77.213"),
                ("forward.search.mahoro.test", "100.66.77.213"),
                ("auto.upgrade.mahoro.test", "100.66.77.213"),
                ("fallback.upgrade.mahoro.test", "100.66.77.211"),
                ("forward.next.mahoro.test", "100.66.77.212"),
                ("forward.control.mahoro.test", "100.66.77.212"),
                ("first.global.mahoro.test", "100.66.77.212"),
                ("second.global.mahoro.test", "100.66.77.212"),
                ("compressed.global.mahoro.test", "100.66.77.212"),
                ("members.global.mahoro.test", "100.66.77.212"),
                ("found.global.mahoro.test", "100.66.77.212"),
                ("permanent.global.mahoro.test", "100.66.77.212"),
                ("absent.global.mahoro.test", None),
                ("forward.lan.mahoro.test", "100.66.77.211"),
                ("truncate.lan.mahoro.test", "100.66.77.211"),
            ]:
                address = socket.inet_aton(answer) if answer else None
                tail["wait_until"](lambda: tail["dns_query"](dns, name, 1, address, 0 if answer else 3),
                                   f"{label}: resolver {name}", timeout=15)
            check_local_records(dns, label, magic)
            for name in ["unavailable.split.mahoro.test", "wrong-type.global.mahoro.test",
                         "bad-compression.global.mahoro.test", "bad-compression.split.mahoro.test",
                         "cycle.global.mahoro.test", "foreign.split.mahoro.test",
                         "blocked.name.mahoro.test", "blocked.legacy.mahoro.test",
                         "blocked.custom.mahoro.test", "blocked.tls.mahoro.test"]:
                tail["dns_query"](dns, name, 1, rcode=2)
            assert not select.select([bootstrap], [], [], 0.15)[0], "bootstrap server was contacted"
    lines = log.read_bytes()[offset:].decode().splitlines()
    plain = {line for line in lines if line.startswith("plain ")}
    expected = {f"plain {protocol} {server} {name}." for protocol in ("udp", "tcp") for server, name in [
        (LOCAL_IP, "forward.lan.mahoro.test"), (LOCAL_IP, "truncate.lan.mahoro.test"),
        ("8.8.8.8", "fallback.upgrade.mahoro.test"), ("8.8.4.4", "fallback.upgrade.mahoro.test"),
    ]}
    assert plain == expected, (plain, expected)
    doh = [json.loads(line[4:]) for line in lines if line.startswith("doh ")]
    assert doh, lines
    forwarded = {item["type"] for item in doh if item["name"] == "record.split.mahoro.test."}
    assert forwarded == {2, 5, 6, 13, 14, 15, 16, 28, 33, 41}, forwarded
    assert all(item["name"] != "static.peers.mahoro.test." for item in doh), doh
    remotes, redirects, hops = {}, set(), set()
    for item in doh:
        suffix = item["name"].split(".", 1)[1]
        host, major, path = {
            "split.mahoro.test.": ("dns.google", 2, "/dns-query"),
            "search.mahoro.test.": ("dns.google", 2, "/dns-query"),
            "upgrade.mahoro.test.": ("dns.google", 2, "/dns-query"),
            "next.mahoro.test.": ("dns.nextdns.io", 2, "/0abc01/client"),
            "control.mahoro.test.": ("dns.controld.com", 2, "/client"),
            "global.mahoro.test.": ("cloudflare-dns.com", 1, "/dns-query"),
            "peers.mahoro.test.": ("cloudflare-dns.com", 1, "/dns-query"),
        }[suffix]
        assert item["host"] == item["sni"] == host and item["proto"] == major, item
        target = urllib.parse.urlsplit(item["path"])
        key = item["name"].split(".", 1)[0]
        method = "POST"
        if target.path == "/follow":
            redirects.add(key)
            assert item["referer"] == f"https://{host}/dns-query", item
            if key in ("moved", "found", "see-other"):
                method = "GET"
                assert urllib.parse.parse_qs(target.query)["dns"], item
            else:
                assert not target.query, item
        elif key == "cycle":
            hops.add(int(urllib.parse.parse_qs(target.query).get("hop", ["0"])[0]))
        else:
            assert target.path == path, item
        assert item["method"] == method, item
        if host == "dns.nextdns.io":
            # Headscale personalizes this URL with the assigned node address.
            params = urllib.parse.parse_qs(target.query)
            assert params["device_name"] == [f"resolver-{label}"] and params["device_model"] == ["linux"], item
            assert params["device_ip"][0].startswith("100.66.77."), item
        elif target.path != "/follow" and key != "cycle":
            assert not target.query, item
        assert item["content-type"] == ("application/dns-message" if method == "POST" else ""), item
        assert item["accept"] == "application/dns-message", item
        assert item["encoding"] == "gzip", item
        assert item["tls"] == 0x304 and item["rd"], item
        assert item["agent"] == "tailscaled/1.102.3-dev20261111-t0455d0d28", item
        if item["name"].split(".")[0] in ("first", "second"):
            remotes.setdefault(host, set()).add(item["remote"])
    assert len(remotes) == 2 and all(len(clients) == 1 for clients in remotes.values()), remotes
    assert redirects == {"moved", "found", "see-other", "temporary", "permanent"}, redirects
    assert hops == set(range(10)), hops
    tail["assert_no_fallback"](fallback)
    print(f"{label}: TLS 1.3 global and split DNS over HTTP/1.1 and HTTP/2, connection reuse, gzip, redirects, "
          "known IP upgrade and backup, NextDNS and ControlD profiles, local UDP/TCP, NXDOMAIN, bad status, "
          "media type, TLS version, hostname and unsupported endpoints passed", flush=True)


def run_isolated(args):
    assert os.readlink("/proc/self/ns/net") != os.environ["MAHORO_TAIL_PARENT_NET"]
    table = CASES.parents[1] / "crates/mahoro-outbound/src/outbound/tailscale/known_doh.txt"
    assert table.read_bytes() == subprocess.check_output([args.dns_peer, "--known"], timeout=5)
    for cmd in (
        ["ip", "link", "set", "lo", "up"],
        ["ip", "link", "add", "probe-net", "type", "veth", "peer", "name", "probe-peer"],
        ["ip", "link", "set", "probe-net", "up"],
        ["ip", "link", "set", "probe-peer", "up"],
        ["ip", "addr", "add", f"{LOCAL_IP}/24", "dev", "probe-net"],
        *(["ip", "addr", "add", ip + "/32", "dev", "lo"] for ip in
          ("8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9", "194.242.2.2", "45.90.28.0", "76.76.2.22")),
    ):
        command(cmd, timeout=5)
    for family in ("-4", "-6"):
        assert not subprocess.check_output(["ip", family, "route", "show", "default"])
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(prefix="tail-dns-", dir=args.work))
    print(f"Private resolver replay in {work}", flush=True)
    with contextlib.ExitStack() as stack:
        sockets = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-ts-", dir="/tmp")))
        context = stack.enter_context(tail["local_headscale"](
            work, args.headscale, "100.66.77.250", sockets / "control.sock",
            split={"split.mahoro.test": ["https://dns.google/dns-query"],
                   "search.mahoro.test": ["https://dns.google/dns-query"],
                   "upgrade.mahoro.test": ["8.8.8.8", "8.8.4.4"],
                   "next.mahoro.test": ["https://dns.nextdns.io/0abc01/client"],
                   "control.mahoro.test": ["https://dns.controld.com/client"],
                   "legacy.mahoro.test": ["https://dns.mullvad.net/dns-query"],
                   "name.mahoro.test": ["https://dns.quad9.net/dns-query"],
                   "custom.mahoro.test": ["https://100.66.77.1/dns-query"],
                   "tls.mahoro.test": ["tls://100.66.77.1"],
                   "lan.mahoro.test": [LOCAL_IP]},
            magic_dns=not args.no_magic_dns, extra_records=[
                {"name": "manual.host.mahoro.test", "type": "A", "value": "100.66.77.249"},
                {"name": "manual.host.mahoro.test", "type": "AAAA", "value": "fd53:abcd::99"},
            ],
            search_split=True, global_servers=["https://cloudflare-dns.com/dns-query"],
        ))
        cert, key = mock_certificate(context[0])
        path = work / "resolver.log"
        log = stack.enter_context(path.open("wb"))
        child = subprocess.Popen([args.dns_peer, cert, key, LOCAL_IP], text=True,
                                 stdout=subprocess.PIPE, stderr=log)
        stack.callback(tail["stop"], child)
        assert tail["read_text_from"](child, 8)["ready"]
        ca = context[3]["SSL_CERT_FILE"]
        env = {"SSL_CERT_FILE": ca, "TS_RS_EXTRA_CA_PEM": ca,
               "TS_RS_EXPERIMENT": "this_is_unstable_software", "TS_NO_LOGS_NO_SUPPORT": "true",
               "RUST_ANYTHING_ORIGINAL_BASE": str(args.original)}
        for label in ("original", "native", "front"):
            binary = getattr(args, label)
            if binary is None:
                continue
            exercise(label, binary, work, context, env, path, not args.no_magic_dns)
            if args.openvpn_peer:
                for carrier in ("tcp", "udp"):
                    offset = path.stat().st_size
                    tail["exercise_openvpn"](label, binary, work, context, env, args.openvpn_peer,
                                             carrier, True, True, dual_targets=True)
                    events = [json.loads(line[4:]) for line in path.read_bytes()[offset:].decode().splitlines()
                              if line.startswith("doh ")]
                    answers = {(item["name"], item["type"], item["host"], item["proto"]) for item in events}
                    expected = {(f"{prefix}.{suffix}.mahoro.test.", kind, host, protocol)
                                for prefix, kind in [("vpn", 1), ("vpn6", 28)]
                                for suffix, host, protocol in [("split", "dns.google", 2),
                                                               ("global", "cloudflare-dns.com", 1)]}
                    assert expected <= answers, (answers, expected)
                    assert all(item["name"].split(".", 1)[1] in {"split.mahoro.test.", "global.mahoro.test."}
                               for item in events), events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("original", "headscale", "dns-peer", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("native", "front", "openvpn-peer"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--no-magic-dns", action="store_true")
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.in_namespace:
        for key, value in vars(args).items():
            if isinstance(value, Path):
                setattr(args, key, value.resolve(strict=True))
        run_isolated(args)
    else:
        env = dict(os.environ) | {"MAHORO_TAIL_PARENT_NET": os.readlink("/proc/self/ns/net")}
        command(["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                 *sys.argv[1:], "--in-namespace"], env=env, timeout=360)


if __name__ == "__main__":
    main()
