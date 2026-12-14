#!/usr/bin/env python3
"""Compare private Headscale resolver selection with all network access isolated.

Build the local DNS server from reference/mihomo with
    go build -o /var/tmp/mahoro-tail-dns ../../rust/app-cases/fixtures/tailscale/dns/main.go

The test puts mock resolver addresses on a private loopback interface. No default
route is installed and the test CA is confined to processes in this replay.
"""
import argparse
import contextlib
import json
import os
from pathlib import Path
import runpy
import select
import socket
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


def exercise(label, binary, work, context, env, log):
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
        "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "enhanced-mode": "redir-host",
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
                ("forward.search.mahoro.test", "100.66.77.213"),
                ("auto.upgrade.mahoro.test", "100.66.77.213"),
                ("fallback.upgrade.mahoro.test", "100.66.77.211"),
                ("forward.next.mahoro.test", "100.66.77.212"),
                ("forward.control.mahoro.test", "100.66.77.212"),
                ("first.global.mahoro.test", "100.66.77.212"),
                ("second.global.mahoro.test", "100.66.77.212"),
                ("absent.global.mahoro.test", None),
                ("forward.lan.mahoro.test", "100.66.77.211"),
                ("truncate.lan.mahoro.test", "100.66.77.211"),
            ]:
                address = socket.inet_aton(answer) if answer else None
                tail["wait_until"](lambda: tail["dns_query"](dns, name, 1, address, 0 if answer else 3),
                                   f"{label}: resolver {name}", timeout=15)
            for name in ["unavailable.split.mahoro.test", "wrong-type.global.mahoro.test",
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
    remotes = {}
    for item in doh:
        suffix = item["name"].split(".", 1)[1]
        host, major, path = {
            "split.mahoro.test.": ("dns.google", 2, "/dns-query"),
            "search.mahoro.test.": ("dns.google", 2, "/dns-query"),
            "upgrade.mahoro.test.": ("dns.google", 2, "/dns-query"),
            "next.mahoro.test.": ("dns.nextdns.io", 2, "/0abc01/client"),
            "control.mahoro.test.": ("dns.controld.com", 2, "/client"),
            "global.mahoro.test.": ("cloudflare-dns.com", 1, "/dns-query"),
        }[suffix]
        assert item["host"] == item["sni"] == host and item["proto"] == major, item
        target = urllib.parse.urlsplit(item["path"])
        assert item["method"] == "POST" and target.path == path, item
        if host == "dns.nextdns.io":
            # Headscale personalizes this URL with the assigned node address.
            params = urllib.parse.parse_qs(target.query)
            assert params["device_name"] == [f"resolver-{label}"] and params["device_model"] == ["linux"], item
            assert params["device_ip"][0].startswith("100.66.77."), item
        else:
            assert not target.query, item
        assert item["content-type"] == item["accept"] == "application/dns-message", item
        assert item["tls"] == 0x304 and item["rd"], item
        assert item["agent"] == "tailscaled/1.102.3-dev20261111-t0455d0d28", item
        if item["name"].split(".")[0] in ("first", "second"):
            remotes.setdefault(host, set()).add(item["remote"])
    assert len(remotes) == 2 and all(len(clients) == 1 for clients in remotes.values()), remotes
    tail["assert_no_fallback"](fallback)
    print(f"{label}: TLS 1.3 global and split DNS over HTTP/1.1 and HTTP/2, connection reuse, "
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
            exercise(label, binary, work, context, env, path)
            if args.openvpn_peer:
                for carrier in ("tcp", "udp"):
                    tail["exercise_openvpn"](label, binary, work, context, env, args.openvpn_peer,
                                             carrier, True, True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("original", "headscale", "dns-peer", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    for key in ("native", "front", "openvpn-peer"):
        parser.add_argument("--" + key, type=Path)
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
