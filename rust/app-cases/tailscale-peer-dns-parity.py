#!/usr/bin/env python3
"""Resolve global and split DNS through HTTP on actual encrypted tsnet links.

Build fixtures/tailscale/peer.go from the pinned Go module. Run with a local
Headscale 0.29.8 and opt-in native Tailscale binaries on Linux.
"""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import select
import socket
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
TAIL = runpy.run_path(str(CASES / "tailscale-private-parity.py"))
CTRL = runpy.run_path(str(CASES / "controller-parity.py"))
STREAM = runpy.run_path(str(CASES / "vless-vision-parity.py"))
V4, V6 = "100.66.77.1", TAIL["V6_PEER"]
ENDPOINTS = {
    "split.mahoro.test": f"http://{V4}:15354/split?route=first",
    "dual.mahoro.test": f"http://[{V6}]:15354/dual",
    "loopback.mahoro.test": "http://127.0.0.1:15354/group",
    "v6loop.mahoro.test": "http://[::1]:15354/group",
    "global.mahoro.test": f"http://{V4}:15354/global",
}


def exercise(label, binary, home, node, url, key, env, log):
    ctl, mixed, dns, bootstrap = CTRL["free_ports"](4)
    home.mkdir()
    fallback = home / "fallback.log"
    config = {
        "mode": "rule", "mixed-port": mixed, "ipv6": True, "log-level": "warning",
        "proxies": [{"name": "Private", "type": "tailscale", "hostname": f"peer-{label}", "udp": True,
                     "control-url": url, "state-dir": "state", "ip-version": "dual", "auth-key": key}],
        "rules": ["MATCH,Private"],
        "dns": {"enable": True, "listen": f"127.0.0.1:{dns}", "ipv6": True,
                "enhanced-mode": "redir-host", "nameserver": ["ts://Private"],
                "default-nameserver": [f"127.0.0.1:{bootstrap}"]},
    }
    offset = log.stat().st_size
    with ExitStack() as stack:
        guard = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        guard.bind(("127.0.0.1", bootstrap))
        stack.enter_context(CTRL["daemon"](binary, json.dumps(config), ctl, mixed, home=home,
                                         env=env | {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        query = TAIL["dns_query"]
        TAIL["wait_until"](lambda: query(dns, "static.peers.mahoro.test", 1,
                                       socket.inet_aton("100.66.77.250")), "node registration")
        TAIL["wait_until"](lambda: query(dns, "ready.split.mahoro.test", 1, socket.inet_aton(V4)),
                           f"{label} private DNS peer", timeout=20)
        for zone in ENDPOINTS:
            for subdomain in ("first", "second"):
                name = f"{subdomain}.{zone}"
                query(dns, name, 1, socket.inet_aton(V4))
            query(dns, f"first.{zone}", 1, socket.inet_aton(V4))
            query(dns, f"v6.{zone}", 28, socket.inet_pton(socket.AF_INET6, V6))
            query(dns, f"redirect.{zone}", 1, socket.inet_aton(V4))
            query(dns, f"absent.{zone}", 1, rcode=3)
            query(dns, f"unavailable.{zone}", 1, rcode=2)
        query(dns, "dual-hop.split.mahoro.test", 1, socket.inet_aton(V4))
        for code in ("refused", "servfail"):
            query(dns, f"{code}.race.mahoro.test", 1, rcode=2)
        query(dns, "transport.race.mahoro.test", 1, socket.inet_aton(V4))
        query(dns, "name.rejected.mahoro.test", 1, rcode=2)
        with STREAM["socks_tcp"](mixed, "stream.split.mahoro.test", int(node["tcp"].rsplit(":", 1)[1])) as tcp:
            tcp.sendall(b"registered peer")
            assert STREAM["read"](tcp, 15) == b"registered peer"
        if label != "original":
            # A retained strong reference from the HTTP pool would prevent a
            # changed generation from acquiring this device's state directory.
            config["proxies"][0]["udp"] = False
            status, _, _ = CTRL["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})
            assert status == 204, (label, status)
            TAIL["wait_until"](lambda: query(dns, "reloaded.split.mahoro.test", 1, socket.inet_aton(V4)),
                               f"{label} peer connection pool released on reload", timeout=30)
        assert not select.select([guard], [], [], 0.15)[0], "host bootstrap was contacted"
    traces = [json.loads(line[9:]) for line in log.read_bytes()[offset:].decode().splitlines()
              if line.startswith("peer-doh ")]
    for zone, endpoint in ENDPOINTS.items():
        events = [item for item in traces if item["name"].endswith(f".{zone}.")]
        assert len([item for item in events if item["name"] == f"first.{zone}."]) == 1, events
        assert len({item["remote"] for item in events if item["name"].split(".")[0] in ("first", "second")}) == 1
        paths = {item["path"] for item in events}
        expected = {"/" + endpoint.split("/", 3)[3], "/follow"}
        if zone == "split.mahoro.test":
            expected.add("/moved")
        assert paths == expected, paths
        for item in events:
            host = f"[{V6}]:15354" if item["path"] == "/moved" else endpoint.split("/")[2]
            assert item["host"] == host and item["method"] == "POST", item
            assert item["proto"] == 1 and item["rd"], item
            assert item["agent"] == "tailscaled/1.102.3-dev20261111-t0455d0d28", item
            assert item["accept"] == item["content-type"] == "application/dns-message", item
    racing = [item for item in traces if item["name"].endswith(".race.mahoro.test.")]
    for code in ("refused", "servfail", "transport"):
        assert {item["path"] for item in racing if item["name"].startswith(f"{code}.")} == {"/fast", "/slow"}, racing
    assert all("rejected" not in item["name"] and "static" not in item["name"] for item in traces)
    TAIL["assert_no_fallback"](fallback)
    print(f"{label}: global and split HTTP DNS over IPv4 and IPv6 tailnet peers, connection reuse, "
          "LAN DNS, cache, redirects, response races, errors and TCP through a resolved name passed", flush=True)


def run(args):
    TAIL["setup_network"]()
    os.umask(0o077)
    with ExitStack() as stack:
        scope = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-peer-dns-")))
        split = {zone: [url] for zone, url in ENDPOINTS.items() if not zone.startswith("global.")}
        split["race.mahoro.test"] = ["http://127.0.0.1:15354/fast", "http://127.0.0.1:15354/slow"]
        split["rejected.mahoro.test"] = ["http://invalid.mahoro.test:15354/dns-query"]
        server, url, keyfile, env, _ = stack.enter_context(TAIL["local_headscale"](
            scope, args.headscale.resolve(), "100.66.77.250", scope / "headscale.sock", split=split,
            global_servers=[ENDPOINTS["global.mahoro.test"]]))
        log = scope / "peer.log"
        seed = subprocess.Popen(
            [args.peer.resolve(), server / "seed-state", url, "seed", keyfile],
            env=env | {"MAHORO_TAIL_IPV6": "1", "MAHORO_TAIL_PEER_DOH": "1"},
            stdout=subprocess.PIPE, stderr=stack.enter_context(log.open("wb")), text=True)
        stack.callback(TAIL["stop"], seed)
        node = TAIL["read_text_from"](seed, 45)
        assert (node["ipv4"], node["ipv6"]) == (V4, V6)
        settings = {"SSL_CERT_FILE": env["SSL_CERT_FILE"], "TS_RS_EXTRA_CA_PEM": env["SSL_CERT_FILE"],
                    "TS_RS_EXPERIMENT": "this_is_unstable_software", "TS_NO_LOGS_NO_SUPPORT": "true"}
        for label in ("original", "native", "front"):
            if binary := getattr(args, label):
                exercise(label, binary.resolve(), scope / label, node, url, keyfile.read_text().strip(),
                         settings, log)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("headscale", "peer", "original", "native", "front"):
        parser.add_argument(f"--{flag}", type=Path, required=flag in ("headscale", "peer", "original"))
    parser.add_argument("--in-namespace", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.in_namespace:
        run(args)
    else:
        subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable, __file__,
                        *sys.argv[1:], "--in-namespace"], check=True, timeout=260,
                       env=dict(os.environ, MAHORO_TAIL_PARENT_NET=os.readlink("/proc/self/ns/net")))


if __name__ == "__main__":
    main()
