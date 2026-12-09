#!/usr/bin/env python3
"""Compare ShadowQUIC listener statistics, fallback routing and reload with pinned mihomo."""

import argparse
from contextlib import contextmanager, ExitStack
import json
from pathlib import Path
import runpy
import select
import socketserver
import subprocess
import tempfile


carrier = runpy.run_path(str(Path(__file__).resolve().with_name("shadowquic-carrier-parity.py")))
outbound = runpy.run_path(str(Path(__file__).resolve().with_name("shadowquic-outbound-parity.py")))
daemon, free_ports, serving = (carrier[name] for name in ("daemon", "free_ports", "serving"))
LOOPBACK, USER, PASSWORD = (carrier[name] for name in ("LOOPBACK", "USER", "PASSWORD"))
request, snapshot = (carrier["socks"][name] for name in ("request", "snapshot"))


@contextmanager
def cover_listener(probe, version, certificate):
    with subprocess.Popen([probe, "cover-listener", version, certificate],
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
        subprocess.run([probe, "stats", version, peer, str(target), PASSWORD], check=True, timeout=6)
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


def verify_version_probe(probe, binary, original, version, target, negotiate):
    other = "v2" if version == "v1" else "v1"
    with tempfile.TemporaryDirectory(prefix="shadowquic-version-probe-") as directory, ExitStack() as stack:
        certificate = str(Path(directory, "cover.der"))
        cover = stack.enter_context(cover_listener(probe, version if negotiate else other, certificate))
        ctl, mixed, inbound = free_ports(3)
        listener = {"name": "Relay", "type": "shadowquic", "listen": LOOPBACK, "port": inbound,
                    "quic-versions": [version], "users": [{"username": USER, "password": PASSWORD}],
                    "jls-upstream": {"addr": f"{LOOPBACK}:{cover}", "sni": "localhost"}}
        config = {"mixed-port": mixed, "mode": "rule", "log-level": "warning", "listeners": [listener],
                  "rules": [f"IN-USER,{USER},DIRECT", f"DST-PORT,{cover},DIRECT", "MATCH,REJECT"]}
        log = Path(directory, "fallback.log")
        stack.enter_context(daemon(binary, json.dumps(config), ctl, mixed,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}))
        if negotiate:
            client_ctl, client_mixed = free_ports(2)
            proxy = {"name": "Peer", "type": "shadowquic", "server": LOOPBACK, "port": inbound,
                     "username": USER, "password": PASSWORD, "sni": "localhost",
                     "quic-versions": [other, version]}
            client = {"mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
                      "rules": ["MATCH,Peer"], "proxies": [proxy]}
            stack.enter_context(daemon(original, json.dumps(client), client_ctl, client_mixed))
            address = carrier["socks"]["target"](LOOPBACK, target)
            with outbound["tunnel"](client_mixed, address) as stream:
                outbound["exchange_tcp"](stream, b"JLS after upstream version negotiation")
                connections = snapshot(ctl)["connections"] or []
                assert any(row["metadata"]["inboundUser"] == USER for row in connections), connections
        else:
            subprocess.run([probe, "cover-client", other, f"{LOOPBACK}:{inbound}", certificate],
                           check=True, timeout=6)
        connections = snapshot(ctl)["connections"] or []
        assert any(row["metadata"]["destinationPort"] == str(cover) and
                   row["metadata"]["type"] == "Inner" for row in connections), connections
        assert not log.exists() or not log.read_bytes(), log
    result = "upstream Version Negotiation followed by JLS" if negotiate else "ordinary QUIC upstream"
    print(f"{binary}: {other} probe to {version} listener, {result} passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    parser.add_argument("--probe", default="target/quinn-proto-jls/debug/mahoro-shadowquic-carrier-probe")
    parser.add_argument("--version-probes", action="store_true", help="include locally unsupported QUIC versions")
    args = parser.parse_args()
    binaries = [str(Path(path).resolve()) for path in (args.original, args.build, args.front_door) if path]
    probe = str(Path(args.probe).resolve())
    with serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), carrier["http"]["shared"]["TcpEcho"])) as target:
        for version in ("v1", "v2"):
            for binary in binaries:
                verify(probe, binary, binaries[0], version, target)
                if args.version_probes:
                    for negotiate in (False, True):
                        verify_version_probe(probe, binary, binaries[0], version, target, negotiate)


if __name__ == "__main__":
    main()
