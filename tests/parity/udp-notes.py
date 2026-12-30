#!/usr/bin/env python3
"""Exercise Mahoro's opt-in UDP outcome counters in a loopback-only Linux namespace."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import subprocess
import sys
import time

SOCKS = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
IP, target = SOCKS["LOOPBACK"], SOCKS["target"]
HEADER = b"\0\0\0"


def check(binary):
    ctl, mixed = SOCKS["free_ports"](2)
    with ExitStack() as stack:
        peer, client, other, relay, wrapped = [SOCKS["start_client"](stack) for _ in range(5)]
        client.connect((IP, mixed))
        wrapped.connect((IP, mixed))
        config = {
            "mixed-port": mixed, "ipv6": True, "connection-notes": True, "log-level": "warning",
            "dns": {"enable": True, "nameserver": ["rcode://name_error"], "use-system-hosts": False},
            "proxies": [{"name": "Relay", "type": "ss", "server": IP, "port": relay.getsockname()[1],
                         "udp": True, "password": "private-password", "cipher": "none"}],
            "rules": ["IP-CIDR,192.0.2.0/24,Relay,no-resolve", "MATCH,DIRECT"],
        }
        stack.enter_context(SOCKS["daemon"](binary, json.dumps(config), ctl, mixed))
        request = SOCKS["request"]

        def reload():
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204

        def notes(suffix=""):
            status, _, data = request(ctl, "GET", "/mahoro/notes" + suffix)
            assert status == 200, status
            for secret in ("private-", "192.0.2.", "fe80:", IP):
                assert secret not in json.dumps(data), "sensitive data in decision window"
            return data

        def expect(identifier, **counts):
            # The controller can observe the receive between the socket write
            # and its completion counter. Wait only for this explicit milestone.
            deadline = time.monotonic() + 2
            while True:
                row = notes("/" + identifier)
                udp = row["udp"]
                if all(udp[key] == value for key, value in counts.items()):
                    assert {key: value for key, value in udp.items() if value} == counts, udp
                    return row
                assert time.monotonic() < deadline, (counts, row)
                time.sleep(0.01)

        reload()
        local = target(*peer.getsockname())
        client.send(HEADER + local)
        data, src = peer.recvfrom(32)
        assert data == b""
        direct = SOCKS["connection"](ctl, client)["id"]
        expect(direct, send_accepted=1, empty_sends=1)  # No reply yet.
        client.send(HEADER + target(IP, 0) + b"private-invalid")
        client.send(HEADER + target("private-name.test", 53) + b"private-lookup")
        # No link for an unscoped link-local address; actual sendto fails.
        client.send(HEADER + target("fe80::1", 53) + b"private-send")
        for _ in range(50):
            client.send(HEADER + local + b"private-data")
            assert peer.recvfrom(64) == (b"private-data", src)
            peer.sendto(b"private-reply", src)
            assert client.recv(64) == HEADER + local + b"private-reply"
        current = SOCKS["connection"](ctl, client)
        assert current["id"] == direct
        assert (current["upload"], current["download"]) == (50 * len(b"private-data"), 50 * len(b"private-reply"))
        row = expect(direct, send_accepted=51, empty_sends=1, lookup_errors=1, send_errors=1,
                     replies=50, writeback_accepted=50)
        assert row["omitted"] == 0, row
        assert notes()["udp_drops"]["invalid_target"] == 1

        dst = target("192.0.2.23", 5312)
        wrapped.send(HEADER + dst + b"private-wrapped")
        data, src = relay.recvfrom(128)
        assert data == dst + b"private-wrapped"
        identifier = SOCKS["connection"](ctl, wrapped)["id"]
        other.sendto(dst + b"private-wrong", src)
        expect(identifier, send_accepted=1, filtered_peers=1)
        relay.sendto(dst + b"private-valid", src)
        assert wrapped.recv(128) == HEADER + dst + b"private-valid"
        expect(identifier, send_accepted=1, filtered_peers=1, replies=1, writeback_accepted=1)
        relay.sendto(b"\x03\x20short", src)
        SOCKS["connection"](ctl, wrapped, wanted=False)
        row = expect(identifier, send_accepted=1, filtered_peers=1, replies=1,
                     writeback_accepted=1, receive_errors=1)
        assert row["outcome"] == "unexpected-eof", row
        assert SOCKS["connection"](ctl, client)["id"] == direct
        reload()
        assert not notes()["flows"] and not any(notes()["udp_drops"].values())
        config["connection-notes"] = False
        reload()
        assert request(ctl, "GET", "/mahoro/notes")[0] == 404
    print("UDP notes: empty, admission, lookup, send, no reply, wrong peer, decode, good reply, totals and reload passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--isolated", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated:
        check(str(Path(args.build).resolve()))
    else:
        subprocess.run(["unshare", "-Urn", "sh", "-ec", 'ip link set lo up; exec "$@"',
                        "udp-notes", sys.executable, __file__, "--isolated", *sys.argv[1:]], check=True)
