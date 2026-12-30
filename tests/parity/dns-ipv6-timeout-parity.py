#!/usr/bin/env python3
"""Hold AAAA until after UDP delivery, including queued targets and config reload."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import struct
import time

SOCKS = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOCAL = SOCKS["LOOPBACK"]
HEADER = b"\0\0\0"


def release_ipv4(dns, host):
    pending = {}
    while len(pending) < 2:
        try:
            wire, source = dns.recvfrom(4096)
        except TimeoutError as error:
            raise AssertionError(f"{host}: only {sorted(pending)} started before release") from error
        end = wire.index(0, 12) + 1
        assert wire[12:end].lower() == SOCKS["controller"]["dns_strings"](*host.encode().split(b"."), b"")
        kind, cls = struct.unpack_from("!HH", wire, end)
        assert cls == 1 and kind in (1, 28) and kind not in pending, (kind, pending.keys())
        pending[kind] = wire[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + wire[12:end+4], source
    reply, source = pending[1]
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(LOCAL)
    start = time.monotonic()
    dns.sendto(reply + answer, source)
    return start


def exercise(binary):
    with ExitStack() as stack:
        dns = SOCKS["start_client"](stack, 1)
        endpoint = SOCKS["start_client"](stack, 1)
        port = endpoint.getsockname()[1]
        ctl, mixed = SOCKS["free_ports"](2)
        config = {
            "mixed-port": mixed, "mode": "rule", "ipv6": True, "log-level": "warning",
            "dns": {"enable": True, "ipv6": True, "use-hosts": False,
                    "nameserver": [f"{LOCAL}:{dns.getsockname()[1]}"]},
            "rules": ["MATCH,DIRECT"],
        }
        stack.enter_context(SOCKS["daemon"](binary, json.dumps(config), ctl, mixed))
        for configured in (None, 240, 0):
            if configured is not None:
                config["dns"]["ipv6-timeout"] = configured
                assert SOCKS["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})[0] == 204
            grace = configured or 100
            client = SOCKS["start_client"](stack, 1)
            first = f"first-{grace}-{configured}.test".lower()
            source = None
            for host, packets in [(first, [b"first"]), ("next-" + first, [b"second", b"cached"])]:
                for body in packets:
                    name = first if body == b"cached" else host
                    client.sendto(HEADER + SOCKS["target"](name, port) + body, (LOCAL, mixed))
                start = release_ipv4(dns, host)
                for body in packets:
                    data, remote = endpoint.recvfrom(128)
                    elapsed = (time.monotonic() - start) * 1000
                    assert grace - 15 <= elapsed <= grace + 150, (host, grace, elapsed)
                    assert data == body, (host, data)
                    source = source or remote
                    assert source == remote, (host, source, remote)
                    endpoint.sendto(data, remote)
                    assert client.recvfrom(128) == (HEADER + SOCKS["target"](LOCAL, port) + body, (LOCAL, mixed))
                print(f"{binary}: {host} grace={grace} ms delivered={elapsed:.1f} ms", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    for program in (args.original, args.build):
        if program:
            exercise(str(Path(program).resolve()))
