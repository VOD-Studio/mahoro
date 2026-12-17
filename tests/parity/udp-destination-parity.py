#!/usr/bin/env python3
"""Compare per-association UDP address reuse through a loopback Shadowsocks relay."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socket
import tempfile

SOCKS = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
TARGET = SOCKS["target"]
LOOPBACK = SOCKS["LOOPBACK"]
PACKET = b"\0\0\0"


def exercise(binary, first, changed):
    ctl, mixed, plain = SOCKS["free_ports"](3)
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-udp-map-")))
        peer = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        peer.bind((LOOPBACK, 0))
        peer.settimeout(3)
        host = "target.mahoro.test"
        config = {
            "mixed-port": mixed, "socks-port": plain, "mode": "rule", "log-level": "warning",
            "ipv6": True, "hosts": {host: first},
            "rules": ["MATCH,Relay"],
            "proxies": [{"name": "Relay", "type": "ss", "cipher": "none", "udp": True,
                         "server": LOOPBACK, "port": peer.getsockname()[1], "password": "local"}],
        }
        fallback = home / "fallback.log"
        stack.enter_context(SOCKS["daemon"](binary, json.dumps(config), ctl, mixed, home=home,
                                           env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))

        def reload():
            response = SOCKS["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})
            assert response[0] == 204

        def exchange(client, listener, ip, port, body, source=None, reply_port=None):
            client.sendto(PACKET + TARGET(host, port) + body, (LOOPBACK, listener))
            sent, relay = peer.recvfrom(128)
            assert sent == TARGET(ip, port) + body, (body, sent, ip, port)
            source = source or ip
            reply_port = reply_port or port
            peer.sendto(TARGET(source, reply_port) + body, relay)
            actual, via = client.recvfrom(128)
            assert via == (LOOPBACK, listener), via
            canonical = source.removeprefix("::ffff:")
            assert actual == PACKET + TARGET(canonical, reply_port) + body, actual
            return relay

        reload()
        client = SOCKS["start_client"](stack)
        original = exchange(client, mixed, first, 14000, b"first")
        connection = SOCKS["connection"](ctl, client)
        config["hosts"][host] = changed
        reload()
        assert exchange(client, plain, first, 14001, b"same host on another port") == original
        fresh = SOCKS["start_client"](stack)
        assert exchange(fresh, mixed, changed, 14000, b"new association") != original
        assert exchange(client, mixed, first, 14002, b"mapped", "::ffff:127.0.0.4", 14003) == original
        assert exchange(client, plain, first, 14003, b"alternate", "::1", 14004) == original
        assert SOCKS["connection"](ctl, client)["id"] == connection["id"]
        assert SOCKS["request"](ctl, "DELETE", "/connections/" + connection["id"])[0] == 204
        SOCKS["connection"](ctl, client, wanted=False)
        exchange(client, mixed, changed, 14005, b"after closure")
        assert SOCKS["connection"](ctl, client)["id"] != connection["id"]
        assert not fallback.exists() or not fallback.read_text()
    print(f"{binary}: {first} kept across destination ports, listener changes and reload, "
          "reply address and new association after closure verified", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    for binary in (args.original, args.build, args.front_door):
        if binary:
            for first, changed in [("127.0.0.2", "127.0.0.3"), ("2001:db8::2", "2001:db8::3")]:
                exercise(str(Path(binary).resolve()), first, changed)


if __name__ == "__main__":
    main()
