#!/usr/bin/env python3
"""Compare Vision flow selection for several UUIDs sharing a named VLESS account."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile

CASES = Path(__file__).resolve().parent
vless = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
LOOPBACK, UUID, daemon, free_ports, proxy_client, request, serving = (
    vless[name] for name in ("LOOPBACK", "UUID", "daemon", "free_ports", "proxy_client", "request", "serving")
)
ALIASED_UUID = vless["vless"]["ALIAS"]
read = vless["vless"]["read"]
VISION = "xtls-rprx-vision"
MESSAGE = b"same named VLESS account"


def verify(client, listener, identity, destination):
    control, mixed, port, outbound_control, outbound_mixed = free_ports(5)
    first = {"username": "shared", "uuid": UUID}
    last = {"username": "shared", "uuid": ALIASED_UUID}
    independent = {"username": "independent", "uuid": "2392d8aa-d0e2-4cd5-a876-65c710ca7584", "flow": VISION}
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}

    def inbound_config(users):
        return {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "listeners": [{"type": "vless", "name": "NamedVision", "listen": LOOPBACK, "port": port,
                           "certificate": "server.pem", "private-key": "server.key", "users": users}],
            "rules": ["IN-USER,shared,DIRECT", "IN-USER,independent,DIRECT", "MATCH,REJECT"],
        }

    accounts = [("first", first), ("last", last), ("independent", independent)]
    nodes = [
        {"name": f"{position}-{flow or 'empty'}", "type": "vless", "server": LOOPBACK, "port": port,
         "tls": True, "servername": "localhost", "skip-cert-verify": True, "uuid": user["uuid"], "flow": flow}
        for position, user in accounts for flow in ("", VISION)
    ]
    outbound_config = {
        "mixed-port": outbound_mixed, "mode": "rule", "log-level": "warning", "proxies": nodes,
        "proxy-groups": [{"name": "Route", "type": "select", "proxies": [node["name"] for node in nodes]}],
        "rules": ["MATCH,Route"],
    }
    before = [first, last | {"flow": VISION}, independent]
    after = [first | {"flow": VISION}, last, independent]
    cases = ((before, True), (after, False))
    with tempfile.TemporaryDirectory(prefix="mahoro-vless-username-flow-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(listener, json.dumps(inbound_config(before)), control, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        stack.enter_context(daemon(client, json.dumps(outbound_config), outbound_control, outbound_mixed))
        for users, shared_vision in cases:
            updated = {"payload": json.dumps(inbound_config(users))}
            assert request(control, "PUT", "/configs", updated)[0] == 204
            for node in nodes:
                assert request(outbound_control, "PUT", "/proxies/Route", {"name": node["name"]})[0] == 204
                expected = shared_vision or not node["flow"] or node["uuid"] == independent["uuid"]
                with proxy_client(outbound_mixed, destination, "socks5") as stream:
                    try:
                        stream.sendall(MESSAGE)
                        reply = stream.recv(1)
                    except (ConnectionResetError, BrokenPipeError):
                        reply = b""
                    if reply:
                        assert reply + read(stream, len(MESSAGE) - 1) == MESSAGE
                assert bool(reply) == expected, (listener, node["name"], shared_vision, expected, reply)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{listener}: all 12 username flow cases passed, including same-port flow reload", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(binary).resolve()) for binary in (args.build, args.front_door) if binary]
    with ExitStack() as stack:
        wire = vless["wire"]
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        echo = wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        destination = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo)))
        for listener in (original, *candidates):
            verify(original, listener, identity, destination)


if __name__ == "__main__":
    main()
