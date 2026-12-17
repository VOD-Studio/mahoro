#!/usr/bin/env python3
"""Verify same-port reload with active connections on a shared named VLESS listener."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import socketserver
import tempfile

CASES = Path(__file__).resolve().parent
shared = runpy.run_path(str(CASES / "vless-xhttp-shared-inbound-parity.py"))
wire, ws, vless, xhttp = (shared[name] for name in ("wire", "ws", "vless", "xhttp"))
LOOPBACK, UUID, GRPC, HOST, XHTTP_PATH, daemon, free_ports, proxy_client, request, serving = (
    shared[name] for name in (
        "LOOPBACK", "UUID", "GRPC", "HOST", "XHTTP_PATH", "daemon", "free_ports", "proxy_client",
        "request", "serving",
    )
)
clients, dial, http1_response, settings = (
    shared[name] for name in ("clients", "dial", "http1_response", "settings")
)


def expect_chain(control, source, destination, label, username):
    status, _, body = request(control, "GET", "/connections")
    assert status == 200, body
    for row in body["connections"] or []:
        metadata = row["metadata"]
        if (metadata["sourcePort"], metadata["destinationPort"]) == (str(source), str(destination)):
            assert metadata["inboundUser"] == username and row["chains"] == [label], row
            return
    raise AssertionError((source, destination, body))


def reload_shared(executable, client, listener, identity, tcp, extra):
    ctl, mixed, port, client_ctl, client_mixed = free_ports(5)
    old = settings(port, bool(identity), True, GRPC)
    old["ws-path"] = "GET /old-ws"
    new = old | {
        "ws-path": "GET /new-ws",
        "grpc-service-name": "/new-gun/Tun",
        "xhttp-config": old["xhttp-config"] | {"path": "/new-xhttp"},
        "users": [{"username": "rotated", "uuid": vless["ALIAS"]}],
    }
    base = {"mixed-port": mixed, "mode": "rule", "log-level": "warning"}

    def config(inbound, chain):
        return base | {"listeners": [inbound], "proxies": [{"name": chain, "type": "direct"}],
                       "rules": [f"MATCH,{chain}"]}

    def reload(inbound, chain):
        status, _, body = request(ctl, "PUT", "/configs", {"payload": json.dumps(config(inbound, chain))})
        assert status == 204, (status, body)

    def open_tcp(stream, credential, destination):
        vless["handshake"](stream, credential, vless["TCP"], vless["address"](LOOPBACK, destination))
        return vless["Reply"](stream)

    def echo(payload, message):
        payload.sendall(message)
        assert vless["read"](payload, len(message)) == message

    def framed(stream, path, credential, destination):
        ws["upgrade"](stream, path, framed=True)
        return open_tcp(ws["WebSocket"](stream), credential, destination)

    files = {
        name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)
    } if identity else {}
    xhttp_before = next(node for node in clients(port, bool(identity), False, "") if node["name"] == "xhttp-h2")
    xhttp_after = xhttp_before | {
        "name": "rotated-xhttp",
        "uuid": vless["ALIAS"],
        "xhttp-opts": xhttp_before["xhttp-opts"] | {"path": "/new-xhttp"},
    }
    outbound = {
        "mixed-port": client_mixed, "mode": "rule", "log-level": "warning",
        "proxies": [xhttp_before, xhttp_after], "rules": ["MATCH,XHTTP"],
        "proxy-groups": [{"name": "XHTTP", "type": "select",
                          "proxies": [xhttp_before["name"], xhttp_after["name"]]}],
    }
    probe = ws["grpc"]["probe"]
    trojan = ws["trojan"]
    with tempfile.TemporaryDirectory(prefix="mahoro-shared-vless-reload-") as directory, ExitStack() as stack:
        fallback = Path(directory, "fallback.log")
        stack.enter_context(daemon(listener, json.dumps(config(old, "Before")), ctl, mixed, files,
                                   env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}))
        reload(old, "Before")
        stack.enter_context(daemon(client, json.dumps(outbound), client_ctl, client_mixed))
        assert request(client_ctl, "PUT", "/proxies/XHTTP", {"name": xhttp_before["name"]})[0] == 204
        held_xhttp = stack.enter_context(proxy_client(client_mixed, tcp, "socks5"))
        echo(held_xhttp, b"held XHTTP before reload")
        process, entry = stack.enter_context(probe(executable, port, GRPC, bool(identity), ""))
        held_gun = open_tcp(stack.enter_context(trojan["connect"](entry)), UUID, tcp)
        echo(held_gun, b"held Gun before reload")
        physical = ws["grpc"]["h2"]["read_event"](process)
        assert physical["event"] == "transport", physical
        expect_chain(ctl, physical["port"], tcp, "Before", "verified")
        active = stack.enter_context(dial(port, identity, "http/1.1"))
        held_ws = framed(active, "/old-ws", UUID, tcp)
        echo(held_ws, b"held WebSocket before reload")
        expect_chain(ctl, active.getsockname()[1], tcp, "Before", "verified")
        idle = stack.enter_context(dial(port, identity, "http/1.1"))
        assert http1_response(idle, "OPTIONS", f"{XHTTP_PATH}/", HOST) == (200, b"")

        reload(new, "After")
        echo(held_gun, b"held Gun after reload")
        echo(held_ws, b"held WebSocket after reload")
        echo(held_xhttp, b"held XHTTP after reload")
        expect_chain(ctl, physical["port"], tcp, "Before", "verified")
        expect_chain(ctl, active.getsockname()[1], tcp, "Before", "verified")
        with trojan["connect"](entry) as stream:
            echo(open_tcp(stream, UUID, extra), b"new Gun stream on existing H2")
            assert not select.select([process.stdout], [], [], 0)[0], "the Gun transport opened another connection"
            expect_chain(ctl, physical["port"], extra, "After", "verified")
        with trojan["connect"](entry) as stream:
            open_tcp(stream, vless["ALIAS"], extra)
            trojan["expect_closed"](stream)

        assert http1_response(idle, "OPTIONS", f"{XHTTP_PATH}/", HOST) == (200, b"")
        echo(framed(idle, "/old-ws", UUID, extra), b"first WebSocket upgrade on existing H1")
        expect_chain(ctl, idle.getsockname()[1], extra, "After", "verified")

        with dial(port, identity, "http/1.1") as fresh:
            assert http1_response(fresh, "OPTIONS", f"{XHTTP_PATH}/", HOST)[0] == 404
            assert http1_response(fresh, "OPTIONS", "/new-xhttp/", HOST) == (200, b"")
            echo(framed(fresh, "/new-ws", vless["ALIAS"], extra), b"rotated WebSocket credential")
            expect_chain(ctl, fresh.getsockname()[1], extra, "After", "rotated")
        with dial(port, identity, "http/1.1") as fresh:
            framed(fresh, "/new-ws", UUID, extra)
            trojan["expect_closed"](ws["WebSocket"](fresh))
        ws["grpc"]["expect_not_found"](executable, port, GRPC, bool(identity), "")
        with probe(executable, port, "/new-gun/Tun", bool(identity), "") as (process, entry):
            with trojan["connect"](entry) as stream:
                echo(open_tcp(stream, vless["ALIAS"], extra), b"rotated Gun credential")
                physical = ws["grpc"]["h2"]["read_event"](process)
                expect_chain(ctl, physical["port"], extra, "After", "rotated")
            with trojan["connect"](entry) as stream:
                open_tcp(stream, UUID, extra)
                trojan["expect_closed"](stream)
        assert request(client_ctl, "PUT", "/proxies/XHTTP", {"name": xhttp_after["name"]})[0] == 204
        with proxy_client(client_mixed, extra, "socks5") as fresh:
            echo(fresh, b"rotated XHTTP credential")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{listener}: {'TLS' if identity else 'cleartext'} same-port reload preserves active streams, "
          "keeps old carrier credentials and applies current rules to new streams", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    with ExitStack() as stack:
        executable = xhttp["go_fixture"](stack, "trojan-grpc-probe")
        certificate = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        echo = wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"]
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo)))
        extra = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), echo)))
        for listener in (original, *candidates):
            reload_shared(executable, original, listener, None, target, extra)
            reload_shared(executable, original, listener, identity, target, extra)


if __name__ == "__main__":
    main()
