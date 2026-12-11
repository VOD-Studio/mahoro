#!/usr/bin/env python3
"""Compare UUID text and mapped credentials on VMess, VLESS and TUIC TCP."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver
import tempfile
import uuid


CASES = Path(__file__).resolve().parent
tuic = runpy.run_path(str(CASES / "tuic-inbound-parity.py"))
LOOPBACK = tuic["LOOPBACK"]
daemon, free_ports, request, serving = (
    tuic[name] for name in ("daemon", "free_ports", "request", "serving")
)
NIL = uuid.UUID(int=0)


def credentials(kind):
    forms = [
        ("canonical", "{canonical}", True),
        ("compact", "{hex}", True),
        ("braced-canonical", "{{{canonical}}}", True),
        ("braced-compact", "{{{upper}}}", True),
        ("urn-canonical", "urn:uuid:{canonical}", True),
        ("urn-compact", "urn:uuid:{hex}", True),
        ("uppercase-urn", "URN:UUID:{canonical}", False),
    ]
    if kind != "tuic":
        forms.extend([
            ("mixed-case-urn", "Urn:Uuid:{canonical}", False),
            ("nested-wrappers", "{{urn:uuid:{canonical}}}", False),
            ("whitespace", " {canonical} ", False),
            ("text-alias", "fixture-凭据-😀", False),
        ])
    for index, (name, template, literal) in enumerate(forms, start=1):
        canonical = uuid.UUID(f"4a07b40a-4d43-4136-a19a-e45d2271{index:04x}")
        text = template.format(canonical=canonical, hex=canonical.hex, upper=canonical.hex.upper())
        if literal:
            expected = canonical
        elif kind == "tuic":
            expected = NIL
        else:
            expected = uuid.uuid5(NIL, text)
        yield name, text, str(expected)


def verify(client, relay, target, identity, *, text_on_relay=False):
    relay_ctl, relay_mixed, client_ctl, mixed, vmess, vless, quic = free_ports(7)
    cert, key, fingerprint = identity
    listener_configs = []
    proxies = []
    for kind, port in (("vmess", vmess), ("vless", vless), ("tuic", quic)):
        listener = {"name": kind, "type": kind, "listen": LOOPBACK, "port": port}
        users = []
        for name, text, mapped in credentials(kind):
            server_credential, client_credential = (
                (text, mapped) if text_on_relay else (mapped, text)
            )
            label = f"{kind}-{name}"
            password = f"local-{label}"
            proxy = {
                "name": label, "type": kind, "server": LOOPBACK, "port": port,
                "uuid": client_credential,
            }
            if kind == "vmess":
                proxy.update(cipher="auto", alterId=0)
            if kind == "tuic":
                proxy.update(password=password, sni="localhost", fingerprint=fingerprint)
            proxies.append(proxy)
            users.append((label, server_credential, password))

        if kind == "tuic":
            listener.update({
                "certificate": cert.read_text(),
                "private-key": key.read_text(),
                "users": {credential: password for _, credential, password in users},
            })
        else:
            listener.update(users=[{"username": name, "uuid": credential}
                                   for name, credential, _ in users])
            if kind == "vless":
                listener["allow-insecure"] = True
        listener_configs.append(listener)

    relay_cfg = {
        "mixed-port": relay_mixed, "mode": "rule", "log-level": "warning",
        "listeners": listener_configs, "rules": ["MATCH,DIRECT"],
    }
    client_cfg = {
        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
        "proxies": proxies,
        "proxy-groups": [{"name": "Choose", "type": "select",
                          "proxies": [proxy["name"] for proxy in proxies]}],
        "rules": ["MATCH,Choose"],
    }
    server_body = json.dumps(relay_cfg, ensure_ascii=False)
    client_body = json.dumps(client_cfg, ensure_ascii=False)
    with tempfile.TemporaryDirectory(prefix="mahoro-uuid-fallback-") as directory:
        fallback = Path(directory, "fallback.jsonl")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with ExitStack() as stack:
            stack.enter_context(daemon(relay, server_body, relay_ctl, relay_mixed, env=env))
            stack.enter_context(daemon(client, client_body, client_ctl, mixed, env=env))
            assert request(relay_ctl, "PUT", "/configs", {"payload": server_body})[0] == 204
            assert request(client_ctl, "PUT", "/configs", {"payload": client_body})[0] == 204
            for proxy in proxies:
                name = proxy["name"]
                assert request(client_ctl, "PUT", "/proxies/Choose", {"name": name})[0] == 204
                try:
                    with tuic["socks_tcp"](mixed, LOOPBACK, target) as conn:
                        tuic["tcp_echo"](conn, name.encode())
                except (AssertionError, ConnectionError, TimeoutError) as error:
                    configured = "relay" if text_on_relay else "client"
                    raise AssertionError(f"{name}: credential on {configured}") from error
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()
    print(f"{client} → {relay}: {len(proxies)} UUID credential roundtrips passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-uuid-cert-"))
        cert, key, fingerprint = tuic["make_cert"](directory, "server")
        identity = cert, key, fingerprint
        echo = socketserver.ThreadingTCPServer((LOOPBACK, 0), tuic["TcpEcho"])
        target = stack.enter_context(serving(echo))
        verify(args.original, args.original, target, identity)
        verify(args.original, args.original, target, identity, text_on_relay=True)
        if not args.reference_only:
            for binary in (args.build, args.front_door):
                if binary:
                    verify(binary, args.original, target, identity)
                    verify(args.original, binary, target, identity, text_on_relay=True)


if __name__ == "__main__":
    main()
