#!/usr/bin/env python3
"""Exercise TLSMirror enrollment over configured VMess listeners and outbounds."""

import argparse
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import ssl
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
fixture = runpy.run_path(str(CASES / "vmess-tlsmirror-outbound-parity.py"))
LOOPBACK, daemon, serving, free_ports, config, request, flows, inspect = (
    fixture[name]
    for name in ("LOOPBACK", "daemon", "serving", "free_ports", "config", "request", "flows", "inspect")
)
mux, udp, vmess = fixture["mux"], fixture["udp"], fixture["vmess"]
ENROLMENT = {"primary-ingress-outbound": "control"}


def exercise(client, server, covers, tcp, target, *, pooled=False):
    ctl, mixed, remote_ctl, remote_mixed, hop_ctl, hop_mixed, disabled, *ports = free_ports(14)
    listeners, proxies = fixture["profiles"](ports, covers, hop_mixed)
    if not pooled:
        # The pinned Go client timed out in the enrollment cases over gRPC and Mekya.
        listeners = [entry for entry in listeners if entry["name"] not in ("gRPC", "Mekya")]
    names = {entry["name"] for entry in listeners}
    proxies = [entry for entry in proxies if entry["name"] in names or entry["name"] == "Hop"]
    for listener in listeners:
        listener["tlsmirror-config"]["connection-enrolment"] = ENROLMENT
    for proxy in proxies:
        if proxy["type"] == "vmess":
            proxy["tlsmirror-opts"]["connection-enrolment"] = ENROLMENT
    base = listeners[0]
    listener_options = {key: value for key, value in base["tlsmirror-config"].items()
                        if key != "connection-enrolment"}
    disabled_listener = base | {"port": disabled, "name": "Disabled", "tlsmirror-config": listener_options}
    blocked = proxies[0] | {
        "name": "Loopback",
        "tlsmirror-opts": proxies[0]["tlsmirror-opts"] | {
            "connection-enrolment": ENROLMENT | {"primary-egress-outbound": "control"},
        },
    }
    missing = proxies[0] | {"name": "Unregistered", "port": disabled}
    replacement = proxies[0] | {"name": "Replacement", "tlsmirror-opts": proxies[0]["tlsmirror-opts"] | {
        "primary-key": fixture["REPLACEMENT_KEY"],
    }}
    variants = [blocked, missing, replacement]
    outgoing = config(mixed, proxies=proxies + variants, rules=["MATCH,Route"], **{
        "proxy-groups": [{"name": "Route", "type": "select",
                          "proxies": [entry["name"] for entry in [*listeners, *variants]]}],
    })

    def relay():
        return config(remote_mixed, listeners=[*listeners, disabled_listener],
                      rules=["DOMAIN-SUFFIX,tlsmirror-controlconnection.v2fly.arpa,REJECT",
                             "IN-USER,inside,DIRECT", "MATCH,REJECT"])

    hop = config(hop_mixed, rules=[f"DST-PORT,{ports[-1]},DIRECT", "MATCH,REJECT"])
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-enrollment-") as home, ExitStack() as stack:
        fallback = Path(home, "fallback.log")
        env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        stack.enter_context(daemon(server, relay(), remote_ctl, remote_mixed, env=env))
        stack.enter_context(daemon(server, hop, hop_ctl, hop_mixed, env=env))
        stack.enter_context(daemon(client, outgoing, ctl, mixed, env=env))
        for listener in listeners:
            name = listener["name"]
            fixture["select"](ctl, name)
            with mux["grpc"]["tunnel"](mixed, tcp, b"VMess after enrollment") as wire, ExitStack() as association:
                payload = bytes(range(256)) * 256
                wire.sendall(payload)
                assert mux["read"](wire, len(payload)) == payload
                inspect(remote_ctl, "tcp", name, "inside", tcp)
                sock = udp["start_client"](association, seconds=5)
                udp["exchange"](sock, mixed, udp["target"](LOOPBACK, target), b"UDP after enrollment")
                inspect(remote_ctl, "udp", name, "inside", target)
                assert all(not row["metadata"]["host"].endswith(".tlsmirror-controlconnection.v2fly.arpa")
                           for row in flows(remote_ctl))
                if name == "Chained":
                    assert any(row["metadata"]["destinationPort"] == str(ports[-1]) for row in flows(hop_ctl))
            assert request(remote_ctl, "DELETE", "/connections")[0] == 204
            print(f"{client} -> {server}: {name} enrollment, TCP and UDP passed", flush=True)
        for name in ("Loopback", "Unregistered"):
            fixture["select"](ctl, name)
            vmess["brutal"]["failed_tunnel"](mixed, tcp)
        with ExitStack() as cover_connection:
            fixture["tls_echo"](cover_connection, base, ssl.TLSVersion.TLSv1_3)
        fixture["select"](ctl, "TCP")
        with mux["grpc"]["tunnel"](mixed, tcp, b"registered under previous key") as wire:
            base["tlsmirror-config"]["primary-key"] = fixture["REPLACEMENT_KEY"]
            assert request(remote_ctl, "PUT", "/configs", {"payload": relay()})[0] == 204
            fixture["assert_closed"](wire)
        fixture["select"](ctl, "Replacement")
        with mux["grpc"]["tunnel"](mixed, tcp, b"registered under replacement key"):
            inspect(remote_ctl, "tcp", "TCP", "inside", tcp)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        print(f"{client} -> {server}: enrollment rejection, ordinary TLS and key reload passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    with tempfile.TemporaryDirectory(prefix="mahoro-vmess-enrollment-peer-") as home, ExitStack() as stack:
        peer = str(Path(home, "peer"))
        subprocess.run(["go", "build", "-mod=readonly", "-o", peer,
                        str(CASES.parent / "fixtures/tlsmirror-stream-probe.go")],
                       cwd=fixture["ROOT"] / "reference/mihomo", check=True)
        covers = {profile: fixture["cover"](stack, peer, profile) for profile in ("modern", "tls12", "ca")}
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer((LOOPBACK, 0), vmess["framing"]["TcpEcho"])))
        target = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        exercise(original, original, covers, tcp, target)
        for binary in (args.build, args.front_door):
            if binary:
                native = str(Path(binary).resolve())
                exercise(original, native, covers, tcp, target)
                exercise(native, original, covers, tcp, target, pooled=True)
        if args.build:
            native = str(Path(args.build).resolve())
            exercise(native, native, covers, tcp, target, pooled=True)


if __name__ == "__main__":
    main()
