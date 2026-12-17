#!/usr/bin/env python3
"""Compare VLESS XHTTP over Restls with a pinned named VLESS listener."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import tempfile
from urllib.parse import urlencode

CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
wire = runpy.run_path(str(CASES / "vless-restls-websocket-parity.py"))
LOOPBACK, daemon, free_ports, request, serving = (
    wire[name] for name in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
PATH = "/restls-xhttp"
HOST = "xhttp.fixture"
PROFILES = ("", "firefox")
VERSIONS = ("http/1.1", "h2")
MODES = ("stream-one", "stream-up", "packet-up", "auto")


def node(port, hint, profile, pin, alpn, mode):
    proxy = wire["config_node"]("tcp", port, hint, profile, pin)
    proxy.update({
        "network": "xhttp",
        "alpn": [alpn],
        "xhttp-opts": {"path": PATH, "host": HOST, "mode": mode},
    })
    proxy["restls-opts"]["restls-script"] = wire["HTTP_SCRIPT"]
    return proxy


def go_fixture(stack, name):
    directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-restls-xhttp-cover-")))
    binary = directory / name
    subprocess.run(["go", "build", "-mod=readonly", "-o", binary, CASES.parent / "fixtures" / f"{name}.go"],
                   cwd=REFERENCE, env=os.environ | {"GOTMPDIR": str(directory)}, check=True, timeout=60)
    return binary


def check_http3_rejection(binary, target):
    ctl, mixed = free_ports(2)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as quic, \
            tempfile.TemporaryDirectory(prefix="mahoro-restls-xhttp-h3-") as home:
        quic.bind((LOOPBACK, 0))
        fallback = Path(home, "fallback.log")
        proxy = node(quic.getsockname()[1], "tls13", "", "00" * 32, "h3", "stream-one") | {"name": "h3"}
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "proxies": [proxy], "rules": ["MATCH,h3"],
        }
        with daemon(binary, json.dumps(settings), ctl, mixed, home=home,
                    env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
            query = urlencode({"url": f"http://{LOOPBACK}:{target}/", "timeout": 1000})
            status, _, body = request(ctl, "GET", f"/proxies/h3/delay?{query}")
            assert (status, body) == (503, {"message": "An error occurred in the delay test"}), (binary, status, body)
            assert not select.select([quic], [], [], 0.1)[0], (binary, "attempted a QUIC dial")
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: XHTTP Restls HTTP/3 dial rejected", flush=True)


def verify(original, candidates, versions, hints, modes, profiles):
    with ExitStack() as stack:
        executable = go_fixture(stack, "vless-restls-cover")
        tls = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]
        identity = stack.enter_context(tls["loopback_certificate"]("localhost"))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), wire["gun"]["shadow"]["h2"]["shared"]["TcpEcho"],
        )))
        udp = wire["udp"]
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        for hint in hints:
            for alpn in versions:
                with ExitStack() as peer:
                    cover, sessions = peer.enter_context(wire["tls_cover"](executable, identity, hint, alpn))
                    ctl, mixed, *ports = free_ports(2 + len(modes))
                    listeners = []
                    for mode, port in zip(modes, ports, strict=True):
                        listener = wire["listener"]("tcp", port, cover)
                        listener["name"] = mode
                        listener["xhttp-config"] = {"path": PATH, "host": HOST, "mode": mode}
                        listener["res-tls"]["restls-script"] = wire["HTTP_SCRIPT"]
                        listeners.append(listener)
                    settings = {
                        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
                        "listeners": listeners, "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
                    }
                    peer.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
                    assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
                    for mode, port in zip(modes, ports, strict=True):
                        def create_node(_network, capture, version_hint, profile, pin):
                            return node(capture, version_hint, profile, pin, alpn, mode)

                        label = f"xhttp/{alpn}/{mode}"
                        common = (port, sessions, identity[0], target, echo, label, hint, profiles)
                        expected = wire["exercise"](original, *common, alpn=alpn, node_factory=create_node)
                        for binary in candidates:
                            actual = wire["exercise"](binary, *common, alpn=alpn, node_factory=create_node)
                            assert actual == expected, (binary, label, hint, actual, expected)
        for binary in (original, *candidates):
            check_http3_rejection(binary, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--version", action="append", choices=VERSIONS)
    parser.add_argument("--hint", action="append", choices=("tls12", "tls13"))
    parser.add_argument("--mode", action="append", choices=MODES)
    parser.add_argument("--profile", action="append", choices=(*wire["PROFILES"], "default"))
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    profiles = (
        tuple("" if profile == "default" else profile for profile in args.profile)
        if args.profile else PROFILES
    )
    verify(original, candidates, args.version or VERSIONS, args.hint or ("tls12", "tls13"),
           args.mode or MODES, profiles)


if __name__ == "__main__":
    main()
