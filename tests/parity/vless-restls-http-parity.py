#!/usr/bin/env python3
"""Compare VLESS Restls over HTTP/1.1 and HTTP/2 with the pinned Go peer."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import socketserver
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
REFERENCE = CASES.parent.parent / "reference" / "mihomo"
wire = runpy.run_path(str(CASES / "vless-restls-websocket-parity.py"))
http1 = runpy.run_path(str(CASES / "proxy-http1-parity.py"))
http2 = http1["parity"]
LOOPBACK, daemon, free_ports, request, serving = (
    wire[name] for name in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)


@contextmanager
def restls_peer(executable, cover, upstream, *, password=wire["OUTER"]):
    command = [
        executable, "-cover", f"{LOOPBACK}:{cover}", "-upstream", f"{LOOPBACK}:{upstream}",
        "-password", password, "-script", wire["HTTP_SCRIPT"],
    ]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as child:
        try:
            assert select.select([child.stdout], [], [], 5)[0], command
            address = child.stdout.readline().strip()
            assert address.startswith(f"{LOOPBACK}:"), address
            yield int(address.rsplit(":", 1)[1])
        finally:
            child.terminate()
            child.wait(timeout=5)


def fixtures(stack):
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-restls-http-fixture-")))
    binaries = {}
    for name in ("vless-restls-relay", "vless-restls-cover", "proxy-http2-relay"):
        binary = work / name
        subprocess.run(["go", "build", "-mod=readonly", "-o", binary, CASES.parent / "fixtures" / f"{name}.go"],
                       cwd=REFERENCE, env=os.environ | {"GOTMPDIR": str(work)}, check=True, timeout=60)
        binaries[name] = binary
    return binaries


def verify(binaries, original, candidates, hints, carriers, profiles):
    with ExitStack() as stack:
        tls = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]
        identity = stack.enter_context(tls["loopback_certificate"]("localhost"))
        target = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), http1["framing"]["TcpEcho"],
        )))
        udp = wire["udp"]
        echo = stack.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        ctl, mixed, native_vless = free_ports(3)
        listener = wire["listener"]("tcp", native_vless, 0)
        del listener["res-tls"]
        listener["allow-insecure"] = True
        settings = {
            "mixed-port": mixed, "mode": "rule", "log-level": "warning",
            "listeners": [listener], "rules": ["IN-USER,verified-vless,DIRECT", "MATCH,REJECT"],
        }
        stack.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
        assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204
        for hint in hints:
            for carrier in carriers:
                alpn = "h2" if carrier == "h2" else "http/1.1"
                with ExitStack() as peer:
                    cover, sessions = peer.enter_context(wire["tls_cover"](
                        binaries["vless-restls-cover"], identity, hint, alpn,
                    ))
                    if carrier == "h2":
                        relay, port = peer.enter_context(http2["relay"](
                            binaries["proxy-http2-relay"], native_vless, False,
                        ))

                        def check_request():
                            http2["check_request"](relay, [wire["HTTP_HOST"]], wire["PATH"], False)
                    else:
                        relay = http1["HttpRelay"](native_vless)
                        port = peer.enter_context(serving(relay))

                        def check_request():
                            http1["verify_request"](
                                relay, "vless", False, "POST", [wire["PATH"]], [wire["HTTP_HOST"]],
                                {"User-Agent": ["Go-http-client/1.1"], "X-Restls": ["fixture"]},
                            )

                    backend = peer.enter_context(restls_peer(binaries["vless-restls-relay"], cover, port))
                    common = (backend, sessions, identity[0], target, echo, carrier, hint, profiles)
                    # The pinned h2 UDP reader and writer may each start a PUT on the same connection.
                    kinds = ("tcp",) if carrier == "h2" else ("tcp", "udp")
                    expected = wire["exercise"](
                        original, *common, alpn=alpn, kinds=kinds, check_request=check_request,
                    )
                    for binary in candidates:
                        actual = wire["exercise"](binary, *common, alpn=alpn, check_request=check_request)
                        for case, hello in actual.items():
                            # H2 UDP uses the same full Restls handshake as H2 TCP.
                            original_case = case if case in expected else case.removesuffix("-udp") + "-tcp"
                            assert hello == expected[original_case], (carrier, hint, case, hello)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--carrier", action="append", choices=("http", "h2"))
    parser.add_argument("--hint", action="append", choices=("tls12", "tls13"))
    parser.add_argument("--profile", action="append", choices=(*wire["PROFILES"], "default"))
    args = parser.parse_args()
    original = str(Path(args.original).resolve())
    candidates = [str(Path(value).resolve()) for value in (args.build, args.front_door) if value]
    profiles = (
        tuple("" if profile == "default" else profile for profile in args.profile)
        if args.profile else wire["PROFILES"]
    )
    with ExitStack() as stack:
        verify(fixtures(stack), original, candidates, args.hint or ("tls12", "tls13"),
               args.carrier or ("http", "h2"), profiles)


if __name__ == "__main__":
    main()
