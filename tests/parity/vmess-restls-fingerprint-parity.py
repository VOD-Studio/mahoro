#!/usr/bin/env python3
"""Compare VMess Restls browser ClientHellos and authenticated TCP/UDP on loopback."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import socketserver

CASES = Path(__file__).resolve().parent
http = runpy.run_path(str(CASES / "vless-restls-http-parity.py"))
mekya = runpy.run_path(str(CASES / "vmess-mekya-outbound-parity.py"))
wire, http1, http2 = (http[name] for name in ("wire", "http1", "http2"))
LOOPBACK, daemon, free_ports, request, serving = (
    wire[name] for name in ("LOOPBACK", "daemon", "free_ports", "request", "serving")
)
VMESS_UUID = wire["gun"]["restls"]["VMESS_UUID"]
CARRIERS = (*wire["CARRIERS"], "http", "h2", "mekya")


def vmess_node(carrier, port, hint, profile, pin):
    node = wire["config_node"]("tcp" if carrier == "mekya" else carrier, port, hint, profile, pin)
    if carrier == "mekya":
        del node["alpn"]
        node.update({"network": "mekya", "packet-encoding": "packetaddr", "mekya-opts": mekya["OPTIONS"]})
        node["restls-opts"]["restls-script"] = wire["HTTP_SCRIPT"]
    if carrier == "websocket" and profile == "firefox":
        # The pinned Restls branch leaves the configured ECH DNS source unused.
        node["ech-opts"] = {"enable": True, "query-server-name": "restls.fixture.invalid"}
    return node | {
        "type": "vmess", "uuid": VMESS_UUID, "cipher": "aes-128-gcm",
        "alterId": int(carrier == "httpupgrade"),
    }


def verify(fixtures, original, candidates, carriers, hints, profiles):
    with ExitStack() as run:
        tls = wire["gun"]["shadow"]["trojan"]["mtls"]["provider"]
        identity = run.enter_context(tls["loopback_certificate"]("localhost"))
        target = run.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), http1["framing"]["TcpEcho"],
        )))
        udp = wire["udp"]
        echo = run.enter_context(serving(socketserver.UDPServer((LOOPBACK, 0), udp["Echo"])))
        for hint in hints:
            for carrier in carriers:
                with ExitStack() as peer:
                    alpn = "h2" if carrier in ("h2", "mekya") else "http/1.1"
                    cover, sessions = peer.enter_context(wire["tls_cover"](
                        fixtures["vless-restls-cover"], identity, hint, alpn,
                    ))
                    ctl, mixed, port = free_ports(3)
                    listener = wire["listener"]("tcp" if carrier == "mekya" else carrier, port, cover)
                    listener.update({"type": "vmess", "users": [
                        {"username": "verified-vmess", "uuid": VMESS_UUID, "alterId": 1},
                    ]})
                    if carrier in ("http", "h2"):
                        del listener["res-tls"], listener["ws-path"]
                    elif carrier == "mekya":
                        listener["res-tls"]["restls-script"] = wire["HTTP_SCRIPT"]
                        listener["mekya-config"] = {
                            "enable": True, "kcp": mekya["KCP"], "max-write-duration-ms": 90,
                            "max-write-size": 4096, "max-simultaneous-write-connection": 5,
                            "packet-writing-buffer": 256,
                        }
                    settings = {
                        "mixed-port": mixed, "mode": "rule", "log-level": "warning",
                        "listeners": [listener], "rules": ["IN-USER,verified-vmess,DIRECT", "MATCH,REJECT"],
                    }
                    peer.enter_context(daemon(original, json.dumps(settings), ctl, mixed))
                    assert request(ctl, "PUT", "/configs", {"payload": json.dumps(settings)})[0] == 204

                    check_request = None
                    if carrier == "h2":
                        relay, port = peer.enter_context(http2["relay"](fixtures["proxy-http2-relay"], port, False))

                        def check_request():
                            http2["check_request"](relay, [wire["HTTP_HOST"]], wire["PATH"], False)
                    elif carrier == "http":
                        relay = http1["HttpRelay"](port)
                        port = peer.enter_context(serving(relay))

                        def check_request():
                            http1["verify_request"](
                                relay, "vmess", False, "POST", [wire["PATH"]], [wire["HTTP_HOST"]],
                                {"User-Agent": ["Go-http-client/1.1"], "X-Restls": ["fixture"]},
                            )
                    if check_request:
                        port = peer.enter_context(http["restls_peer"](fixtures["vless-restls-relay"], cover, port))

                    common = (port, sessions, identity[0], target, echo, carrier, hint, profiles)
                    options = {"alpn": alpn, "check_request": check_request, "node_factory": vmess_node}
                    expected = wire["exercise"](original, *common, **options)
                    for binary in candidates:
                        actual = wire["exercise"](binary, *common, **options)
                        for case, hello in expected.items():
                            assert actual[case] == hello, (carrier, hint, case, hello, actual[case])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="")
    parser.add_argument("--front-door", default="")
    parser.add_argument("--carrier", action="append", choices=CARRIERS)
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
        verify(http["fixtures"](stack), original, candidates, args.carrier or CARRIERS,
               args.hint or ("tls12", "tls13"), profiles)


if __name__ == "__main__":
    main()
