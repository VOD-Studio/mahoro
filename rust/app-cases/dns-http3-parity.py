#!/usr/bin/env python3
"""Check explicitly selected DNS over HTTP/3 against a local upstream."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import socketserver
import tempfile


doq = runpy.run_path(str(Path(__file__).with_name("dns-quic-parity.py")))
route = runpy.run_path(str(Path(__file__).with_name("dns-quic-routing-parity.py")))
tls = doq["tls"]
daemon, free_ports, expect_answer, expect_error, replace, LOOPBACK, ANSWER = (
    doq[name] for name in ("daemon", "free_ports", "expect_answer", "expect_error", "replace", "LOOPBACK", "ANSWER")
)


def https(port, host=LOOPBACK):
    return f"https://{host}:{port}/custom/dns-query?discard=this"


def verify_h3(binary, port, events, cert, relay):
    ctl, mixed = free_ports(2)
    main = https(port)
    bootstrap = main + "#h3=true"
    with daemon(binary, doq["config"](mixed, bootstrap, bootstrap), ctl, mixed):
        expect_error(ctl, "untrusted.test")
        replace(ctl, doq["config"](mixed, main + "#h3=true&skip-cert-verify=true", bootstrap))
        expect_answer(ctl, "skip.test", ANSWER)

        replace(ctl, doq["config"](mixed, bootstrap, bootstrap, cert))
        expect_answer(ctl, "warm.test", ANSWER)
        with ThreadPoolExecutor(max_workers=3) as workers:
            jobs = [workers.submit(expect_answer, ctl, f"parallel-{i}.test", ANSWER) for i in range(3)]
            for job in jobs:
                job.result()
        for label in ("wrong-id", "status", "incomplete"):
            expect_error(ctl, f"{label}.test")
        expect_answer(ctl, "recovered.test", ANSWER)

        named = https(port, "alias.test") + "#h3=true&name-cert-verify=peer.test"
        replace(ctl, doq["config"](mixed, named, bootstrap, cert))
        expect_answer(ctl, "named.test", ANSWER)

        relay_port = relay.server_address[1]
        through_proxy = doq["config"](mixed, bootstrap + "&Relay", bootstrap, cert) + f"""\
proxies:
  - {{name: Relay, type: socks5, server: {LOOPBACK}, port: {relay_port}, udp: true}}
"""
        replace(ctl, through_proxy)
        before = len(relay.forwarded)
        expect_answer(ctl, "routed.test", ANSWER)
        assert len(relay.forwarded) > before, relay.forwarded

    assert not [event for event in events if event["event"] == "error"], events
    observations = {event["label"]: event for event in events if event["event"] == "http"}
    assert all(event["proto"] == 3 for event in observations.values()), observations
    assert observations["alias"]["sni"] == "" and observations["named"]["sni"] == "alias.test", observations
    warm = observations["warm"]["remote"]
    assert all(observations[f"parallel-{i}"]["remote"] == warm for i in range(3)), observations


def verify_no_fallback(binary, port, cert, tcp):
    ctl, mixed = free_ports(2)
    endpoint = f"https://{LOOPBACK}:{port}/dns-query#h3=true"
    before = tcp.queries.copy()
    with daemon(binary, doq["config"](mixed, endpoint, endpoint, cert), ctl, mixed):
        expect_error(ctl, "requires-h3.test")
    assert tcp.queries == before, tcp.queries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as scope:
        tmp = scope.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-doh3-"))
        exe = doq["go_server"](tmp)
        cert, key = scope.enter_context(tls["providers"]["loopback_certificate"]("peer.test"))
        tcp = ThreadingHTTPServer((LOOPBACK, 0), tls["DnsHttp"])
        tcp.answer, tcp.queries, tcp.graceful_shutdown = ANSWER, Counter(), False
        tcp_port = tls["secure"](scope, tcp, cert, key, "http/1.1")
        scope.enter_context(doq["server"](exe, cert, key, f"{LOOPBACK}:{tcp_port}"))

        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                with ExitStack() as case:
                    port, events = case.enter_context(doq["server"](exe, cert, key, protocol="h3"))
                    relay = socketserver.ThreadingTCPServer((LOOPBACK, 0), route["Relay"])
                    relay.upstream = LOOPBACK, port
                    relay.associations, relay.forwarded = [], []
                    case.enter_context(route["serving"](relay))
                    verify_h3(binary, port, events, cert.read_text(), relay)
                verify_no_fallback(binary, tcp_port, cert.read_text(), tcp)
                print(f"{binary}: HTTP/3 DNS, strict selection, trust, pooling and routing passed")


if __name__ == "__main__":
    main()
