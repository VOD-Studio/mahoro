#!/usr/bin/env python3
"""Check DoH's automatic selection with and without a working QUIC transport."""

import argparse
from collections import Counter
from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import runpy
import tempfile


h3 = runpy.run_path(str(Path(__file__).with_name("dns-http3-parity.py")))
doq, tls = h3["doq"], h3["tls"]
daemon, free_ports, expect_answer, expect_error, replace, LOOPBACK, ANSWER = (
    doq[name] for name in ("daemon", "free_ports", "expect_answer", "expect_error", "replace", "LOOPBACK", "ANSWER")
)


def prefer(config):
    return config.replace("  enable: true\n", "  enable: true\n  prefer-h3: true\n")


def verify(binary, h3_port, tcp_port, events, tcp, cert):
    ctl, mixed = free_ports(2)
    endpoint = h3["https"](h3_port)
    alias = h3["https"](h3_port, "alias.test") + "#name-cert-verify=peer.test"
    plain = doq["config"](mixed, endpoint, endpoint, cert)
    with daemon(binary, plain, ctl, mixed):
        expect_error(ctl, "without-preference.test")
        replace(ctl, prefer(doq["config"](mixed, alias, endpoint, cert)))
        expect_answer(ctl, "chosen.test", ANSWER)
        expect_answer(ctl, "same-connection.test", ANSWER)

        tcp_endpoint = f"https://{LOOPBACK}:{tcp_port}/dns-query"
        before = tcp.queries["https"]
        replace(ctl, prefer(doq["config"](mixed, tcp_endpoint, endpoint, cert)))
        expect_error(ctl, "probe-without-name.test")
        assert tcp.queries["https"] == before, tcp.queries

        fallback = prefer(doq["config"](mixed, tcp_endpoint + "#skip-cert-verify=true", endpoint, cert))
        replace(ctl, fallback)
        expect_answer(ctl, "fallback.test", ANSWER)
        expect_answer(ctl, "fallback-reused.test", ANSWER)
        assert tcp.queries["https"] == before + 2, tcp.queries

        replace(ctl, prefer(plain))
        expect_answer(ctl, "reload.test", ANSWER)

    observed = {entry["label"]: entry for entry in events if entry["event"] == "http"}
    assert "without-preference" not in observed, observed
    assert observed["alias"]["sni"] == "", observed
    assert observed["chosen"]["sni"] == "alias.test", observed
    assert observed["chosen"]["remote"] == observed["same-connection"]["remote"], observed
    assert observed["reload"]["proto"] == 3, observed
    assert not any(event["event"] == "error" for event in events), events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as scope:
        tmp = scope.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-doh-preference-"))
        exe = doq["go_server"](tmp)
        cert, key = scope.enter_context(tls["providers"]["loopback_certificate"]("peer.test"))
        tcp = ThreadingHTTPServer((LOOPBACK, 0), tls["DnsHttp"])
        tcp.answer, tcp.queries, tcp.graceful_shutdown = ANSWER, Counter(), False
        port = tls["secure"](scope, tcp, cert, key, "http/1.1")
        scope.enter_context(doq["server"](exe, cert, key, f"{LOOPBACK}:{port}", protocol="slow-doq"))
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                with doq["server"](exe, cert, key, protocol="h3") as (h3_port, events):
                    verify(binary, h3_port, port, events, tcp, cert.read_text())
                print(f"{binary}: prefer-h3 selection, bootstrap, TLS fallback and reload passed")


if __name__ == "__main__":
    main()
