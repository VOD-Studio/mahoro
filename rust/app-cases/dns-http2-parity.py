#!/usr/bin/env python3
"""Compare HTTP/2-only DNS upstreams and the HTTPS side of prefer-h3."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import runpy
import tempfile


h3 = runpy.run_path(str(Path(__file__).with_name("dns-http3-parity.py")))
doq, tls = h3["doq"], h3["tls"]
daemon, free_ports, expect_answer, expect_error, replace, LOOPBACK, ANSWER = (
    doq[name] for name in ("daemon", "free_ports", "expect_answer", "expect_error", "replace", "LOOPBACK", "ANSWER")
)


def verify(binary, port, events, certificate):
    ctl, mixed = free_ports(2)
    endpoint = h3["https"](port)
    with daemon(binary, doq["config"](mixed, endpoint, endpoint), ctl, mixed):
        expect_error(ctl, "untrusted.test")
        replace(ctl, doq["config"](mixed, endpoint, endpoint, certificate))
        expect_answer(ctl, "warm.test", ANSWER)
        with ThreadPoolExecutor(max_workers=3) as workers:
            jobs = [workers.submit(expect_answer, ctl, f"parallel-{i}.test", ANSWER) for i in range(3)]
            for job in jobs:
                job.result()
        for label in ("wrong-id", "status", "incomplete"):
            expect_error(ctl, f"{label}.test")

        named = h3["https"](port, "alias.test") + "#name-cert-verify=peer.test"
        replace(ctl, doq["config"](mixed, named, endpoint, certificate))
        expect_answer(ctl, "named.test", ANSWER)

        fallback = doq["config"](mixed, endpoint + "#skip-cert-verify=true", endpoint)
        fallback = fallback.replace("  enable: true\n", "  enable: true\n  prefer-h3: true\n")
        replace(ctl, fallback)
        expect_answer(ctl, "fallback.test", ANSWER)

    assert not any(event["event"] == "error" for event in events), events
    observations = {event["label"]: event for event in events if event["event"] == "http"}
    assert all(event["proto"] == 2 for event in observations.values()), observations
    assert observations["alias"]["sni"] == "" and observations["named"]["sni"] == "alias.test", observations
    warm = observations["warm"]["remote"]
    assert all(observations[f"parallel-{i}"]["remote"] == warm for i in range(3)), observations
    print(f"{binary}: DoH over HTTP/2, TLS, pooling and HTTP/3 fallback passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as scope:
        tmp = scope.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-doh2-"))
        exe = doq["go_server"](tmp)
        cert, key = scope.enter_context(tls["providers"]["loopback_certificate"]("peer.test"))
        for binary in (args.original, args.build):
            if binary:
                with ExitStack() as case:
                    port, events = case.enter_context(doq["server"](exe, cert, key, protocol="h2"))
                    case.enter_context(doq["server"](exe, cert, key, f"{LOOPBACK}:{port}", protocol="slow-doq"))
                    verify(str(Path(binary).resolve()), port, events, cert.read_text())


if __name__ == "__main__":
    main()
