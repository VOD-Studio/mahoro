#!/usr/bin/env python3
"""Compare the daemon's DNS over QUIC against a loopback server."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import runpy
import select
import subprocess
import tempfile
from threading import Thread


tls = runpy.run_path(str(Path(__file__).with_name("dns-tls-parity.py")))
daemon, free_ports, request, LOOPBACK = (
    tls[name] for name in ("daemon", "free_ports", "request", "LOOPBACK")
)
expect_answer = tls["retry"]["expect_answer"]
ANSWER = "192.0.2.101"


@contextmanager
def server(executable, cert, key, listen="127.0.0.1:0", *, protocol="doq"):
    with subprocess.Popen(
        [executable, str(cert), str(key), listen, protocol], stdout=subprocess.PIPE, text=True,
    ) as proc:
        try:
            assert select.select([proc.stdout], [], [], 5)[0], "QUIC fixture did not start"
            ready = json.loads(proc.stdout.readline())
            assert ready["event"] == "ready", ready
            events = []
            reader = Thread(target=lambda: events.extend(map(json.loads, proc.stdout)), daemon=True)
            reader.start()
            yield ready["port"], events
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            if "reader" in locals():
                reader.join(timeout=1)


def go_server(directory):
    fixtures = Path(__file__).resolve().parent
    reference = fixtures.parents[1] / "reference" / "mihomo"
    executable = Path(directory) / "doq-server"
    subprocess.run(
        ["go", "build", "-mod=readonly", "-o", str(executable), str(fixtures.parent / "fixtures" / "doq-server.go")],
        cwd=reference,
        check=True,
        timeout=60,
    )
    return str(executable)


def config(mixed, main, bootstrap, certificate=""):
    return f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
dns:
  enable: true
  use-system-hosts: false
  default-nameserver: ['{bootstrap}']
  nameserver: ['{main}']
""" + (tls["tls_config"](certificate) if certificate else "")


def expect_error(ctl, name, *, timeout=5):
    status, _, data = request(ctl, "GET", f"/dns/query?name={name}&type=A", timeout=timeout)
    assert status == 500 and "Answer" not in data, (name, status, data)


def replace(ctl, payload):
    result = request(ctl, "PUT", "/configs", {"payload": payload})
    assert result[0] == 204, result


def exercise(binary, port, events, certificate):
    ctl, mixed = free_ports(2)
    ip = f"quic://{LOOPBACK}:{port}"
    alias = f"quic://alias.test:{port}"
    with daemon(binary, config(mixed, ip, ip), ctl, mixed):
        expect_error(ctl, "untrusted.test")
        replace(ctl, config(mixed, ip + "#skip-cert-verify=true", ip))
        expect_answer(ctl, "skip-verify.test", ANSWER)

        replace(ctl, config(mixed, ip, ip, certificate))
        expect_answer(ctl, "warm.test", ANSWER)
        with ThreadPoolExecutor(max_workers=3) as workers:
            jobs = [workers.submit(expect_answer, ctl, f"parallel-{i}.test", ANSWER) for i in range(3)]
            for job in jobs:
                job.result()

        expect_answer(ctl, "reconnect.test", ANSWER)
        expect_error(ctl, "incomplete.test")
        expect_answer(ctl, "recovered.test", ANSWER)

        named = f"quic://peer.test:{port}"
        replace(ctl, config(mixed, named, ip, certificate))
        expect_answer(ctl, "named.test", ANSWER)

        replace(ctl, config(mixed, alias + "#name-cert-verify=peer.test", ip, certificate))
        expect_answer(ctl, "name-override.test", ANSWER)
        replace(ctl, config(mixed, alias + "#name-cert-verify=wrong.test&skip-cert-verify=true", ip, certificate))
        expect_error(ctl, "wrong-name.test")

    assert not [event for event in events if event["event"] == "error"], events
    connections = {event["connection"]: event["sni"] for event in events if event["event"] == "connection"}
    queries = [event for event in events if event["event"] == "query"]
    def with_label(label):
        return [event["connection"] for event in queries if event["label"] == label]

    warm, = with_label("warm")
    assert all(with_label(f"parallel-{i}") == [warm] for i in range(3)), events
    old, new = with_label("reconnect")
    assert old == warm and new != old, events
    assert with_label("incomplete")[0] == new and with_label("recovered")[0] != new, events
    assert [connections[conn] for conn in with_label("named")] == ["peer.test"], events
    assert [connections[conn] for conn in with_label("name-override")] == ["alias.test"], events
    assert with_label("peer") and with_label("alias"), events
    print(f"{binary}: DoQ certificate checks, bootstrap, stream reuse, retry and framing passed")


def check_timeout(binary, port, events, certificate):
    ctl, mixed = free_ports(2)
    upstream = f"quic://{LOOPBACK}:{port}"
    payload = config(mixed, upstream, upstream, certificate)
    with daemon(binary, payload, ctl, mixed):
        replace(ctl, payload)
        expect_answer(ctl, "before-timeout.test", ANSWER)
        expect_error(ctl, "stall.test", timeout=10)
        expect_answer(ctl, "after-timeout.test", ANSWER)
    queries = {}
    for event in events:
        if event["event"] == "query":
            queries.setdefault(event["label"], event["connection"])
    assert queries["stall"] == queries["before-timeout"], events
    assert queries["after-timeout"] != queries["stall"], events
    print(f"{binary}: DoQ timeout retires the carrier and the next query reconnects")


def check_ipv6(binary, port, certificate):
    ctl, mixed = free_ports(2)
    endpoint = f"quic://[::1]:{port}#name-cert-verify=peer.test"
    with daemon(binary, config(mixed, endpoint, endpoint, certificate), ctl, mixed):
        expect_error(ctl, "disabled-ipv6.test")
        result = request(ctl, "PATCH", "/configs", {"ipv6": True})
        assert result[0] == 204, result
        expect_answer(ctl, "ipv6.test", ANSWER)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--timeout-only", action="store_true", help="check retirement after a timed-out query")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-doq-") as tmp:
        executable = go_server(tmp)
        with tls["providers"]["loopback_certificate"]("peer.test") as (cert, key):
            for binary in (args.original, args.build):
                if binary:
                    binary = str(Path(binary).resolve())
                    if not args.timeout_only:
                        with server(executable, cert, key) as (port, events):
                            exercise(binary, port, events, cert.read_text())
                    with server(executable, cert, key) as (port, events):
                        check_timeout(binary, port, events, cert.read_text())
                    if not args.timeout_only:
                        with server(executable, cert, key, "[::1]:0") as (port, _):
                            check_ipv6(binary, port, cert.read_text())


if __name__ == "__main__":
    main()
