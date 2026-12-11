#!/usr/bin/env python3
"""Compare per-upstream DoT certificate verification and connection reuse."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import runpy
import socketserver
import ssl
import struct
from threading import Barrier, Condition, Event


tls = runpy.run_path(str(Path(__file__).with_name("dns-tls-parity.py")))
daemon, free_ports, request, serving, LOOPBACK = (
    tls[name] for name in ("daemon", "free_ports", "request", "serving", "LOOPBACK")
)
routing = tls["retry"]["routing"]
ANSWER = tls["DOT"]
UPSTREAM_NAME = "upstream.test"
CERTIFICATE_NAME = "certificate.test"


class DnsTls(socketserver.BaseRequestHandler):
    def handle(self):
        stream = self.request
        connection = self.client_address
        requests = 0
        try:
            with stream.makefile("rb") as reader:
                while header := reader.read(2):
                    if len(header) != 2:
                        return
                    length, = struct.unpack("!H", header)
                    query = reader.read(length)
                    if len(query) != length:
                        return
                    label = query[13:13 + query[12]].decode()
                    self.server.seen.append((label, stream.sni, connection))
                    if label == "retry-reused" and requests:
                        return
                    if label.startswith("burst-"):
                        self.server.burst.wait()
                        if not self.server.release[label].wait(5):
                            raise TimeoutError(f"test did not release {label}")
                    answer = routing["response"](query, ANSWER)
                    if label == "wrong-id":
                        answer = bytes([answer[0] ^ 1]) + answer[1:]
                    stream.sendall(struct.pack("!H", len(answer)) + answer)
                    requests += 1
        except OSError:
            pass
        finally:
            with self.server.closed_condition:
                self.server.closed.add(connection)
                self.server.closed_condition.notify_all()


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        self.server.queries += 1
        end = routing["dns"]["name_end"](query, 12) + 4
        if self.server.deny:
            answer = query[:2] + struct.pack("!5H", 0x8183, 1, 0, 0, 0) + query[12:end]
        else:
            answer = bytearray(routing["response"](query, LOOPBACK))
            struct.pack_into("!I", answer, end + 6, 0)
        sock.sendto(answer, self.client_address)


def expect_answer(ctl, name):
    tls["retry"]["expect_answer"](ctl, name, ANSWER)


def expect_error(ctl, name):
    status, _, body = request(ctl, "GET", f"/dns/query?name={name}&type=A")
    assert status == 500 and "Answer" not in body, (name, status, body)


def config(mixed, port, options="", certificate="", bootstrap_port=None):
    if bootstrap_port is None:
        bootstrap = LOOPBACK
        hosts = f"hosts:\n  {UPSTREAM_NAME}: {LOOPBACK}\n"
    else:
        bootstrap = f"{LOOPBACK}:{bootstrap_port}"
        hosts = ""
    return f"""
mixed-port: {mixed}
ipv6: false
log-level: warning
{hosts}dns:
  enable: true
  use-system-hosts: false
  default-nameserver: ['{bootstrap}']
  nameserver: ['tls://{UPSTREAM_NAME}:{port}{options}']
""" + (tls["tls_config"](certificate) if certificate else "")


def replace(ctl, payload):
    status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
    assert status == 204, (status, body)


def check_certificate_options(binary, upstream, certificate):
    ctl, mixed = free_ports(2)
    port = upstream.server_address[1]
    upstream.seen.clear()
    with daemon(binary, config(mixed, port, certificate=certificate), ctl, mixed):
        expect_error(ctl, "mismatched.test")
        replace(ctl, config(mixed, port, f"#name-cert-verify={CERTIFICATE_NAME}", certificate))
        expect_answer(ctl, "matching-override.test")

        replace(ctl, config(mixed, port, f"#name-cert-verify={CERTIFICATE_NAME}"))
        expect_error(ctl, "untrusted-override.test")
        replace(ctl, config(mixed, port, "#skip-cert-verify=true"))
        expect_answer(ctl, "skip.test")

        wrong_name = "#skip-cert-verify=true&name-cert-verify=wrong-name.test"
        replace(ctl, config(mixed, port, wrong_name, certificate))
        expect_error(ctl, "override-still-verifies.test")

    assert [(label, sni) for label, sni, _ in upstream.seen] == [
        ("matching-override", UPSTREAM_NAME), ("skip", UPSTREAM_NAME),
    ], upstream.seen
    print(f"{binary}: DoT certificate name, SNI, trust and skip-cert-verify passed")


def check_connections(binary, upstream, certificate):
    ctl, mixed = free_ports(2)
    port = upstream.server_address[1]
    verification = f"#name-cert-verify={CERTIFICATE_NAME}"
    trusted = config(mixed, port, verification, certificate)
    upstream.seen.clear()
    labels = [f"burst-{i}" for i in range(9)]
    upstream.burst = Barrier(len(labels), timeout=4)
    upstream.release = {label: Event() for label in labels}

    def connections(label):
        return [connection for name, _, connection in upstream.seen if name == label]

    with daemon(binary, trusted, ctl, mixed):
        expect_answer(ctl, "first.test")
        expect_answer(ctl, "second.test")
        assert connections("first") == connections("second"), upstream.seen

        expect_answer(ctl, "retry-reused.test")
        failed, recovered = connections("retry-reused")
        assert connections("second") == [failed] and recovered != failed, upstream.seen
        expect_answer(ctl, "after-retry.test")
        assert connections("after-retry") == [recovered], upstream.seen
        expect_error(ctl, "wrong-id.test")

        with ThreadPoolExecutor(max_workers=len(labels)) as workers:
            requests = [workers.submit(expect_answer, ctl, f"{label}.test") for label in labels]
            for label, query in zip(labels, requests, strict=True):
                upstream.release[label].set()
                query.result()
        idle_order = [connections(label)[0] for label in labels]
        assert len(set(idle_order)) == len(labels), upstream.seen
        oldest, newest = idle_order[0], idle_order[-1]
        with upstream.closed_condition:
            assert upstream.closed_condition.wait_for(lambda: oldest in upstream.closed, 2), (
                idle_order, upstream.closed
            )
            assert not (set(idle_order[1:]) & upstream.closed), (idle_order, upstream.closed)
        expect_answer(ctl, "after-burst.test")
        assert connections("after-burst") == [newest], upstream.seen

        replace(ctl, config(mixed, port, verification + "&disable-reuse=true", certificate))
        expect_answer(ctl, "no-reuse-first.test")
        expect_answer(ctl, "no-reuse-second.test")
        assert connections("no-reuse-first") != connections("no-reuse-second"), upstream.seen
        assert connections("no-reuse-first")[0] not in idle_order, upstream.seen

    print(f"{binary}: DoT LIFO reuse, oldest eviction, stale retry, DNS ID checks and reload passed")


def check_bootstrap_reuse(binary, upstream, bootstrap, certificate):
    ctl, mixed = free_ports(2)
    bootstrap.queries = 0
    bootstrap.deny = False
    settings = config(
        mixed, upstream.server_address[1], f"#name-cert-verify={CERTIFICATE_NAME}",
        certificate, bootstrap.server_address[1],
    )
    with daemon(binary, settings, ctl, mixed):
        expect_answer(ctl, "before-bootstrap-loss.test")
        assert bootstrap.queries == 1, bootstrap.queries
        bootstrap.deny = True
        expect_answer(ctl, "after-bootstrap-loss.test")
        assert bootstrap.queries == 1, bootstrap.queries
    print(f"{binary}: live DoT connection survives loss of bootstrap DNS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        cert, key = stack.enter_context(tls["providers"]["loopback_certificate"](CERTIFICATE_NAME))
        upstream = socketserver.ThreadingTCPServer((LOOPBACK, 0), DnsTls)
        upstream.seen = []
        upstream.closed = set()
        upstream.closed_condition = Condition()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        context.sni_callback = lambda stream, name, _: setattr(stream, "sni", name)
        upstream.socket = context.wrap_socket(upstream.socket, server_side=True)
        stack.enter_context(serving(upstream))
        bootstrap = socketserver.UDPServer((LOOPBACK, 0), Bootstrap)
        stack.enter_context(serving(bootstrap))
        certificate = cert.read_text()
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                check_certificate_options(binary, upstream, certificate)
                check_connections(binary, upstream, certificate)
                check_bootstrap_reuse(binary, upstream, bootstrap, certificate)


if __name__ == "__main__":
    main()
