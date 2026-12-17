#!/usr/bin/env python3
"""Check cleartext HTTP DNS upstream URLs against the reference daemon."""

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import runpy
import socket
from urllib.parse import parse_qs, urlsplit


doq = runpy.run_path(str(Path(__file__).with_name("dns-quic-parity.py")))
daemon, free_ports, replace, expect_answer, LOOPBACK = (
    doq[name] for name in ("daemon", "free_ports", "replace", "expect_answer", "LOOPBACK")
)
wire_reply = doq["tls"]["retry"]["routing"]["response"]
listener = runpy.run_path(str(Path(__file__).with_name("dns-listener-parity.py")))
ANSWER = "192.0.2.128"
AUTH = "Basic " + base64.b64encode(b"fixture user:p@ss").decode()


class DnsHttp(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        arguments = parse_qs(url.query)
        assert list(arguments) == ["dns"], arguments
        encoded = arguments["dns"][0]
        query = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        assert query[:2] == b"\0\0" and self.headers.get("Accept") == "application/dns-message"
        label = query[13:13 + query[12]].decode()
        self.server.seen[label] = url.path, self.headers.get("Authorization"), self.headers["Host"]
        if label == "private" and self.headers.get("Authorization") != AUTH:
            self.send_error(401)
            return
        reply = wire_reply(query, LOOPBACK if label == "upstream" else ANSWER)
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *_):
        pass


def exercise(binary, upstream, port):
    ctl, mixed, dns_port = free_ports(3)
    origin = f"http://{LOOPBACK}:{port}"
    named = f"http://upstream.test:{port}/custom/dns%20query?ignored=1#h3=true"
    line = f"  listen: {LOOPBACK}:{dns_port}\n  prefer-h3: true\n"
    dns_config = doq["config"](mixed, named, origin + "?old=value") + line
    upstream.seen.clear()
    with daemon(binary, dns_config, ctl, mixed):
        expect_answer(ctl, "queried.test", ANSWER)
        assert upstream.seen["upstream"] == ("/", None, f"{LOOPBACK}:{port}"), upstream.seen
        assert upstream.seen["queried"] == ("/custom/dns%20query", None, f"upstream.test:{port}"), upstream.seen

        private = f"http://fixture%20user:p%40ss@{LOOPBACK}:{port}/private"
        replace(ctl, doq["config"](mixed, private, origin) + line)
        expect_answer(ctl, "private.test", ANSWER)
        assert upstream.seen["private"] == ("/private", AUTH, f"{LOOPBACK}:{port}"), upstream.seen

        plain = private.replace("fixture%20user:p%40ss@", "")
        replace(ctl, doq["config"](mixed, plain, origin) + line)
        doq["expect_error"](ctl, "private.test")
        assert upstream.seen["private"][1] is None, upstream.seen

        replace(ctl, doq["config"](mixed, origin + "?old=value", origin) + line)
        query = listener["question"]("id.test", identifier=0x3344)
        wire = listener["udp_query"](dns_port, query)
        _, records, _ = listener["decode"](wire, query)
        assert socket.inet_ntoa(records[0][-1]) == ANSWER, records
        assert upstream.seen["id"][0] == "/", upstream.seen
    print(f"{binary}: cleartext DoH, URL paths, Basic authentication, bootstrap and DNS ID passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    upstream = ThreadingHTTPServer((LOOPBACK, 0), DnsHttp)
    upstream.seen = {}
    with listener["serving"](upstream) as port:
        for binary in (args.original, args.build):
            if binary:
                exercise(str(Path(binary).resolve()), upstream, port)


if __name__ == "__main__":
    main()
