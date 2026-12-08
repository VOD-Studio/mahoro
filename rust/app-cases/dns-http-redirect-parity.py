#!/usr/bin/env python3
"""Compare HTTP DNS redirect URLs, credentials and limits."""

import argparse
import base64
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import runpy
import tempfile
from urllib.parse import parse_qs, urlsplit


http = runpy.run_path(str(Path(__file__).with_name("dns-http-parity.py")))
doq = http["doq"]
daemon, free_ports, replace, expect_answer, expect_error, LOOPBACK = (
    doq[name] for name in ("daemon", "free_ports", "replace", "expect_answer", "expect_error", "LOOPBACK")
)
AUTH, ANSWER = http["AUTH"], http["ANSWER"]


class RedirectDns(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        authorization = self.headers.get("Authorization")
        dns = parse_qs(url.query).get("dns", [""])[0]
        label = ""
        if dns:
            query = base64.urlsafe_b64decode(dns + "=" * (-len(dns) % 4))
            label = query[13:13 + query[12]].decode()
            assert query[:2] == b"\0\0" and self.headers.get("Accept") == "application/dns-message"
        self.server.seen.append((url.path, label, self.headers["Host"], authorization))
        location = None
        reply = b""
        status = 200
        if url.path == "/entry":
            if label == "relative":
                status, location = 301, f"final?dns={dns}"
            elif label == "cross":
                status, location = 302, f"http://redirect.test:{self.server.redirect_port}/final?dns={dns}"
            elif label == "absolute":
                status, location = 303, f"http://{self.headers['Host']}/final?dns={dns}"
            elif label == "missing-query":
                status, location = 307, "/final"
            elif label == "loop":
                status, location = 308, f"/loop/1?dns={dns}"
            elif label == "missing-location":
                status = 302
            elif label == "redirect-bootstrap":
                status, location = 302, f"http://localhost:{self.server.redirect_port}/bootstrap?dns={dns}"
        elif url.path.startswith("/loop/") and label == "loop":
            hop = int(url.path.rsplit("/", 1)[-1])
            status, location = 308, f"/loop/{hop + 1}?dns={dns}"
        elif not dns:
            status = 400
        else:
            reply = http["wire_reply"](query, LOOPBACK if url.path == "/bootstrap" else ANSWER)
        self.send_response(status)
        if location is not None:
            self.send_header("Location", location)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *_):
        pass


def exercise(binary, origin, target):
    ctl, mixed = free_ports(2)
    port = origin.server_address[1]
    redirect_port = target.server_address[1]
    nameserver = f"http://fixture%20user:p%40ss@{LOOPBACK}:{port}/entry"
    bootstrap = f"http://{LOOPBACK}:{port}/bootstrap"
    origin.seen.clear()
    target.seen.clear()
    with daemon(binary, doq["config"](mixed, nameserver, bootstrap), ctl, mixed):
        expect_answer(ctl, "relative.test", ANSWER)
        assert origin.seen == [
            ("/entry", "relative", f"{LOOPBACK}:{port}", AUTH),
            ("/final", "relative", f"{LOOPBACK}:{port}", AUTH),
        ], origin.seen

        expect_answer(ctl, "absolute.test", ANSWER)
        assert origin.seen[-1] == ("/final", "absolute", f"{LOOPBACK}:{port}", None), origin.seen

        expect_answer(ctl, "cross.test", ANSWER)
        assert origin.seen[-1] == ("/bootstrap", "redirect", f"{LOOPBACK}:{port}", None), origin.seen
        assert target.seen == [("/final", "cross", f"redirect.test:{redirect_port}", None)], target.seen

        expect_error(ctl, "missing-query.test")
        assert ("/final", "", f"{LOOPBACK}:{port}", AUTH) in origin.seen, origin.seen
        expect_error(ctl, "missing-location.test")
        expect_error(ctl, "loop.test")
        hops = {path for path, label, *_ in origin.seen if label == "loop"}
        assert hops == {"/entry", *(f"/loop/{hop}" for hop in range(1, 10))}, hops

        named = f"http://redirect-bootstrap.test:{port}/final"
        replace(ctl, doq["config"](mixed, named, f"http://{LOOPBACK}:{port}/entry"))
        expect_answer(ctl, "bootstrapped.test", ANSWER)
        assert target.seen[-1] == ("/bootstrap", "redirect-bootstrap", f"localhost:{redirect_port}", None), target.seen
        assert ("/final", "bootstrapped", f"redirect-bootstrap.test:{port}", None) in origin.seen, origin.seen
    print(f"{binary}: HTTP DNS redirect URLs, Basic credentials, bootstrap and limit passed")


def exercise_encrypted(binary, port, events, certificate, protocol):
    ctl, mixed = free_ports(2)
    endpoint = f"https://{LOOPBACK}:{port}/custom/dns-query"
    if protocol == "h3":
        endpoint += "#h3=true"
    with daemon(binary, doq["config"](mixed, endpoint, endpoint, certificate), ctl, mixed):
        expect_answer(ctl, "redirect-relative.test", doq["ANSWER"])
        expect_answer(ctl, "redirect-cross.test", doq["ANSWER"])
        if protocol == "h3":
            expect_answer(ctl, "redirect-pinned.test", doq["ANSWER"])

    def hops(label):
        replies = [event for event in events if event.get("label") == label]
        assert [event["path"] for event in replies] == ["/custom/dns-query", "/redirect/dns-query"], replies
        assert all(event["proto"] == int(protocol[1]) for event in replies), replies
        return replies

    first, last = hops("redirect-relative")
    assert first["remote"] == last["remote"], (first, last)
    first, last = hops("redirect-cross")
    assert last["host"] == f"peer.test:{port}" and first["remote"] != last["remote"], (first, last)
    if protocol == "h3":
        _, last = hops("redirect-pinned")
        assert last["host"] == "unresolvable.test:1" and last["sni"] == "", last
        assert all(event.get("label") != "unresolvable" for event in events), events
    else:
        assert last["sni"] == "peer.test", last
        assert any(event.get("label") == "peer" for event in events), events
    print(f"{binary}: {protocol} DNS relative and cross-authority redirects passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    with ExitStack() as stack:
        tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-doh-redirect-"))
        exe = doq["go_server"](tmp)
        cert, key = stack.enter_context(doq["tls"]["providers"]["loopback_certificate"]("peer.test"))
        origin, target = (ThreadingHTTPServer((LOOPBACK, 0), RedirectDns) for _ in range(2))
        for server in (origin, target):
            server.seen = []
            stack.enter_context(http["listener"]["serving"](server))
        origin.redirect_port = target.server_address[1]
        for binary in (args.original, args.build):
            if binary:
                binary = str(Path(binary).resolve())
                exercise(binary, origin, target)
                for protocol in ("h2", "h3"):
                    with doq["server"](exe, cert, key, protocol=protocol) as (port, events):
                        exercise_encrypted(binary, port, events, cert.read_text(), protocol)


if __name__ == "__main__":
    main()
