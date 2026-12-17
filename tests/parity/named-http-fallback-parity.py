#!/usr/bin/env python3
"""Compare response headers, status and body for named HTTP transports on loopback."""

import argparse
from contextlib import ExitStack
from email.utils import parsedate_to_datetime
import http.client
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


shared = runpy.run_path(str(Path(__file__).with_name("vless-xhttp-shared-inbound-parity.py")))
LOOPBACK, daemon, dial, free_ports, request, UUID = (
    shared[key] for key in ("LOOPBACK", "daemon", "dial", "free_ports", "request", "UUID")
)
ROUTES = (
    ("GET", "/other"), ("HEAD", "/other"), ("POST", "/other"),
    ("GET", "/other//child?a=1&b=2"), ("HEAD", "/other//child"), ("POST", "/other//child"),
    ("GET", "/hub"), ("HEAD", "/hub"), ("GET", "/hub/"), ("HEAD", "/hub/"),
    ("POST", "/hub/"), ("POST", "/hub"), ("GET", "/hub//child?q=1&b=2"),
    ("GET", "/hub/%2e/%2F"), ("GET", "/hub//%79"), ("GET", "/hub//a%20b"), ("GET", "/h%75b?x=%2F"),
    ("POST", "/gun/Tun"), ("GET", "/gun/Tun"), ("POST", "/gun//Tun"),
)
TUNNEL = (("HEAD", "/tunnel/"), ("GET", "/tunnel/"), ("POST", "/tunnel/"), ("OPTIONS", "/tunnel/"))


def profiles():
    for protocol in ("vless", "vmess", "trojan"):
        for layers in ("gun", "ws", "gun+ws"):
            yield protocol, layers
    for layers in ("xhttp", "xhttp+ws", "xhttp+gun", "xhttp+gun+ws"):
        yield "vless", layers
    yield "vmess", "mekya"


def listener(protocol, layers, tls, port):
    credential = {"password": "fixture"} if protocol == "trojan" else {"uuid": UUID}
    options = {"type": protocol, "name": f"Fixture-{port}", "listen": LOOPBACK, "port": port,
               "users": [credential], "allow-insecure": True}
    if tls:
        options.update({"certificate": "server.pem", "private-key": "server.key"})
    if "ws" in layers:
        options["ws-path"] = "GET /hub/"
    if "gun" in layers:
        options["grpc-service-name"] = "gun"
    if "xhttp" in layers:
        options["xhttp-config"] = {"path": "/tunnel", "x-padding-bytes": "1-1", "mode": "auto"}
    if layers == "mekya":
        options["mekya-config"] = {"enable": True, "max-write-duration-ms": 5}
    return options


def probe(executable, port, identity, h2, method, path):
    content = "application/grpc" if path.startswith("/gun") else "text/plain"
    if h2:
        args = shared["ws"]["grpc"]["arguments"](executable, port, path, bool(identity), "")
        result = subprocess.run(args + ["-method", method, "-content", content, "-headers"],
                                text=True, capture_output=True, timeout=6, check=True)
        # The Go client also reports protocol violations such as DATA on a HEAD stream.
        assert not result.stderr, result.stderr
        reply = json.loads(result.stdout)
        assert reply["http"] == "HTTP/2.0", reply
        status, body = reply["status"], reply["body"]
        headers = {key.lower(): values for key, values in reply["headers"].items()}
    else:
        with dial(port, identity, "http/1.1") as stream:
            stream.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content}\r\n\r\n".encode())
            reply = http.client.HTTPResponse(stream, method=method)
            reply.begin()
            assert reply.version == 11
            status, body = reply.status, reply.read().decode()
            headers = {}
            for name, value in reply.getheaders():
                headers.setdefault(name.lower(), []).append(value)
    dates = headers.pop("date", [])
    assert len(dates) == 1, (dates, headers)
    date, = dates
    assert parsedate_to_datetime(date).utcoffset().total_seconds() == 0, date
    if method == "HEAD":
        assert not body
    return status, body, headers


def verify(binary, executable, identity, expected=None):
    cases = [(protocol, layers, tls) for protocol, layers in profiles() for tls in (False, True)]
    ctl, mixed, *ports = free_ports(len(cases) + 2)
    listeners = [listener(*case, port) for case, port in zip(cases, ports, strict=True)]
    config = json.dumps({"mixed-port": mixed, "listeners": listeners, "log-level": "warning", "rules": ["MATCH,DIRECT"]})
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    answers = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-named-http-fallback-") as directory:
        fallback = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            for (protocol, layers, tls), port in zip(cases, ports, strict=True):
                routes = TUNNEL if layers == "mekya" else ROUTES + (TUNNEL if "xhttp" in layers else ())
                for h2 in (False, True):
                    if (h2 and layers == "ws") or (not h2 and layers == "gun"):
                        continue
                    for method, path in routes:
                        key = protocol, layers, tls, h2, method, path
                        try:
                            actual = probe(executable, port, identity if tls else None, h2, method, path)
                        except (AssertionError, OSError, ValueError, http.client.HTTPException,
                                subprocess.SubprocessError) as error:
                            raise AssertionError((binary, key, error)) from error
                        if expected is not None:
                            assert actual == expected[key], (binary, key, expected[key], actual)
                        answers[key] = actual
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    print(f"{binary}: {len(answers)} HTTP/1.1 and HTTP/2 response checks passed", flush=True)
    return answers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    with ExitStack() as stack:
        executable = shared["xhttp"]["go_fixture"](stack, "trojan-grpc-probe")
        certificate = shared["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
        identity = stack.enter_context(certificate("localhost"))
        baseline = verify(str(Path(args.original).resolve(strict=True)), executable, identity)
        for binary in (args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve(strict=True)), executable, identity, baseline)


if __name__ == "__main__":
    main()
