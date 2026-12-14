#!/usr/bin/env python3
"""Compare the named HTTP/1 request parser, OPTIONS and connection reuse on loopback."""

import argparse
from email.utils import parsedate_to_datetime
import http.client
import json
from pathlib import Path
import runpy
import tempfile


fallback = runpy.run_path(str(Path(__file__).with_name("named-http-fallback-parity.py")))
daemon, dial, free_ports, listener, profiles, request = (
    fallback[key] for key in ("daemon", "dial", "free_ports", "listener", "profiles", "request")
)


def cases():
    host = "Host: localhost"
    for label, line in (
        ("missing host", "GET /other HTTP/1.1"),
        ("HTTP/1.0", "GET /other HTTP/1.0"),
        ("target authority only", "GET http://localhost/other HTTP/1.1"),
        ("empty host", "GET /other HTTP/1.1\r\nHost: "),
        ("malformed host", "GET /other HTTP/1.1\r\nHost: local host"),
        ("duplicate host", f"GET /other HTTP/1.1\r\n{host}\r\n{host}"),
        ("IPv6 zone", "GET /other HTTP/1.1\r\nHost: [fe80::1%25lo]:443"),
        ("host port", "GET /other HTTP/1.1\r\nHost: localhost:example"),
        ("broken path", f"GET /other% HTTP/1.1\r\n{host}"),
        ("broken hex", f"GET /hub/a%zz HTTP/1.1\r\n{host}"),
        ("raw query", f"GET /other?x=% HTTP/1.1\r\n{host}"),
        ("escaped slash", f"GET /other%2f HTTP/1.1\r\n{host}"),
        ("asterisk", f"GET * HTTP/1.1\r\n{host}"),
        ("unknown expectation", f"GET /other HTTP/1.1\r\n{host}\r\nExpect: more"),
        ("continue token", f"GET /other HTTP/1.1\r\n{host}\r\nExpect: more, 100-continue"),
        ("invalid name", f"GET /other HTTP/1.1\r\n{host}\r\nWrong Header: a"),
        ("missing delimiter", f"GET /other HTTP/1.1\r\n{host}\r\nUnknown"),
        ("invalid length", f"GET /other HTTP/1.1\r\n{host}\r\nContent-Length: wrong"),
        ("unknown transfer encoding", f"GET /other HTTP/1.1\r\n{host}\r\nTransfer-Encoding: gzip"),
        ("unsupported version", f"GET /other HTTP/3.0\r\n{host}"),
        ("101 fields", f"GET /other HTTP/1.1\r\n{host}" + "\r\nVary: text" * 100),
        ("many fields", f"GET /other HTTP/1.1\r\n{host}" + "\r\nX-Custom: line" * 300),
        ("large field", f"GET /other HTTP/1.1\r\n{host}\r\nX-Extra: " + "q" * 524288),
        ("header read limit", f"GET /other HTTP/1.1\r\n{host}\r\nX-Extra: " + "q" * ((1 << 20) + 4096)),
    ):
        yield label, [(line + "\r\n\r\n").encode()]
    for size in (0, 4096, 4097):
        raw = [f"OPTIONS * HTTP/1.1\r\n{host}\r\nContent-Length: {size}\r\n\r\n".encode() + b"x" * size]
        if size <= 4096:
            raw.append(f"GET /other HTTP/1.1\r\n{host}\r\n\r\n".encode())
        yield f"global OPTIONS body size {size}", raw


def probe(port, identity, inputs):
    answers = []
    with dial(port, identity, "http/1.1") as stream:
        for raw in inputs:
            stream.sendall(raw)
            reply = http.client.HTTPResponse(stream)
            reply.begin()
            body = reply.read()
            headers = {}
            for name, value in reply.getheaders():
                if name.lower() == "date":
                    assert parsedate_to_datetime(value).utcoffset().total_seconds() == 0, value
                    value = "GMT"
                headers.setdefault(name.lower(), []).append(value)
            if reply.will_close:
                assert stream.recv(1) == b"", "expected EOF"
            answers.append((reply.version, reply.status, reply.reason, headers, body))
    return answers


def verify(binary, identity, expected=None):
    listeners = [(protocol, layers, tls) for protocol, layers in profiles()
                 if layers != "gun" for tls in (False, True)]
    ctl, mixed, *ports = free_ports(len(listeners) + 2)
    entries = [listener(*case, port) for case, port in zip(listeners, ports, strict=True)]
    config = json.dumps({"mixed-port": mixed, "listeners": entries, "log-level": "warning", "rules": ["MATCH,DIRECT"]})
    files = {name: path.read_bytes() for name, path in zip(("server.pem", "server.key"), identity, strict=True)}
    results = {}
    with tempfile.TemporaryDirectory(prefix="mahoro-named-http1-") as directory:
        log = Path(directory, "fallback.log")
        with daemon(binary, config, ctl, mixed, files, env={"RUST_ANYTHING_FALLBACK_LOG": str(log)}):
            assert request(ctl, "PUT", "/configs", {"payload": config})[0] == 204
            for (protocol, layers, tls), port in zip(listeners, ports, strict=True):
                for label, inputs in cases():
                    key = protocol, layers, tls, label
                    try:
                        answers = probe(port, identity if tls else None, inputs)
                    except (AssertionError, OSError, http.client.HTTPException) as error:
                        raise AssertionError((binary, key, error)) from error
                    if expected is not None:
                        assert answers == expected[key], (binary, key, expected[key], answers)
                    results[key] = answers
        assert not log.exists() or not log.read_bytes(), log.read_text()
    print(f"{binary}: {len(results)} HTTP/1 checks passed across {len(listeners)} listeners", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="target/debug/mihomo")
    args = parser.parse_args()
    certificate = fallback["shared"]["wire"]["gun"]["shadow"]["trojan"]["mtls"]["provider"]["loopback_certificate"]
    with certificate("localhost") as identity:
        baseline = verify(str(Path(args.original).resolve(strict=True)), identity)
        for binary in (args.build, args.front_door):
            if binary:
                verify(str(Path(binary).resolve(strict=True)), identity, baseline)


if __name__ == "__main__":
    main()
