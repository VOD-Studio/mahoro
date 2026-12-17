#!/usr/bin/env python3
"""Compare rule validation order, diagnostics, reload and inbound match metadata."""

import argparse
import base64
from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import socket
import socketserver
import subprocess
import tempfile


ranges = runpy.run_path(str(Path(__file__).with_name("integer-range-rules-parity.py")))
process = ranges["process"]
LOOPBACK, daemon, free_ports, proxy_client, request, serving = (
    ranges[key] for key in ("LOOPBACK", "daemon", "free_ports", "proxy_client", "request", "serving")
)

INVALID = (
    "MATCH,Missing", "MATCH", "MATCH,", "NOTREAL,bad,Missing", "MISS,foo,DIRECT", "DOMAIN,,DIRECT",
    "DOMAIN-SUFFIX,a.example", "IP-CIDR,not-an-ip,DIRECT", "IP-CIDR6,::1/130,DIRECT",
    "IP-SUFFIX,nope,REJECT", "IN-TYPE,typo,DIRECT", "NETWORK,ICMP,DIRECT", "AND,broken,REJECT",
    "SUB-RULE,(NETWORK,tcp),Missing", "RULE-SET,Missing,REJECT", "NOT,((RULE-SET,Missing)),REJECT",
    "REMATCH-NAME,,DIRECT", "IN-NAME,test / /another,DIRECT", "IN-USER,/alice,REJECT",
    "IN-TYPE,bad//unknown,REJECT",
    "DOMAIN-REGEX,[,DIRECT", "PROCESS-NAME-REGEX,(,REJECT",
    "PROCESS-PATH-REGEX,*,REJECT", r"DOMAIN-REGEX,\9,REJECT", "DOMAIN-REGEX,abc),DIRECT",
)


def cases():
    for line in INVALID:
        chain = ["DOMAIN,example.invalid,DIRECT", line]
        yield {"rules": chain}, False
        yield {"sub-rules": {"local": chain}}, False
    yield {"rules": ["MATCH,GLOBAL"]}, True
    yield {"rules": ["SUB-RULE,(NETWORK,tcp),DIRECT", "MATCH,REJECT"]}, True
    yield {"sub-rules": {"local": ["SUB-RULE,(NETWORK,tcp),DIRECT"]}}, False
    yield {"sub-rules": {"foo": ["SUB-RULE,(NETWORK,tcp),bar"], "bar": ["MATCH,DIRECT"]}}, True
    yield {"sub-rules": {"local": ["SUB-RULE,(NETWORK,tcp),local"]}}, False


def http_connect(mixed, destination, host=LOOPBACK, *, auth=False):
    stream = socket.create_connection((LOOPBACK, mixed), timeout=5)
    try:
        target = f"{host}:{destination}"
        credentials = base64.b64encode(b"Alice:test").decode()
        header = f"Proxy-Authorization: Basic {credentials}\r\n" if auth else ""
        stream.sendall((f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
                        f"{header}\r\n").encode())
        with stream.makefile("rb") as reader:
            assert b" 200 " in reader.readline()
            http.client.parse_headers(reader)
        return stream
    except BaseException:
        stream.close()
        raise


def verify(binary, home, destination):
    ctl, mixed = free_ports(2)
    fallback = home / "fallback.log"
    env = {"RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
    initial = {"mixed-port": mixed, "mode": "rule", "rules": ["MATCH,DIRECT"]}
    errors = []
    with daemon(binary, json.dumps(initial), ctl, mixed, env=env):
        for fields, valid in cases():
            payload = json.dumps(fields)
            cli = subprocess.run([binary, "-d", home, "-f", "-", "-t"], input=payload,
                                 env={**os.environ, **env}, text=True, capture_output=True, timeout=10)
            assert cli.returncode == (0 if valid else 1), (binary, fields, cli)
            status, _, body = request(ctl, "PUT", "/configs", {"payload": payload})
            assert status == (204 if valid else 400), (binary, fields, status, body)
            if not valid:
                line, = [line for line in cli.stdout.splitlines() if " level=error msg=" in line]
                message = json.loads(line.split(" level=error msg=", 1)[1])
                assert body["message"] == message, (binary, fields, body, message)
                errors.append(message)
        routes = (
            ("IN-TYPE,socks,DIRECT", "socks4", "InType", "SOCKS"),
            ("IN-TYPE,socks,DIRECT", "socks5", "InType", "SOCKS"),
            ("IN-TYPE,socks / http,DIRECT", "socks5", "InType", "SOCKS / HTTP"),
            ("IN-NAME,Other / DEFAULT-MIXED,DIRECT", "socks5", "InName", "Other / DEFAULT-MIXED"),
            ("IN-USER,Alice / Bob,DIRECT", "auth", "InUser", "Alice / Bob"),
            (r"DOMAIN-REGEX,^RULE\.TEST$,DIRECT", "domain", "DomainRegex", r"^RULE\.TEST$"),
            (r"DOMAIN-REGEX,(?-i)^RULE\.TEST$,REJECT", "domain", "Match", ""),
            (r"DOMAIN-REGEX,^(?=RULE).*TEST$,DIRECT", "domain", "DomainRegex", "^(?=RULE).*TEST$"),
        )
        if Path("/proc/self/exe").exists():
            executable = os.readlink("/proc/self/exe")
            for key, kind, text in (("NAME", "ProcessNameRegex", Path(executable).name),
                                    ("PATH", "ProcessPathRegex", executable)):
                pattern = "^" + re.escape(text.swapcase()) + "$"
                routes += ((f"PROCESS-{key}-REGEX,{pattern},DIRECT", "process", kind, pattern),)
        for line, proto, kind, match in routes:
            config = initial | {"rules": [line, "MATCH,DIRECT" if kind == "Match" else "MATCH,REJECT"]}
            if proto == "auth":
                config["authentication"] = ["Alice:test"]
            elif proto == "domain":
                config["hosts"] = {"rule.test": LOOPBACK}
            elif proto == "process":
                config["find-process-mode"] = "strict"
            status, _, body = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
            assert status == 204, (binary, line, body)
            if proto == "domain":
                stream = http_connect(mixed, destination, "rule.test")
            elif proto == "auth":
                stream = http_connect(mixed, destination, auth=True)
            else:
                stream = proxy_client(mixed, destination, "socks5" if proto == "process" else proto)
            with stream:
                stream.sendall(b"rule")
                assert ranges["tcp"]["read"](stream, 4) == b"rule", (binary, line)
                entry = process["tcp_connection"](ctl, stream)
                assert (entry["rule"], entry["rulePayload"], entry["chains"]) == (
                    kind, match, ["DIRECT"],
                ), (binary, line, entry)
    assert not fallback.exists() or not fallback.read_bytes(), fallback
    print(f"{binary}: {len(list(cases()))} CLI/reload cases and {len(routes)} live TCP routes", flush=True)
    return errors


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=Path("reference/mihomo/bin/mihomo"))
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    reference = None
    with ExitStack() as stack:
        destination = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), process["TcpEcho"],
        )))
        for binary in (args.original, args.build, args.front_door):
            if binary is None:
                continue
            with tempfile.TemporaryDirectory(prefix="mahoro-rules-") as home:
                result = verify(str(binary.resolve()), Path(home), destination)
                if reference is None:
                    reference = result
                else:
                    for go, rust in zip(reference, result, strict=True):
                        assert go == rust, (binary, go, rust)


if __name__ == "__main__":
    main()
