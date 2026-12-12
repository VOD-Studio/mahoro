#!/usr/bin/env python3
"""Verify nested ShadowQUIC listener options through every config-test input."""

import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile


VALID_UPSTREAM = '    jls-upstream: {addr: "127.0.0.1:9"}\n'
LISTENER = "listeners:\n  - name: fixture\n    type: shadowquic\n"
MISSING_ADDR = "'jls-upstream' has unset fields: addr"
REQUIRED_UPSTREAM = "'' has unset fields: jls-upstream"


def wrong_type(field, expected, actual):
    return f"'{field}' expected type '{expected}', got unconvertible type '{actual}'"


def bad_rate(value, reason="invalid syntax"):
    return (f"cannot parse 'jls-upstream.rate-limit' as int: strconv.ParseUint: "
            f"parsing {value}: {reason}")


CASES = (
    ("omitted upstream", "", REQUIRED_UPSTREAM),
    ("empty map", "    jls-upstream: {}\n", MISSING_ADDR),
    ("partial map", "    jls-upstream: {sni: 'local host'}\n", MISSING_ADDR),
    ("null upstream", "    jls-upstream: null\n", None),
    ("null address", "    jls-upstream: {addr: null}\n", None),
    ("empty address", "    jls-upstream: {addr: ''}\n", None),
    ("quoted address", VALID_UPSTREAM, None),
    ("inferred hostname", "    jls-upstream: {addr: 'localhost:9'}\n", None),
    ("matching explicit name", "    jls-upstream: {addr: 'localhost:9', sni: localhost}\n", None),
    ("empty name", "    jls-upstream: {addr: 'localhost:9', sni: ''}\n", None),
    ("null name", "    jls-upstream: {addr: 'localhost:9', sni: null}\n", None),
    ("wrong name type", "    jls-upstream: {addr: 'localhost:9', sni: false}\n",
     wrong_type("jls-upstream.sni", "string", "bool")),
    ("normalized keys", '    JLS_UPSTREAM: {"ADDR": "127.0.0.1:9"}\n', None),
    ("wrong upstream type", "    jls-upstream: false\n",
     "'jls-upstream' expected a map, got 'bool'"),
    ("wrong address type", "    jls-upstream: {addr: false}\n",
     wrong_type("jls-upstream.addr", "string", "bool")),
    ("wrong sibling types", "    jls-upstream: {proxy: false, sni: false}\n",
     ",".join((wrong_type("jls-upstream.sni", "string", "bool"),
               wrong_type("jls-upstream.proxy", "string", "bool"), MISSING_ADDR))),
    ("wrong user and listen types",
     "    jls-upstream: {}\n    users: [{password: false}]\n    listen: false\n",
     ",".join((wrong_type("users[0].password", "string", "bool"),
               "'users[0]' has unset fields: username", MISSING_ADDR,
               wrong_type("listen", "string", "bool")))),
    ("wrong zero-rtt type", "    jls-upstream: {}\n    zero-rtt: wrong\n",
     f"{MISSING_ADDR},{wrong_type('zero-rtt', 'bool', 'string')}"),
    ("quoted bad rate", r'    jls-upstream: {rate-limit: "bad \"quote\""}' + "\n",
     ",".join((bad_rate(r'"bad \"quote\""'), MISSING_ADDR))),
    ("empty rate", "    jls-upstream: {rate-limit: ''}\n",
     ",".join((bad_rate('""'), MISSING_ADDR))),
    ("percent in rate", "    jls-upstream: {rate-limit: '%s'}\n",
     ",".join((bad_rate('"%!!(MISSING)!(MISSING)s(MISSING)"'), MISSING_ADDR))),
    ("wrong rate type", "    jls-upstream: {rate-limit: false}\n",
     f"{wrong_type('jls-upstream.rate-limit', 'uint64', 'bool')},{MISSING_ADDR}"),
    ("overflowing rate", "    jls-upstream: {rate-limit: '18446744073709551616'}\n",
     ",".join((bad_rate('"18446744073709551616"', "value out of range"), MISSING_ADDR))),
    ("missing address with semantic version error",
     "    jls-upstream: {}\n    quic-versions: [v3]\n", MISSING_ADDR),
    ("scalar ALPN", VALID_UPSTREAM + "    alpn: h3\n", "'alpn' is not a slice"),
    ("mapping ALPN", VALID_UPSTREAM + "    alpn: {}\n", "'alpn' is not a slice"),
    ("boolean ALPN entry", VALID_UPSTREAM + "    alpn: [h3, false]\n",
     wrong_type("alpn[1]", "string", "bool")),
    ("mapping ALPN entry", VALID_UPSTREAM + "    alpn: [h3, {}]\n",
     wrong_type("alpn[1]", "string", "map[string]interface {}")),
    ("nested ALPN entry", VALID_UPSTREAM + "    alpn: [h3, [h2]]\n",
     wrong_type("alpn[1]", "string", "[]interface {}")),
    ("numeric ALPN", VALID_UPSTREAM + "    alpn: [42]\n", None),
    ("null ALPN entry", VALID_UPSTREAM + "    alpn: [null]\n", None),
    ("null ALPN", VALID_UPSTREAM + "    alpn: null\n", None),
    ("empty ALPN", VALID_UPSTREAM + "    alpn: []\n", None),
    ("malformed ALPN and version list", VALID_UPSTREAM + "    alpn: h3\n    quic-versions: v1\n",
     "'alpn' is not a slice,'quic-versions' is not a slice"),
    ("missing address and malformed ALPN", "    jls-upstream: {}\n    alpn: h3\n",
     f"{MISSING_ADDR},'alpn' is not a slice"),
    ("scalar supported version", VALID_UPSTREAM + "    quic-versions: v1\n",
     "'quic-versions' is not a slice"),
    ("scalar unsupported version", VALID_UPSTREAM + "    quic-versions: v3\n",
     "'quic-versions' is not a slice"),
    ("mapping version list", VALID_UPSTREAM + "    quic-versions: {}\n",
     "'quic-versions' is not a slice"),
    ("boolean version entry", VALID_UPSTREAM + "    quic-versions: [v1, false]\n",
     wrong_type("quic-versions[1]", "string", "bool")),
    ("mapping version entry", VALID_UPSTREAM + "    quic-versions: [{}]\n",
     wrong_type("quic-versions[0]", "string", "map[string]interface {}")),
    ("nested version list", VALID_UPSTREAM + "    quic-versions: [[v1]]\n",
     wrong_type("quic-versions[0]", "string", "[]interface {}")),
    ("missing address and malformed version list", "    jls-upstream: {}\n    quic-versions: v1\n",
     f"{MISSING_ADDR},'quic-versions' is not a slice"),
    ("numeric version and aliases", VALID_UPSTREAM + "    quic-versions: [1, v2, ' RFC_9369 ']\n", None),
    ("null version list", VALID_UPSTREAM + "    quic-versions: null\n", None),
    ("empty version list", VALID_UPSTREAM + "    quic-versions: []\n", None),
    ("unknown version label", VALID_UPSTREAM + "    quic-versions: [v3]\n", None),
    ("null version entry", VALID_UPSTREAM + "    quic-versions: [null]\n", None),
)


def verify(binary):
    with tempfile.TemporaryDirectory(prefix="shadowquic-listener-config-") as directory:
        home = Path(directory)
        config = home / "config.yaml"
        fallback = home / "fallback.log"
        env = {**os.environ, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        for name, payload, diagnostic in CASES:
            contents = (LISTENER + payload).encode()
            config.write_bytes(contents)
            for source, options, stdin in (
                ("file", ["-f", config], None),
                ("stdin", ["-f", "-"], contents),
                ("base64", ["-config", base64.b64encode(contents).decode("ascii")], None),
            ):
                result = subprocess.run([binary, "-t", "-d", home, *options], input=stdin,
                                        capture_output=True, timeout=10, env=env)
                output = (result.stdout + result.stderr).decode()
                context = (binary, name, source, result.returncode, output)
                if diagnostic is None:
                    assert result.returncode == 0 and "test is successful" in output, context
                else:
                    assert result.returncode == 1, context
                    messages = [json.loads(line.split(" msg=", 1)[1])
                                for line in output.splitlines() if " msg=\"listener 0:" in line]
                    assert messages == [f"listener 0: {diagnostic}"], context
                assert not fallback.exists() or not fallback.read_bytes(), context
    print(f"{binary}: {len(CASES)} listener cases passed through file, stdin and Base64", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", required=True, type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    verify(args.original.resolve())
    for binary in (args.build, args.front_door):
        if binary is not None:
            verify(binary.resolve())


if __name__ == "__main__":
    main()
