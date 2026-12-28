#!/usr/bin/env python3
"""Check Mihomo's range syntax and routing for DSCP, port and UID rules."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import socketserver
import subprocess
import sys
import tempfile

CASES = Path(__file__).resolve().parent
tcp = runpy.run_path(str(CASES / "shadowsocks-tcp-parity.py"))
process = runpy.run_path(str(CASES / "process-routing-parity.py"))
LOOPBACK = tcp["LOOPBACK"]
daemon, free_ports, proxy_client, request, serving = (
    tcp[name] for name in ("daemon", "free_ports", "proxy_client", "request", "serving")
)


def check_configuration(binary, home, env):
    range_limit = "intRanges error, too many ranges to use, maximum support 28 ranges"
    cases = [
        ("DSCP,46/0-2,DIRECT", ""),
        ("DSCP,*,DIRECT", ""),
        ("DSCP,63,DIRECT", ""),
        ("DSCP,256,DIRECT", "parse DSCP rule fail: invalid range: 256"),
        ("DSCP,///,DIRECT", ""),
        ("DST-PORT,[443-80],DIRECT", ""),
        ("DST-PORT,65535,DIRECT", ""),
        ("DST-PORT,65536,DIRECT", "payloadRule error, invalid range: 65536"),
        ("DST-PORT,80-65536,DIRECT", "payloadRule error, invalid range: 80-65536"),
        ("DST-PORT,/80/,DIRECT", ""),
        ("DST-PORT," + "/" * 27 + "80,DIRECT", ""),
        ("DST-PORT,*,DIRECT", "payloadRule error"),
        ("SRC-PORT,///,DIRECT", "payloadRule error"),
        ("IN-PORT,+80,DIRECT", "payloadRule error, invalid range: +80"),
        ("DST-PORT,18446744073709551616,DIRECT", "payloadRule error, invalid range: 18446744073709551616"),
        ("DSCP,63-64,DIRECT", "DSCP couldn't be negative or exceed 63"),
        ("DSCP,1-2-3,DIRECT", "parse DSCP rule fail: invalid range: 1-2-3"),
        ("DST-PORT," + "/" * 28 + "80,DIRECT", "payloadRule error, " + range_limit),
        ("DSCP," + "/" * 28 + ",DIRECT", "parse DSCP rule fail: " + range_limit),
    ]
    if sys.platform.startswith("linux"):
        cases += [
            ("UID,4294967295,DIRECT", ""),
            ("UID,4294967296,DIRECT", "payloadRule error, invalid range: 4294967296"),
            ("UID,4294968296,DIRECT", "payloadRule error, invalid range: 4294968296"),
            ("UID,*,DIRECT", "payloadRule error"),
            ("UID,3-2-1,DIRECT", "payloadRule error, invalid range: 3-2-1"),
        ]
    def verify(config, error):
        path = home / "config.yaml"
        path.write_text(json.dumps(config))
        checked = subprocess.run(
            [binary, "-d", str(home), "-f", str(path), "-t"], timeout=8, capture_output=True, text=True,
            env={**os.environ, **env},
        )
        output = checked.stdout + checked.stderr
        assert (checked.returncode == 0) == (not error), (binary, config, output)
        assert not error or error in output, (binary, error, output)

    for line, error in cases:
        verify({"rules": [line, "MATCH,REJECT"]}, f"rules[0] [{line}] error: {error}" if error else "")
    line = "DSCP,65,DIRECT"
    verify(
        {"sub-rules": {"nested": ["DSCP,46,DIRECT", line]}, "rules": ["MATCH,REJECT"]},
        f"sub-rules[nested][1] [{line}] error: DSCP couldn't be negative or exceed 63",
    )
    return len(cases) + 1


def check_routing(binary, destination, env):
    ctl, mixed = free_ports(2)
    variants = [
        ("DSCP,46/2-0,DIRECT", "DSCP"),
        ("DSCP,*,DIRECT", "DSCP"),
        ("DSCP,0/63,DIRECT", "DSCP"),
        ("DSCP,///,DIRECT", "DSCP"),
        (f"DST-PORT,/[65535-{destination}]//,DIRECT", "DstPort"),
        ("SRC-PORT,/[65535-1]/,DIRECT", "SrcPort"),
        (f"IN-PORT,/[{mixed + 1}-{mixed}]/,DIRECT", "InPort"),
        ("DSCP,1-2/63,REJECT", "Match"),
    ]
    # None of these may silently narrow to a value that matches this connection.
    invalid = ["DSCP,256/63,DIRECT", f"DST-PORT,/[{destination + 65537}-{destination}]//,DIRECT"]
    if sys.platform.startswith("linux") and os.getuid():
        variants.append((f"UID,/{os.getuid()}/,DIRECT", "Uid"))
        invalid.append(f"UID,/{os.getuid() + (1 << 32)}/,DIRECT")

    config = {
        "mixed-port": mixed, "mode": "rule", "log-level": "info",
        "find-process-mode": "strict", "rules": ["MATCH,DIRECT"],
    }
    with daemon(binary, json.dumps(config), ctl, mixed, env=env):
        for line in invalid:
            config["rules"] = [line, "MATCH,REJECT"]
            response = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
            assert response[0] == 400 and "invalid range:" in response[2]["message"], (binary, line, response)
        for line, rule in variants:
            final = "MATCH,DIRECT" if rule == "Match" else "MATCH,REJECT"
            config["rules"] = [line, final]
            # The pinned controller can report bound ports before the tunnel
            # starts forwarding. A completed reload waits for that transition.
            response = request(ctl, "PUT", "/configs", {"payload": json.dumps(config)})
            assert response[0] == 204, (binary, line, response)
            try:
                with proxy_client(mixed, destination, "socks5") as stream:
                    payload = b"integer range route"
                    stream.sendall(payload)
                    assert tcp["read"](stream, len(payload)) == payload
                    entry = process["tcp_connection"](ctl, stream)
                    raw = "" if rule == "Match" else line.split(",")[1]
                    assert (entry["rule"], entry["rulePayload"], entry["chains"]) == (
                        rule, raw, ["DIRECT"],
                    ), entry
                    if rule == "Uid":
                        assert entry["metadata"]["uid"] == os.getuid(), entry
            except (OSError, AssertionError) as err:
                raise AssertionError(f"{binary}: routing check failed for {line}") from err
    return len(variants), len(invalid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    paths = (args.original,) if args.reference_only else (args.original, args.build)
    with ExitStack() as stack:
        destination = stack.enter_context(serving(socketserver.ThreadingTCPServer(
            (LOOPBACK, 0), process["TcpEcho"],
        )))
        for path in filter(None, paths):
            binary = str(Path(path).resolve())
            with tempfile.TemporaryDirectory(prefix="mahoro-integer-range-rules-") as home:
                home = Path(home)
                env = {}
                parsed = check_configuration(binary, home, env)
                routed, rejected = check_routing(binary, destination, env)
                print(f"{binary}: {parsed} configuration, {rejected} rejected reload and {routed} live TCP routing checks passed",
                      flush=True)


if __name__ == "__main__":
    main()
