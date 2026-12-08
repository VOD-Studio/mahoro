#!/usr/bin/env python3
"""Replay provider API and routing cases against two local daemon builds."""

import argparse
import datetime
import difflib
import json
from pathlib import Path
import runpy
import socket
import time

controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
daemon = controller["daemon"]
free_ports = controller["free_ports"]
proxy_client = controller["proxy_client"]
request = controller["request"]
LOOPBACK = controller["LOOPBACK"]


def provider_list(port):
    status, headers, body = request(port, "GET", "/providers/rules")
    assert status == 200, (status, body)
    timestamps = {}
    for name, provider in body["providers"].items():
        timestamps[name] = datetime.datetime.fromisoformat(provider.pop("updatedAt"))
    return (status, headers, body), timestamps


def wait_for_hits(port, index):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        status, _, body = request(port, "GET", "/rules")
        assert status == 200
        hits = [rule["extra"]["hitCount"] for rule in body["rules"]]
        if hits[index]:
            return hits
        time.sleep(0.025)
    raise AssertionError(f"rule {index} missed: {hits}")


def inline(binary):
    control, mixed = free_ports(2)
    cases = {}
    with socket.socket() as backend:
        backend.bind((LOOPBACK, 0))
        backend.listen()
        backend.settimeout(5)
        target = backend.getsockname()[1]
        config = f"""
mixed-port: {mixed}
log-level: silent
rule-providers:
  domain/provider:
    type: inline
    behavior: domain
    format: mrs
    payload: ["+.example.test", "+.example.test", "invalid/domain", ""]
  classical:
    type: inline
    behavior: classical
    payload: ["DST-PORT,{target}", "MATCH", "RULE-SET,domain/provider"]
  source:
    type: inline
    behavior: ipcidr
    payload: ["127.0.0.1/32", "invalid"]
rules:
  - RULE-SET,domain/provider,REJECT
  - RULE-SET,classical,DIRECT
  - RULE-SET,source,REJECT,src
  - MATCH,DIRECT
"""
        with daemon(binary, config, control, mixed):
            cases["list"], before = provider_list(control)
            provider_path = "/providers/rules/domain%2Fprovider"
            cases["update denied"] = request(control, "PUT", provider_path, auth=None)
            cases["update unknown"] = request(control, "PUT", "/providers/rules/missing")
            cases["get known"] = request(control, "GET", provider_path)
            cases["get unknown"] = request(control, "GET", "/providers/rules/missing")
            cases["update encoded name"] = request(control, "PUT", provider_path + "/")
            cases["list after refresh"], after = provider_list(control)
            assert after["domain/provider"] > before["domain/provider"]
            assert after["classical"] == before["classical"]

            with proxy_client(mixed, target, "http") as client:
                upstream, _ = backend.accept()
                with upstream:
                    upstream.settimeout(5)
                    client.sendall(b"probe")
                    assert upstream.recv(5, socket.MSG_WAITALL) == b"probe"
                cases["classical routing"] = wait_for_hits(control, 1)
                snapshot = request(control, "GET", "/connections")[2]
                # The backend can close before the snapshot is taken. Check the rule hit independently.
                assert snapshot["uploadTotal"] >= 5

            with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
                domain = f"www.example.test:{target}"
                client.sendall(f"CONNECT {domain} HTTP/1.1\r\nHost: {domain}\r\n\r\n".encode())
                cases["domain routing"] = wait_for_hits(control, 0)

            cases["disable classical"] = request(control, "PATCH", "/rules/disable", {"1": True})
            with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
                endpoint = f"{LOOPBACK}:{target}"
                client.sendall(f"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n\r\n".encode())
                cases["source routing"] = wait_for_hits(control, 2)

    # These records contain the same rule but each process used a separately allocated backend port.
    for name in ("list", "list after refresh"):
        payload = cases[name][2]["providers"]["classical"]["payload"]
        index = payload.index(f"DST-PORT,{target}")
        payload[index] = "DST-PORT,<target port>"
    return cases


def compare(name, expected, actual):
    failed = 0
    assert expected.keys() == actual.keys()
    for case, value in expected.items():
        if actual[case] == value:
            continue
        failed += 1
        left = json.dumps(value, indent=2, sort_keys=True).splitlines()
        right = json.dumps(actual[case], indent=2, sort_keys=True).splitlines()
        print(f"FAIL {name}: {case}")
        print("\n".join(difflib.unified_diff(left, right, fromfile="mihomo", tofile="mahoro", lineterm="")))
    print(f"Rule providers {name} parity {len(expected) - failed}/{len(expected)}")
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    args = parser.parse_args()
    return bool(compare("inline", inline(args.original), inline(args.build)))


if __name__ == "__main__":
    raise SystemExit(main())
