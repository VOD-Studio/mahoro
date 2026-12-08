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


def wait_for_hits(port, index, target_hits=1):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        status, _, body = request(port, "GET", "/rules")
        assert status == 200
        hits = [rule["extra"]["hitCount"] for rule in body["rules"]]
        if hits[index] >= target_hits:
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


def wait_for_provider(port, name, count):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        result, _ = provider_list(port)
        if result[2]["providers"][name]["ruleCount"] == count:
            return result
        time.sleep(0.025)
    raise AssertionError(f"provider {name} did not reach {count} rules: {result}")


def file_providers(binary):
    control, mixed = free_ports(2)
    fixtures = {
        "rules/hosts.yaml": b"payload:\n  - '+.before.example.test'\n",
        "rules/ip.txt": b"# example\n192.0.2.0/24\ninvalid\n",
        "rules/compiled.mrs": Path(__file__).with_name("convert-ruleset-domain-text.out")
            .joinpath("domains.mrs").read_bytes(),
    }
    config = f"""
mixed-port: {mixed}
log-level: silent
rule-providers:
  hosts:
    type: file
    behavior: domain
    path: rules/hosts.yaml
    payload: ["+.fallback.example.test"]
  networks:
    type: file
    behavior: ipcidr
    format: text
    path: rules/ip.txt
  compiled:
    type: file
    behavior: domain
    format: mrs
    path: rules/compiled.mrs
rules:
  - RULE-SET,hosts,REJECT
  - RULE-SET,compiled,REJECT
  - MATCH,DIRECT
"""
    cases = {}
    with daemon(binary, config, control, mixed, fixtures) as home:
        cases["initial"] = wait_for_provider(control, "hosts", 1)
        assert cases["initial"][2]["providers"]["compiled"]["ruleCount"] == 2
        assert cases["initial"][2]["providers"]["networks"]["ruleCount"] == 1

        path = home / "rules/hosts.yaml"
        path.write_text("missing-payload")
        cases["malformed update"] = request(control, "PUT", "/providers/rules/hosts")
        cases["retained rules after parse failure"] = wait_for_provider(control, "hosts", 1)
        cases["retained rules match"] = connect_for_hit(control, mixed, "a.before.example.test", 0)

        new_file = path.with_suffix(".tmp")
        new_file.write_text("rules:\n  - '+.after.example.test'\n  - 'another.example.test'\n")
        new_file.replace(path)
        cases["watch atomic replacement"] = wait_for_provider(control, "hosts", 2)
        cases["file updated"] = request(control, "PUT", "/providers/rules/hosts")
        cases["new rules match"] = connect_for_hit(control, mixed, "a.after.example.test", 0, hits=2)
        cases["MRS rules match"] = connect_for_hit(control, mixed, "example.com", 1)

        path.unlink()
        status, headers, body = request(control, "PUT", "/providers/rules/hosts")
        cases["missing file update"] = status, headers, {"message": body["message"].replace(str(home), "<config directory>")}
        cases["retained rules after read failure"] = wait_for_provider(control, "hosts", 2)
    return cases


def connect_for_hit(control, mixed, host, index, hits=1):
    with socket.create_connection((LOOPBACK, mixed), timeout=4) as client:
        target = f"{host}:80"
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        return wait_for_hits(control, index, hits)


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
    parser.add_argument("--case", choices=("inline", "file"))
    args = parser.parse_args()
    cases = {"inline": inline, "file": file_providers}
    selected = (args.case,) if args.case else cases
    return bool(sum(compare(name, cases[name](args.original), cases[name](args.build)) for name in selected))


if __name__ == "__main__":
    raise SystemExit(main())
