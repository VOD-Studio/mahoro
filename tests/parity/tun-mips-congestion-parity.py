#!/usr/bin/env python3
"""Compare the TUN congestion setting at startup and reload in a private Linux network."""

import argparse
import json
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


CASES = Path(__file__).resolve().parent
strict = runpy.run_path(str(CASES / "tun-strict-route-parity.py"))
base, config, policy, update = (strict[key] for key in ("base", "config", "policy", "update"))
controller, device, tun = (base[key] for key in ("controller", "device", "tun"))
TARGETS = ((socket.AF_INET, strict["TARGET4"]), (socket.AF_INET6, strict["TARGET6"]))
PAYLOAD = bytes(range(256)) * 128
SETTING = "congestion-controller"


def traffic():
    for domain, target in TARGETS:
        with socket.create_connection((target, tun["TCP_PORT"]), timeout=5) as tcp:
            for _ in range(4):
                tcp.sendall(PAYLOAD)
                assert tun["read"](tcp, len(PAYLOAD)) == PAYLOAD
        with socket.socket(domain, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.connect((target, tun["UDP_PORT"]))
            udp.sendall(PAYLOAD[:512])
            assert udp.recv(1024) == PAYLOAD[:512]


def record(phase, state):
    print(json.dumps({"phase": phase, "config": {
        key: state.get(key) for key in ("enable", "stack", SETTING)
    }, "policy": policy()}), flush=True)


def exercise(binary, parent_namespace):
    assert str(Path("/proc/self/ns/net").readlink()) != parent_namespace
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-congestion-") as directory:
        baseline = policy()
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        off = config(mixed, enabled=False)
        with controller["daemon"](binary, json.dumps(off), ctl, mixed, env=env) as home:
            for stack, label in (("mips", ""), ("mips", "ReNo"), ("mips", "CUBIC"),
                                 ("mips", "bbr"), ("mips", "BbR3"), ("gvisor", "unknown"),
                                 ("mixed", "unknown"), ("system", "unknown")):
                body = config(mixed, stack=stack, **{SETTING: label})
                state = update(ctl, body)
                assert state["enable"] and device(), (state, Path(home, "process.log").read_text())
                assert state.get(SETTING, "") == label, state
                traffic()
                record(f"{stack}/{label}", state)
                if label == "CUBIC":
                    ifindex = device()["ifindex"]
                    again = update(ctl, body)
                    assert device()["ifindex"] == ifindex
                    record("identical-reload", again)
                    body["tun"][SETTING] = "cubic"
                    changed = update(ctl, body)
                    assert changed["enable"] and device()["ifindex"] != ifindex and changed[SETTING] == "cubic"
                    traffic()
                    record("case-only-reload", changed)

            for label, diagnostic in ((" BBR ", " bbr "), ("BRÜTAL", "brütal"), ("İ", "i")):
                body = config(mixed, stack="mips", **{SETTING: label})
                cli = subprocess.run([binary, "-t", "-d", directory, "-f", "-"], env=env,
                                     input=json.dumps(body), text=True, capture_output=True, timeout=5)
                assert cli.returncode == 0, cli
                state = update(ctl, body)
                assert not state["enable"] and device() is None and policy() == baseline, state
                messages = [json.loads(line.split(" msg=", 1)[1]) for line in
                            Path(home, "process.log").read_text().splitlines()
                            if " msg=" in line and "Start TUN listening error:" in line]
                assert messages[-1] == f"Start TUN listening error: invalid TCP congestion control: {diagnostic}"
                record(f"invalid/{label}", state)

            restored = update(ctl, config(mixed, stack="mips", **{SETTING: "cubic"}))
            assert restored["enable"] and device()
            traffic()
            record("recovery", restored)
        assert device() is None and policy() == baseline

        ctl, mixed = controller["free_ports"](2)
        initial = config(mixed, stack="mips", **{SETTING: "bbr3"})
        with controller["daemon"](binary, json.dumps(initial), ctl, mixed, env=env):
            def ready():
                status, _, response = controller["request"](ctl, "GET", "/configs")
                if status != 200 or not response["tun"]["enable"]:
                    return None
                try:
                    with socket.create_connection((strict["TARGET4"], tun["TCP_PORT"]), timeout=1) as tcp:
                        tcp.sendall(b"ready")
                        return response["tun"] if tun["read"](tcp, 5) == b"ready" else None
                except (AssertionError, OSError):
                    return None

            state = tun["wait_for"](ready, "MIPS congestion startup")
            assert state[SETTING] == "bbr3"
            traffic()
            record("startup", state)
            assert controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})[0] == 204
            tun["wait_for"](lambda: device() is None, "MIPS congestion cleanup")
        assert policy() == baseline
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    expected = None
    for binary in (args.original, args.build, args.front_door):
        if binary is None:
            continue
        binary = str(Path(binary).resolve())
        run = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                              __file__, "--isolated", binary, parent], capture_output=True, text=True)
        if run.returncode:
            print(run.stdout)
            print(run.stderr, file=sys.stderr)
            run.check_returncode()
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if expected is None:
            expected = actual
        else:
            for baseline, current in zip(expected, actual, strict=True):
                assert current == baseline, (binary, baseline, current)
        print(f"{binary}: {len(actual)} TUN congestion cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent_namespace]:
            exercise(binary, parent_namespace)
        case _:
            main()
