#!/usr/bin/env python3
"""Compare manual and automatically routed utun devices on a disposable macOS runner."""

import argparse
from contextlib import contextmanager, nullcontext
import http.client
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess
import sys
import tempfile
import time

BASE = runpy.run_path(str(Path(__file__).with_name("tun-parity.py")))
LOCAL = "198.19.253.1"
PEER = "198.19.253.2"
INCLUDED = "198.19.253.9"
EXCLUDED = "198.19.253.10"
ANSWER = "203.0.113.10"


def command(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def interfaces():
    return {name for _, name in socket.if_nameindex()}


def wait_for(condition, label):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if result := condition():
            return result
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for {label}")


def controller(port, update=None):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        if update is None:
            client.request("GET", "/configs")
        else:
            client.request("PATCH", "/configs", json.dumps({"tun": update}),
                           {"Content-Type": "application/json"})
        response = client.getresponse()
        body = response.read()
        if update is None:
            assert response.status == 200, (response.status, body)
            return json.loads(body)["tun"]
        assert response.status == 204, (response.status, body)
    finally:
        client.close()


@contextmanager
def host_route(name):
    # Only add one host destination in a benchmarking prefix. Never replace
    # an existing route, touch a default route or configure the system resolver.
    route = ["/sbin/route", "-n"]
    destination = ["-host", PEER, "-interface", name]
    command(*route, "add", *destination)
    try:
        selected = command(*route, "get", PEER)
        assert re.search(rf"interface:\s*{name}\b", selected), selected
        yield
    finally:
        command(*route, "delete", *destination)


def route_interface(destination):
    output = command("/sbin/route", "-n", "get", destination)
    match = re.search(r"interface:\s*(\S+)", output)
    assert match, output
    return match.group(1)


def exercise(name, mtu, automatic=False):
    info = command("/sbin/ifconfig", name)
    assert f"mtu {mtu}" in info and f"inet {LOCAL} " in info, info
    with nullcontext() if automatic else host_route(name):
        udp = BASE["udp_dns"](PEER, "udp.utun.test")
        assert udp == {"id": 0x2468, "rcode": 0, "answers": [ANSWER], "from": [PEER, 53]}, udp
        tcp = BASE["tcp_dns"](PEER, ["one.utun.test", "two.utun.test"])
        assert tcp == [
            {"id": 0x1000 + index, "rcode": 0, "answers": [ANSWER]} for index in range(2)
        ], tcp


@contextmanager
def adopted_interface():
    before = interfaces()
    with socket.socket(socket.AF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL) as control:
        control.connect("com.apple.net.utun_control")
        name = control.getsockopt(socket.SYSPROTO_CONTROL, 2, 64).split(b"\0")[0].decode()
        assert re.fullmatch(r"utun\d+", name) and name not in before, name
        command("/sbin/ifconfig", name, "inet", LOCAL, LOCAL, "netmask", "255.255.255.252",
                "mtu", "1552", "up")
        yield name, control.fileno()
    wait_for(lambda: name not in interfaces(), "caller to release its utun")


def run(label, binary, owner=None, *, automatic=False):
    before = interfaces()
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    fd = owner[1] if owner else 0
    profile = {
        "external-controller": f"127.0.0.1:{port}",
        "find-process-mode": "off",
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "hosts": {name + ".utun.test": ANSWER for name in ("udp", "one", "two")},
        "dns": {"enable": True, "fake-ip-range": LOCAL + "/24", "nameserver": ["127.0.0.1"],
                "enhanced-mode": "redir-host", "use-hosts": True},
        "tun": {"enable": True, "device": "fixture", "stack": "gvisor", "file-descriptor": fd,
                "mtu": 1600, "dns-hijack": ["any:53", "tcp://any:53"], "dns-mode": "disabled",
                "auto-route": False, "auto-detect-interface": False, "inet6-address": []},
        "rules": ["MATCH,REJECT"],
    }
    if automatic:
        # Both families use their own route defaults. Disable IPv6 here and
        # supply explicit IPv4 ranges so no system default can be replaced.
        previous = {dst: route_interface(dst) for dst in ("default", PEER, INCLUDED, EXCLUDED)}
        profile["tun"].update({
            "auto-route": True, "auto-detect-interface": True,
            "route-address": [PEER + "/32", "198.19.253.8/30"],
            "route-exclude-address": [EXCLUDED + "/31"],
        })
        assert not profile["ipv6"] and not profile["tun"]["inet6-address"]
    with tempfile.TemporaryDirectory(prefix="mahoro-utun-") as directory:
        home = Path(directory)
        config, log, fallback = home / "config.json", home / "daemon.log", home / "fallback.log"
        config.write_text(json.dumps(profile))
        with log.open("w") as output:
            process = subprocess.Popen(
                [binary, "-d", home, "-f", config], stdout=output, stderr=subprocess.STDOUT,
                pass_fds=(fd,) if owner else (), env=dict(os.environ, RUST_ANYTHING_FALLBACK_LOG=str(fallback)),
            )

        def ready():
            if process.poll() is not None:
                raise RuntimeError(f"unexpected daemon exit {process.returncode}")
            try:
                state = controller(port)
            except OSError:
                return None
            if state.get("enable") and "adapter listening at:" in log.read_text():
                return state

        try:
            state = wait_for(ready, "active utun")
            name = owner[0] if owner else state["device"]
            assert re.fullmatch(r"utun\d+", name), state
            assert state.get("file-descriptor", 0) == fd and state["mtu"] == 1600, state
            assert state["auto-route"] == automatic and state["auto-detect-interface"] == automatic, state
            if owner:
                assert state["device"] == "fixture" and f"{name}(fd={fd})" in log.read_text(), state
            else:
                assert name not in before, name
            # The reference finishes provider startup after announcing the TUN.
            time.sleep(0.2)
            if automatic:
                assert route_interface(PEER) == route_interface(INCLUDED) == name
                assert route_interface(EXCLUDED) == previous[EXCLUDED]
                assert route_interface("default") == previous["default"]
                expected = "default interface changed by monitor, => " + previous["default"]
                wait_for(lambda: expected in log.read_text(), "default interface notification")
            exercise(name, 1552 if owner else 1600, automatic)
            controller(port, {"enable": False})
            assert not controller(port)["enable"]
            if owner:
                assert name in interfaces(), "daemon closed caller's interface"
            else:
                wait_for(lambda: name not in interfaces(), "daemon to release its utun")
            if automatic:
                for dst, expected in previous.items():
                    assert route_interface(dst) == expected, dst
            assert not fallback.exists() or not fallback.read_bytes(), "Front Door used its fallback"
        except Exception:
            print(log.read_text(), file=sys.stderr, flush=True)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=6)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise
    kind = "inherited" if owner else "automatic" if automatic else "created"
    print(f"{label} {kind} utun passed MTU, TCP/UDP DNS, controller and teardown", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--front-door", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "darwin" or os.geteuid() != 0:
        raise SystemExit("requires a disposable macOS runner and sudo")
    current = command("/sbin/ifconfig", "-a")
    if "198.19.253." in current:
        raise SystemExit("test subnet is already in use")
    binaries = [("go", args.original), ("native", args.build), ("front", args.front_door)]
    for label, binary in binaries:
        run(label, binary.resolve())
    for label, binary in binaries:
        with adopted_interface() as owner:
            run(label, binary.resolve(), owner)
    for label, binary in binaries:
        run(label, binary.resolve(), automatic=True)


if __name__ == "__main__":
    main()
