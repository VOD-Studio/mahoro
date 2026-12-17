#!/usr/bin/env python3
"""Compare Linux TUN startup with a caller-configured descriptor and live traffic."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import sys
import tempfile


strict = runpy.run_path(str(Path(__file__).with_name("tun-strict-route-parity.py")))
base, tun = strict["base"], strict["tun"]
controller, ip, query = (base[key] for key in ("controller", "ip", "query"))
NAME = "inherited0"
CONFIGURED_NAME = "notthename"
IPV6 = "fdfe:dcba:9876::1/126"
TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def prepare_interface(fd):
    request = struct.pack("16sH22x", NAME.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(fd, TUNSETIFF, request)
    ip("addr", "add", "198.18.0.1/30", "dev", NAME)
    ip("-6", "addr", "add", IPV6, "dev", NAME, "nodad")
    ip("link", "set", "dev", NAME, "mtu", 1500, "up")
    ip("-4", "route", "add", strict["TARGET4"], "dev", NAME)
    ip("-6", "route", "add", strict["TARGET6"], "dev", NAME)


def current(ctl):
    status, _, config = controller["request"](ctl, "GET", "/configs")
    assert status == 200, config
    return config["tun"]


def patch(ctl, **options):
    response = controller["request"](ctl, "PATCH", "/configs", {"tun": options})
    assert response[0] == 204, response
    return current(ctl)


def traffic():
    return {
        target: strict["probe"](family, target, expected=NAME)
        for family, target in ((socket.AF_INET, strict["TARGET4"]), (socket.AF_INET6, strict["TARGET6"]))
    }


def run(binary, parent, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    paths = []
    with (base["network"](),
          tempfile.TemporaryDirectory(prefix="mahoro-tun-inherited-fd-") as directory,
          open("/dev/net/tun", "r+b", buffering=0,
               opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK)) as channel,
          open("/dev/null", "rb") as other):
        fd = channel.fileno()
        prepare_interface(fd)
        policy = strict["policy"]()
        interface = query("addr", "show", "dev", NAME)
        assert interface[0]["mtu"] == 1500
        fallback = Path(directory, "fallback.log")
        env = {"PATH": directory, "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}

        for enabled in (True, False):
            ctl, mixed = controller["free_ports"](2)
            config = strict["config"](mixed, enabled=enabled, device=CONFIGURED_NAME, mtu=1600,
                                      **{"file-descriptor": fd, "inet6-address": [IPV6]})
            config["interface-name"] = base["VETH"]
            if enabled:
                config["log-level"] = "debug"
            with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env,
                                      pass_fds=(fd, other.fileno())) as home:
                state = current(ctl)
                assert state["enable"] == enabled and state["device"] == CONFIGURED_NAME, state
                assert state["file-descriptor"] == fd
                if not enabled:
                    state = patch(ctl, enable=True)
                assert state["enable"] and state["mtu"] == 1600
                assert strict["policy"]() == policy and query("addr", "show", "dev", NAME) == interface
                assert base["device"](CONFIGURED_NAME) is None
                log = (home / "process.log").read_text()
                assert f"adapter listening at: {NAME}(fd={fd})" in log, log
                resolved = f"[TUN] use tun name {NAME} for fd {fd}"
                assert log.count(resolved) == int(enabled), log
                paths.append(traffic())

                if enabled:
                    unchanged = strict["update"](ctl, config)
                    assert unchanged == state
                    assert (home / "process.log").read_text().count(resolved) == 1
                    assert strict["policy"]() == policy and query("addr", "show", "dev", NAME) == interface
                    paths.append(traffic())

                assert not patch(ctl, enable=False)["enable"]
                assert strict["policy"]() == policy and query("addr", "show", "dev", NAME) == interface
                if native:
                    for expected_errors, invalid in enumerate((other.fileno(), 1 << 40, -1), 1):
                        failed = patch(ctl, enable=True, **{"file-descriptor": invalid})
                        assert not failed["enable"]
                        log = (home / "process.log").read_text()
                        assert log.count("Start TUN listening error:") == expected_errors, log
                        assert strict["policy"]() == policy and query("addr", "show", "dev", NAME) == interface
                    assert patch(ctl, enable=True, **{"file-descriptor": fd})["enable"]
                    assert traffic() == paths[-1]
            assert strict["policy"]() == policy and query("addr", "show", "dev", NAME) == interface
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
    assert base["device"](NAME) is None
    print(json.dumps(paths), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    parser.add_argument("--front-door")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if binary is None:
            continue
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", str(Path(binary).resolve()), parent, kind],
                                capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        observed = json.loads(result.stdout)
        if expected is None:
            expected = observed
        else:
            assert observed == expected, (binary, observed, expected)
        print(f"{binary}: {len(observed)} inherited TUN dual-stack traffic checks passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent, kind]:
            run(binary, parent, kind != "reference")
        case _:
            main()
