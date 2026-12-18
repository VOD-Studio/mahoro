#!/usr/bin/env python3
"""Compare TUN configuration PATCH and live Linux routing with pinned Mihomo."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import runpy
import socket
import subprocess
import sys
import tempfile


strict = runpy.run_path(str(Path(__file__).with_name("tun-strict-route-parity.py")))
base, config, policy, probe = (strict[key] for key in ("base", "config", "policy", "probe"))
controller, device, tun = (base[key] for key in ("controller", "device", "tun"))
TUN, VETH = base["TUN"], base["VETH"]
KEYS = (
    "enable", "device", "stack", "mtu", "dns-mode", "dns-hijack", "auto-route",
    "inet4-address", "inet6-address", "route-address", "route-exclude-address",
    "include-interface", "exclude-uid", "exclude-uid-range", "exclude-src-port",
    "include-mac-address", "exclude-mac-address", "processors-per-channel",
)


def current(ctl):
    status, _, settings = controller["request"](ctl, "GET", "/configs")
    assert status == 200, settings
    return settings


def patch(ctl, settings, status=204):
    result = controller["request"](ctl, "PATCH", "/configs", settings)
    assert result[0] == status, (settings, result)
    return current(ctl)["tun"]


def ready(expected):
    try:
        return probe(socket.AF_INET, strict["TARGET4"], expected=expected)
    except (AssertionError, OSError):
        return None


def record(label, observed, baseline):
    state = policy()
    print(json.dumps({
        "case": label,
        "tun": {key: observed.get(key) for key in KEYS},
        "link": bool(device()),
        "policies": {
            family: {
                "rules": [row for row in present["rules"] if row not in baseline[family]["rules"]],
                "routes": present["routes"],
            }
            for family, present in state.items()
        },
    }), flush=True)


def exercise(binary, parent, native):
    assert str(Path("/proc/self/ns/net").readlink()) != parent
    ctl, mixed = controller["free_ports"](2)
    with base["network"](), tempfile.TemporaryDirectory(prefix="mahoro-tun-patch-") as directory:
        start = config(mixed, enabled=False, auto_route=False, ipv6=False, mtu=4400,
                       **{"exclude-src-port": [62001]})
        env = {"PATH": directory, "DISABLE_NFTABLES": "false",
               }
        baseline = policy()
        with controller["daemon"](binary, json.dumps(start), ctl, mixed, env=env) as home:
            state = patch(ctl, {"tun": {"enable": True}})
            assert state["enable"] and state["mtu"] == device()["mtu"] == 4400
            assert policy() == baseline
            record("enable-inherits-configuration", state, baseline)
            initial_index = device()["ifindex"]

            state = patch(ctl, {"tun": None})
            assert device()["ifindex"] == initial_index and state["enable"]
            record("null-keeps-running", state, baseline)
            assert patch(ctl, {"log-level": "info"})["enable"]
            assert device()["ifindex"] == initial_index

            state = patch(ctl, {"tun": {"ENABLE": True, "MTU": 4567, "stack": "gVISOR"}})
            assert state["enable"] and state["stack"] == "gVisor" and device()["mtu"] == 4567
            assert device()["ifindex"] != initial_index
            gvisor_index = device()["ifindex"]
            record("update-and-recreate", state, baseline)
            state = patch(ctl, {"tun": {"enable": True, "stack": "Gvisor", "mtu": None}})
            assert state["mtu"] == 4567 and device()["ifindex"] == gvisor_index
            record("same-stack-and-null-field", state, baseline)
            state = patch(ctl, {"tun": {"enable": True, "inet4-address": ["192.0.2.10/24"],
                                       "exclude-src-port": "unrecognized field"}})
            assert state["inet4-address"] == ["198.18.0.1/30"]
            assert state["exclude-src-port"] == [62001] and device()["ifindex"] == gvisor_index
            record("ignored-nonpatchable-fields", state, baseline)

            for name, bad in (
                ("invalid-object", []), ("invalid-enable", {"enable": "true"}),
                ("invalid-stack", {"enable": True, "stack": "invalid"}),
                ("invalid-mtu", {"mtu": -1}),
                ("invalid-prefix", {"route-address": ["203.0.113.0/33"]}),
                ("invalid-uid-list", {"exclude-uid": ["0"]}),
                ("invalid-address", {"loopback-address": ["fe80::1%"]}),
            ):
                before = current(ctl)
                result = controller["request"](ctl, "PATCH", "/configs", {"mode": "global", "tun": bad})
                assert result[0] == 400 and result[2] == {"message": "Body invalid"}, (name, result)
                assert current(ctl) == before and device()["ifindex"] == gvisor_index
                record(name, before["tun"], baseline)

            state = patch(ctl, {"tun": {"mtu": 4455}})
            assert not state["enable"] and device() is None and state["mtu"] == 4455
            assert policy() == baseline
            record("omitted-enable-disables-and-preserves-mtu", state, baseline)
            state = patch(ctl, {"tun": {"enable": None, "processors-per-channel": -1}})
            assert not state["enable"] and state["processors-per-channel"] == -1
            record("null-enable-and-signed-field", state, baseline)

            state = patch(ctl, {"tun": {
                "enable": True, "processors-per-channel": 1, "stack": "mips", "auto-route": True,
                "route-address": ["203.0.113.0/24"], "include-interface": ["lo", "lo0"],
                "exclude-uid": [],
            }})
            assert state["enable"] and device()["mtu"] == 4455
            tun["wait_for"](lambda: ready(TUN), "TCP and UDP through the patched TUN")
            record("enable-patched-routes", state, baseline)
            first_auto_policy = policy()
            state = patch(ctl, {"tun": {"enable": True, "include-interface": ["lo0", "lo"]}})
            assert policy() == first_auto_policy
            record("sorted-selector-reload", state, baseline)

            state = patch(ctl, {"tun": {"enable": True, "exclude-uid": [None]}})
            assert state["exclude-uid"] == [0]
            tun["wait_for"](lambda: ready(VETH), "traffic bypasses the patched UID")
            record("null-list-entry-becomes-zero", state, baseline)
            state = patch(ctl, {"tun": {"enable": True, "exclude-uid": None}})
            assert state["exclude-uid"] == [0]
            record("null-list-keeps-selector", state, baseline)
            state = patch(ctl, {"tun": {"enable": True, "exclude-uid": []}})
            assert not state.get("exclude-uid")
            tun["wait_for"](lambda: ready(TUN), "traffic through the cleared UID policy")
            record("empty-list-clears-selector", state, baseline)

            include_macs = ["02:00:00:00:00:01", "02-00-00-00-00-00-FF-01", "0200.0000.0001"]
            exclude_macs = ["020000000001", "0200" + ".0000" * 8 + ".0001"]
            with_macs = patch(ctl, {"tun": {"enable": True, "include-mac-address": include_macs,
                                           "exclude-mac-address": exclude_macs}})
            assert with_macs["enable"] and policy() == first_auto_policy
            assert with_macs["include-mac-address"] == sorted(include_macs)
            assert with_macs["exclude-mac-address"] == sorted(exclude_macs)
            tun["wait_for"](lambda: ready(TUN), "traffic through ordinary auto-route with MAC fields")
            record("valid-mac-fields-without-auto-redirect", with_macs, baseline)
            log = home / "process.log"
            for key, invalid in (
                ("include-mac-address", "02-00:00:00:00:01"),
                ("exclude-mac-address", "0200.0000.xyz9"),
                ("exclude-mac-address", ""),
            ):
                offset = log.stat().st_size
                state = patch(ctl, {"tun": {"enable": True, key: [invalid]}})
                assert not state["enable"] and device() is None and policy() == baseline
                error = f"{'address ' + invalid + ': ' if invalid else ''}invalid MAC address"
                assert f"parse {key.replace('-', '_')}: {error}" in log.read_bytes()[offset:].decode()
                record(f"invalid-{key}-{invalid}", state, baseline)
                assert patch(ctl, {"tun": {"enable": True, key: with_macs[key]}})["enable"]
            tun["wait_for"](lambda: ready(TUN), "traffic after correcting MAC fields")
            record("corrected-mac-fields", current(ctl)["tun"], baseline)

            if native:
                before, existing_policy, index = current(ctl), policy(), device()["ifindex"]
                patch(ctl, {"tun": {"enable": True, "iproute2-table-index": 254}, "mode": "global"}, status=400)
                assert current(ctl) == before and policy() == existing_policy and device()["ifindex"] == index

            offset = log.stat().st_size
            state = patch(ctl, {"tun": {"enable": True, "dns-mode": "invalid"}})
            assert state["enable"] and state["dns-mode"] == "invalid"
            assert "[TUN] ignored invalid dns-mode: invalid" in log.read_bytes()[offset:].decode()
            tun["wait_for"](lambda: ready(TUN), "TUN stays active with invalid dns-mode ignored")
            record("ignored-invalid-dns-mode", state, baseline)
            state = patch(ctl, {"tun": {"enable": True, "dns-hijack": ["not-a-host-port"]}})
            assert not state["enable"] and device() is None
            assert policy() == baseline
            record("startup-error-reverts-policy", state, baseline)
            state = patch(ctl, {"tun": {"enable": True, "dns-mode": "disabled", "dns-hijack": ["any:53"]}})
            tun["wait_for"](lambda: ready(TUN), "restored TUN after failed patch")
            record("resume-after-patch-failure", state, baseline)
            state = patch(ctl, {"tun": {"enable": False}})
            assert not state["enable"] and device() is None and policy() == baseline
            record("disable-releases-policy", state, baseline)
            if native:
                with ThreadPoolExecutor(max_workers=2) as workers:
                    events = [workers.submit(patch, ctl, {"tun": fields}) for fields in
                              ({"mtu": 4800}, {"dns-hijack": ["tcp://any:53"]})]
                    for event in events:
                        event.result()
                state = current(ctl)["tun"]
                assert state["mtu"] == 4800 and state["dns-hijack"] == ["tcp://any:53"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build")
    args = parser.parse_args()
    parent = str(Path("/proc/self/ns/net").readlink())
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build)):
        if binary is None:
            continue
        binary = str(Path(binary).resolve())
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", binary, parent, kind], capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        actual = [json.loads(line) for line in result.stdout.splitlines()]
        if expected is None:
            expected = actual
        else:
            for want, got in zip(expected, actual, strict=True):
                assert got == want, (binary, want, got)
        print(f"{binary}: {len(actual)} TUN PATCH cases passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--isolated", binary, parent, kind]:
            exercise(binary, parent, kind != "reference")
        case _:
            main()
