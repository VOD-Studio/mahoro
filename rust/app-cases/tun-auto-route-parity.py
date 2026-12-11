#!/usr/bin/env python3
"""Compare default Linux TUN route and DNS lifecycle in private namespaces."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import time


CASES = Path(__file__).resolve().parent
tun = runpy.run_path(str(CASES / "tun-parity.py"))
controller = runpy.run_path(str(CASES / "controller-parity.py"))
VETH = "veth-a"
TUN = "proberoute"
TABLE = "2022"
V6_GATEWAY = "2001:db8:44::2"
V6_LOCAL = "2001:db8:44::1"
V6_TARGET = "2001:db8:99::10"
SENTINEL = "192.0.2.254"


def ip(*args, check=True):
    return subprocess.run(["ip", *map(str, args)], check=check, capture_output=True, text=True)


def query(*args, allow_missing=False):
    result = ip("-j", *args, check=False)
    if allow_missing and result.returncode:
        assert "FIB table does not exist" in result.stderr, result
        return []
    result.check_returncode()
    return json.loads(result.stdout)


def device(name=TUN):
    result = ip("-j", "link", "show", "dev", name, check=False)
    if not result.returncode:
        return json.loads(result.stdout)[0]
    return None


def snapshot(ctl, device_name=TUN):
    response = controller["request"](ctl, "GET", "/configs")
    assert response[0] == 200, response
    return {
        "config": response[2]["tun"],
        "device": device(device_name),
        "rule4": query("-4", "rule"),
        "rule6": query("-6", "rule"),
        "table4": query("-4", "route", "show", "table", TABLE, allow_missing=True),
        "table6": query("-6", "route", "show", "table", TABLE, allow_missing=True),
    }


def record(label, state):
    config = state["config"]
    print(json.dumps({
        "phase": label,
        "state": {key: config.get(key) for key in
                  ("enable", "device", "stack", "mtu", "auto-route", "auto-detect-interface",
                   "inet4-address", "inet6-address")},
        "name": state["device"]["ifname"] if state["device"] else None,
        "index": state["device"]["ifindex"] if state["device"] else None,
        "rule4": [row for row in state["rule4"] if 8999 <= row["priority"] <= 9011],
        "rule6": [row for row in state["rule6"] if 8999 <= row["priority"] <= 9011 or
                  row.get("table") == TABLE],
        "table4": state["table4"],
        "table6": state["table6"],
    }), flush=True)


def update(ctl, config, options):
    config["tun"] = options
    response = controller["request"](ctl, "PUT", "/configs", {"payload": json.dumps(config)})
    assert response[0] == 204, response
    state = snapshot(ctl, options.get("device", TUN))
    return state


def route(family, target, protocol="tcp", port=7000):
    return query(family, "route", "get", target, "ipproto", protocol, "dport", port)[0]


def traffic(ctl, family=socket.AF_INET):
    target = tun["TARGET"] if family == socket.AF_INET else V6_TARGET
    tcp_payload = b"automatic-tun-tcp"
    udp_payload = b"automatic-tun-udp"
    with socket.create_connection((target, tun["TCP_PORT"]), timeout=4) as tcp:
        tcp.sendall(tcp_payload)
        assert tcp.recv(256) == tcp_payload
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(4)
            udp.sendto(udp_payload, (target, tun["UDP_PORT"]))
            data, source = udp.recvfrom(256)
            assert (data, source[:2]) == (udp_payload, (target, tun["UDP_PORT"]))
            def routed():
                status, _, active = controller["request"](ctl, "GET", "/connections")
                assert status == 200
                return {entry["metadata"]["network"] for entry in active["connections"]
                        if entry["metadata"].get("type") == "Tun" and
                        entry["metadata"].get("destinationIP") == target}
            observed = tun["wait_for"](
                lambda: routed() == {"tcp", "udp"}, f"TCP and UDP TUN routing to {target}")
            assert observed
            print(json.dumps({"phase": "traffic", "target": target,
                              "observed": sorted(routed())}), flush=True)


def check_dns_trace(trace, expected, timeout=4):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        actual = [json.loads(row) for row in trace.read_text().splitlines()] if trace.exists() else []
        if actual[-len(expected):] == expected:
            return
        time.sleep(0.04)
    raise AssertionError((expected, actual))


class TcpServerV6(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


class UdpServerV6(socketserver.ThreadingUDPServer):
    address_family = socket.AF_INET6


def peer():
    ip("link", "set", "lo", "up")
    print(json.dumps({"event": "namespace"}), flush=True)
    assert sys.stdin.readline() == "start\n"
    ip("addr", "add", f'{tun["PEER"]}/24', "dev", "veth-b")
    ip("link", "set", "veth-b", "up")
    ip("addr", "add", f'{tun["TARGET"]}/32', "dev", "lo")
    ip("-6", "addr", "add", f"{V6_GATEWAY}/64", "dev", "veth-b", "nodad")
    ip("-6", "addr", "add", f"{V6_TARGET}/128", "dev", "lo", "nodad")
    with ExitStack() as stack:
        for factory, host, port, handler in [
            (socketserver.ThreadingTCPServer, tun["TARGET"], tun["TCP_PORT"], tun["Echo"]),
            (socketserver.ThreadingUDPServer, tun["TARGET"], tun["UDP_PORT"], tun["UdpEcho"]),
            (TcpServerV6, V6_TARGET, tun["TCP_PORT"], tun["Echo"]),
            (UdpServerV6, V6_TARGET, tun["UDP_PORT"], tun["UdpEcho"]),
        ]:
            stack.enter_context(controller["serving"](factory((host, port), handler)))
        print(json.dumps({"event": "ready"}), flush=True)
        sys.stdin.read()


@contextmanager
def network():
    ip("link", "set", "lo", "up")
    ip("link", "add", VETH, "type", "veth", "peer", "name", "veth-b")
    with subprocess.Popen(
        ["unshare", "--net", sys.executable, __file__, "--peer"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        def expect(kind):
            assert select.select([process.stdout], [], [], 5)[0], kind
            assert json.loads(process.stdout.readline())["event"] == kind
        try:
            expect("namespace")
            ip("link", "set", "veth-b", "netns", process.pid)
            process.stdin.write("start\n")
            process.stdin.flush()
            expect("ready")
            ip("addr", "add", f'{tun["CLIENT"]}/24', "dev", VETH)
            ip("link", "set", VETH, "up")
            ip("route", "add", "default", "via", tun["PEER"])
            ip("-6", "addr", "add", f"{V6_LOCAL}/64", "dev", VETH, "nodad")
            ip("-6", "route", "add", "default", "via", V6_GATEWAY, "dev", VETH)
            yield process.pid
        finally:
            process.stdin.close()
            process.wait(timeout=6)


def run(binary, kind):
    reference = kind == "reference"
    ctl, mixed = controller["free_ports"](2)
    config = {
        "mode": "rule", "mixed-port": mixed, "log-level": "info", "ipv6": False,
        "tun": {"enable": False, "device": TUN},
        "rules": ["MATCH,DIRECT"],
    }
    ip("-4", "route", "add", f"{SENTINEL}/32", "dev", VETH, "table", TABLE)
    for priority in (8999, 9001, 9005, 9011):
        ip("-4", "rule", "add", "pref", priority, "to", "192.0.2.77/32", "lookup", 4202)
    with tempfile.TemporaryDirectory(prefix="mahoro-route-oracle-") as tools:
        tools = Path(tools)
        trace = tools / "resolvectl.log"
        fallback = tools / "fallback.log"
        slow = tools / "slow-domain"
        fail_resolved = tools / "fail-resolved"
        executable = tools / "resolvectl"
        executable.write_text(
            f"#!{sys.executable}\nimport json, os, sys, time\n"
            "with open(os.environ['MAHORO_ROUTE_DNS_TRACE'], 'a') as log:\n"
            "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "if sys.argv[1] == 'domain' and os.path.exists(os.environ['MAHORO_ROUTE_SLOW_DOMAIN']):\n"
            "    time.sleep(0.4)\n"
            "if os.path.exists(os.environ['MAHORO_ROUTE_FAIL_RESOLVED']):\n"
            "    sys.exit(19)\n"
        )
        executable.chmod(0o755)
        env = {"PATH": str(tools), "MAHORO_ROUTE_DNS_TRACE": str(trace),
               "MAHORO_ROUTE_SLOW_DOMAIN": str(slow), "MAHORO_ROUTE_FAIL_RESOLVED": str(fail_resolved),
               "RUST_ANYTHING_FALLBACK_LOG": str(fallback)}
        with controller["daemon"](binary, json.dumps(config), ctl, mixed, env=env) as home:
            disabled = update(ctl, config, config["tun"])
            record("disabled", disabled)
            assert disabled["device"] is None and not disabled["config"]["enable"]
            assert route("-4", tun["TARGET"])["dev"] == VETH

            active = update(ctl, config, {"enable": True, "device": TUN})
            record("active-v4", active)
            assert active["device"]["ifname"] == TUN and active["config"]["enable"]
            external = [rule for rule in disabled["rule4"] if rule.get("dst") == "192.0.2.77"]
            assert [rule["priority"] for rule in external] == [8999, 9001, 9005, 9011]
            external_after_start = [rule for rule in active["rule4"] if rule.get("dst") == "192.0.2.77"]
            expected = [rule for rule in external if rule["priority"] in (8999, 9011)] if reference else external
            assert external_after_start == expected, external_after_start
            assert route("-4", tun["TARGET"])["dev"] == TUN
            assert route("-4", tun["PEER"])["dev"] == VETH
            assert route("-4", tun["PEER"], "udp", 53)["dev"] == TUN
            check_dns_trace(trace, [
                ["domain", TUN, "~."],
                ["default-route", TUN, "true"],
                ["dns", TUN, "198.18.0.2"],
            ])
            traffic(ctl)

            unchanged = update(ctl, config, config["tun"])
            record("identical", unchanged)
            assert unchanged["device"]["ifindex"] == active["device"]["ifindex"]

            replaced = update(ctl, config, {"enable": True, "device": TUN, "mtu": 1400})
            record("changed", replaced)
            assert replaced["device"]["ifindex"] != active["device"]["ifindex"]
            assert replaced["device"]["mtu"] == 1400
            check_dns_trace(trace, [
                ["revert", TUN],
                ["domain", TUN, "~."],
                ["default-route", TUN, "true"],
                ["dns", TUN, "198.18.0.2"],
            ])
            traffic(ctl)

            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            tun["wait_for"](lambda: device() is None, "patch stop removes the TUN device")
            stopped = snapshot(ctl)
            record("patch-disabled", stopped)
            assert stopped["device"] is None and not stopped["config"]["enable"]
            assert [rule for rule in stopped["rule4"] if rule.get("dst") == "192.0.2.77"] == expected
            assert not [rule for rule in stopped["rule4"]
                        if 9000 <= rule["priority"] <= 9010 and rule.get("dst") != "192.0.2.77"]
            assert route("-4", tun["TARGET"])["dev"] == VETH
            check_dns_trace(trace, [["revert", TUN]])

            config["ipv6"] = True
            ip("-6", "route", "add", "default", "dev", VETH, "table", TABLE)
            failed = update(ctl, config, {"enable": True, "device": TUN})
            record("failed-after-v4-route", failed)
            assert failed["device"] is None and not failed["config"]["enable"]
            assert "add route 1" in (home / "process.log").read_text()
            assert failed["table4"] == stopped["table4"]
            assert failed["table6"] == query("-6", "route", "show", "table", TABLE)
            assert len(failed["table6"]) == 1 and failed["table6"][0]["dev"] == VETH
            assert failed["rule4"] == stopped["rule4"] and failed["rule6"] == stopped["rule6"]
            ip("-6", "route", "del", "default", "dev", VETH, "table", TABLE)

            if not reference:
                # Force the second rule to fail, after both routes and the first rule exist.
                duplicate = ("pref", 9001, "not", "dport", 53, "lookup", "main",
                             "suppress_prefixlength", 0)
                ip("-4", "rule", "add", *duplicate)
                rules_before = query("-4", "rule")
                failed_rule = update(ctl, config, config["tun"])
                assert failed_rule["device"] is None and not failed_rule["config"]["enable"]
                assert "add rule 1/" in (home / "process.log").read_text()
                assert failed_rule["table4"] == stopped["table4"] and not failed_rule["table6"]
                assert failed_rule["rule4"] == rules_before
                assert failed_rule["rule6"] == stopped["rule6"]
                ip("-4", "rule", "del", *duplicate)

            recovered = update(ctl, config, config["tun"])
            record("recovered-dual-stack", recovered)
            assert recovered["device"] is not None and recovered["config"]["enable"]
            assert recovered["table6"][0]["dev"] == TUN
            check_dns_trace(trace, [
                ["domain", TUN, "~."],
                ["default-route", TUN, "true"],
                ["dns", TUN, "198.18.0.2", "fdfe:dcba:9876::2"],
            ])
            traffic(ctl)
            unbound = route("-6", V6_TARGET)
            physical = query("-6", "route", "get", V6_TARGET, "from", V6_LOCAL)[0]
            assert unbound["dev"] == TUN and physical["dev"] == VETH, (unbound, physical)
            print(json.dumps({"phase": "ipv6-lookups", "unbound": unbound, "physical": physical}),
                  flush=True)
            traffic(ctl, socket.AF_INET6)

            config["interface-name"] = VETH
            daemon_log = home / "process.log"
            log_start = len(daemon_log.read_text())
            monitored = update(ctl, config, {
                "enable": True, "device": TUN, "auto-detect-interface": False,
            })
            record("monitor-only", monitored)
            assert monitored["device"] is not None and monitored["config"]["enable"]
            assert not monitored["config"]["auto-detect-interface"]
            assert "default interface changed by monitor, => veth-a" in daemon_log.read_text()[log_start:]
            check_dns_trace(trace, [
                ["domain", TUN, "~."],
                ["default-route", TUN, "true"],
                ["dns", TUN, "198.18.0.2", "fdfe:dcba:9876::2"],
            ])
            traffic(ctl)
            config.pop("interface-name")

            if not reference:
                disabled_dns = update(ctl, config, {
                    "enable": True, "device": TUN, "dns-mode": "disabled",
                })
                assert disabled_dns["device"] is not None and route("-4", tun["TARGET"])["dev"] == TUN
                check_dns_trace(trace, [["revert", TUN]])
                slow.touch()
                mark = len(trace.read_text().splitlines())
                with ThreadPoolExecutor() as workers:
                    reloading = workers.submit(update, ctl, config, {
                        "enable": True, "device": TUN, "dns-mode": "native",
                    })
                    check_dns_trace(trace, [["domain", TUN, "~."]])
                    response = controller["request"](ctl, "PATCH", "/configs", {
                        "tun": {"enable": False},
                    })
                    assert response[0] == 204, response
                    reloading.result()
                slow.unlink()
                assert device() is None
                assert [json.loads(row) for row in trace.read_text().splitlines()[mark:]] == [
                    ["domain", TUN, "~."],
                    ["default-route", TUN, "true"],
                    ["dns", TUN, "198.18.0.2", "fdfe:dcba:9876::2"],
                    ["revert", TUN],
                ]

            fail_resolved.touch()
            failed_dns = update(ctl, config, {"enable": True, "device": TUN, "dns-mode": "native"})
            record("resolved-error-active", failed_dns)
            assert failed_dns["device"] is not None and failed_dns["config"]["enable"]
            assert route("-4", tun["TARGET"])["dev"] == TUN
            check_dns_trace(trace, [
                ["domain", TUN, "~."],
                ["default-route", TUN, "true"],
                ["dns", TUN, "198.18.0.2", "fdfe:dcba:9876::2"],
            ])
            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            tun["wait_for"](lambda: device() is None, "TUN cleanup after resolvectl error")
            failed_dns_stop = snapshot(ctl)
            record("resolved-error-stopped", failed_dns_stop)
            for key in ("rule4", "rule6", "table4", "table6"):
                assert failed_dns_stop[key] == stopped[key], (key, failed_dns_stop[key])
            check_dns_trace(trace, [["revert", TUN]])
            fail_resolved.unlink()

            active = update(ctl, config, {"enable": True, "device": TUN})
            record("active-on-exit", active)
            assert active["device"] is not None
            check_dns_trace(trace, [
                ["domain", TUN, "~."],
                ["default-route", TUN, "true"],
                ["dns", TUN, "198.18.0.2", "fdfe:dcba:9876::2"],
            ])
        assert device() is None
        check_dns_trace(trace, [["revert", TUN]])
        assert query("-4", "rule") == stopped["rule4"]
        assert query("-6", "rule") == stopped["rule6"]
        assert query("-4", "route", "show", "table", TABLE) == stopped["table4"]
        assert not query("-6", "route", "show", "table", TABLE, allow_missing=True)
        assert not fallback.exists() or not fallback.read_bytes(), fallback.read_text()
        print(json.dumps({"phase": "graceful-exit", "restored": True,
                          "lookup": route("-4", tun["TARGET"])}), flush=True)
        if kind != "reference":
            check_unsupported(binary, kind, config, tools, env, fallback)


def check_unsupported(binary, kind, config, tools, env, fallback):
    config["tun"] = {"enable": True, "device": TUN, "auto-redirect": True, "dns-mode": "disabled"}
    config["ipv6"] = False
    body = json.dumps(config)
    path = tools / "unsupported.json"
    path.write_text(body)
    command = [binary, "-d", str(tools), "-f", str(path)]
    environment = os.environ | env | {"DISABLE_NFTABLES": "false"}
    if kind == "front-door":
        ctl, = controller["free_ports"](1)
        command.extend(["-ext-ctl", f"127.0.0.1:{ctl}", "-secret", controller["SECRET"]])
        process = subprocess.Popen(command, env=environment, start_new_session=True,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def controller_ready():
            try:
                status, _, current = controller["request"](ctl, "GET", "/configs")
                return status == 200 and current["tun"]["enable"] and device() is not None
            except OSError:
                return False

        try:
            tun["wait_for"](controller_ready, "auto-redirect fallback controller")
            assert fallback.read_bytes(), fallback
            response = controller["request"](ctl, "PATCH", "/configs", {"tun": {"enable": False}})
            assert response[0] == 204, response
            tun["wait_for"](lambda: device() is None, "auto-redirect fallback cleanup")
        finally:
            tun["stop"](process)
    else:
        result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=5)
        assert result.returncode and "TUN auto-redirect is unavailable" in result.stdout + result.stderr, result
        assert device() is None


def normalized(row):
    row.pop("index", None)
    if "rule4" in row:
        row["rule4"] = [rule for rule in row["rule4"] if rule.get("dst") != "192.0.2.77"]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door", default="")
    args = parser.parse_args()
    expected = None
    for kind, binary in (("reference", args.original), ("native", args.build),
                         ("front-door", args.front_door)):
        if not binary:
            continue
        binary = str(Path(binary).resolve())
        result = subprocess.run(["unshare", "--user", "--map-root-user", "--net", sys.executable,
                                 __file__, "--isolated", kind, binary],
                                capture_output=True, text=True)
        if result.returncode:
            print(result.stdout)
            print(result.stderr, file=sys.stderr)
            result.check_returncode()
        actual = [normalized(json.loads(row)) for row in result.stdout.splitlines()]
        if expected is None:
            expected = actual
        else:
            assert len(actual) == len(expected), (len(actual), len(expected))
            for want, got in zip(expected, actual, strict=True):
                assert want == got, (binary, want, got)
        print(f"{binary}: {len(actual)} default auto-route lifecycle and traffic events passed", flush=True)


if __name__ == "__main__":
    match sys.argv[1:]:
        case ["--peer"]:
            peer()
        case ["--isolated", kind, binary]:
            with network():
                run(binary, kind)
        case _:
            main()
