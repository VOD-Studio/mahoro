#!/usr/bin/env python3
"""Compare host package callbacks in the default and CMFA cores."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import shlex
import socket
import socketserver
import tempfile
import time


process = runpy.run_path(str(Path(__file__).with_name("process-routing-parity.py")))
socks, grpc = process["socks"], process["grpc"]
LOOPBACK, daemon, free_ports, request, serving, config, verify_metadata = (
    process[key] for key in ("LOOPBACK", "daemon", "free_ports", "request",
                             "serving", "config", "verify_metadata")
)
PACKAGE = "com.example.fixture"
PACKAGE_UID = 42420
EMPTY = ("", "", 0)


@contextmanager
def connect_http(mixed, tcp):
    with socket.create_connection((LOOPBACK, mixed), timeout=3) as client:
        target = f"{LOOPBACK}:{tcp}"
        client.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        response = bytearray()
        while not response.endswith(b"\r\n\r\n"):
            response.extend(socks["read"](client, 1))
        assert response.startswith(b"HTTP/1.1 200 "), response
        client.sendall(b"package TCP")
        assert socks["read"](client, len(b"package TCP")) == b"package TCP"
        yield client


def verify_flow(entry, identity, rule):
    verify_metadata(entry, identity, rule)
    meta = entry["metadata"]
    assert "rawSrcAddr" not in meta and "rawDstAddr" not in meta, meta


def trace_input(client, network, native, raw_destination):
    source = f"{LOOPBACK}:{client.getsockname()[1]}"
    name, path, uid = native
    return {
        "network": network,
        "source": source,
        "raw_source": source if raw_destination else "",
        "raw_destination": raw_destination,
        "process": name,
        "process_path": path,
        "uid": uid,
    }


def exchange(ctl, mixed, tcp, udp, identity, rule, native):
    entries = []
    with connect_http(mixed, tcp) as client:
        verify_flow(process["tcp_connection"](ctl, client), identity, rule)
        entries.append(trace_input(client, "tcp", native, f"{LOOPBACK}:{mixed}"))
    with grpc["tunnel"](mixed, tcp, b"package SOCKS") as client:
        verify_flow(process["tcp_connection"](ctl, client), identity, rule)
        entries.append(trace_input(client, "tcp", native, ""))
    with ExitStack() as stack:
        client = socks["start_client"](stack)
        socks["exchange"](client, mixed, socks["target"](LOOPBACK, udp), b"package UDP")
        verify_flow(socks["connection"](ctl, client), identity, rule)
        entries.append(trace_input(client, "udp", native, f"{LOOPBACK}:{udp}"))
    return entries


def verify(binary, cmfa, tcp, udp):
    path = os.readlink("/proc/self/exe")
    native = EMPTY if cmfa else (Path(path).name, path, os.getuid())
    package = (PACKAGE, native[1], PACKAGE_UID)
    missing = (native[0], native[1], PACKAGE_UID)
    blank = ("", native[1], PACKAGE_UID)
    ctl, mixed = free_ports(2)
    match = "MATCH,DIRECT"
    name_rule = f"PROCESS-NAME,{PACKAGE},DIRECT"
    uid_rule = f"UID,{PACKAGE_UID},DIRECT"
    cases = [
        ("name rule", "strict", [name_rule, "MATCH,REJECT"], "ok", package, "ProcessName", True),
        ("UID rule", "strict", [uid_rule, "MATCH,REJECT"], "ok", package, "Uid", True),
        ("both rules", "strict", [f"AND,((PROCESS-NAME,{PACKAGE}),(UID,{PACKAGE_UID})),DIRECT",
                                  "MATCH,REJECT"], "ok", package, "AND", True),
        ("unreached rule", "strict", [match, name_rule], "ok", EMPTY, "Match", False),
        ("lookup disabled", "off", [name_rule, match], "ok", EMPTY, "Match", False),
        ("callback error", "strict", [uid_rule, "MATCH,REJECT"], "error", missing, "Uid", True),
        ("empty package", "strict", [uid_rule, "MATCH,REJECT"], "empty", blank, "Uid", True),
        ("without callback", "always", [match], "none", native, "Match", False),
    ]
    with tempfile.TemporaryDirectory(prefix="mahoro-package-resolver-") as directory:
        trace = Path(directory, "calls.jsonl")

        def env(behavior):
            trace.unlink(missing_ok=True)
            return {"MAHORO_TEST_PACKAGE_BEHAVIOR": behavior, "MAHORO_TEST_PACKAGE_TRACE": str(trace)}

        def check_trace(expected):
            records = [json.loads(line) for line in trace.read_text().splitlines()] if trace.exists() else []
            assert records == expected, (records, expected)

        count = 0
        for label, mode, rules, behavior, identity, rule, resolved in cases:
            print(f"{binary}: {label}", flush=True)
            with daemon(binary, config(mixed, rules=rules, **{"find-process-mode": mode, "log-level": "debug"}),
                        ctl, mixed, env=env(behavior)):
                entries = exchange(ctl, mixed, tcp, udp, identity, rule, native)
                check_trace(entries if resolved else [])
                count += len(entries)
        with daemon(binary, config(mixed, rules=[match]), ctl, mixed, env=env("ok")):
            print(f"{binary}: live transition", flush=True)
            expected_trace = []
            for find_mode, identity in (("always", package), ("off", EMPTY)):
                response = request(ctl, "PATCH", "/configs", {"mode": "direct", "find-process-mode": find_mode})
                assert response[0] == 204, response
                entries = exchange(ctl, mixed, tcp, udp, identity, "", native)
                if find_mode == "always":
                    expected_trace.extend(entries)
                check_trace(expected_trace)
                count += len(entries)
    print(f"{binary}: passed {count} package resolver flows", flush=True)


def verify_android(serial, probe, binaries):
    android = runpy.run_path(str(Path(__file__).with_name("process-routing-android-parity.py")))
    device = android["Device"](serial)
    with ExitStack() as stack:
        home = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-package.XXXXXX"))
        assert home.parent == PurePosixPath("/data/local/tmp") and home.name.startswith("mahoro-package.")
        stack.callback(device.shell, "rm", "-rf", home)

        def install(local, name):
            remote = home / name
            device.adb("push", local.resolve(), remote)
            device.shell("chmod", "700", remote)
            return remote

        client = install(probe, "client")
        echo_log = home / "echo.log"
        stack.enter_context(device.running([client, "echo"], echo_log))
        for _ in range(100):
            result = device.shell("cat", echo_log, check=False)
            if result:
                ports = json.loads(result)
                break
            time.sleep(0.025)
        else:
            raise RuntimeError("echo fixture did not publish its ports")
        endpoint = f"{LOOPBACK}:{ports['controller']}"
        ctl = int(device.adb("forward", "tcp:0", f"tcp:{ports['controller']}").stdout)
        stack.callback(device.adb, "forward", "--remove", f"tcp:{ctl}")

        for local, name in binaries:
            binary = install(local, name)
            # Android CMFA starts the reference controller in embed mode.
            # Exercise each configuration from startup on both cores.
            for find_mode, mode in (("strict", "rule"), ("always", "direct"), ("off", "direct")):
                trace = home / f"{name}-{find_mode}.jsonl"
                config_path = home / "config.yaml"
                rules = [f"AND,((PROCESS-NAME,{PACKAGE}),(UID,{PACKAGE_UID})),DIRECT", "MATCH,REJECT"]
                body = config(ports["mixed"], rules=rules, mode=mode, **{"find-process-mode": find_mode})
                device.adb("shell", f"printf '%s' {shlex.quote(body)} >{shlex.quote(str(config_path))}")
                args = ["env", f"MAHORO_TEST_PACKAGE_TRACE={trace}", "MAHORO_TEST_PACKAGE_BEHAVIOR=ok",
                        binary, "-d", home, "-f", config_path, "-ext-ctl", endpoint,
                        "-secret", android["SECRET"]]
                with device.running(args, home / f"{name}.log"):
                    for _ in range(100):
                        try:
                            status, _, active = request(ctl, "GET", "/configs")
                            if status == 200 and active["find-process-mode"] == find_mode:
                                break
                        except OSError:
                            pass
                        time.sleep(0.025)
                    else:
                        raise RuntimeError(f"{name} failed to start")

                    result = device.shell(client, f"{LOOPBACK}:{ports['mixed']}", f"{LOOPBACK}:{ports['tcp']}",
                                          f"{LOOPBACK}:{ports['udp']}", f"http://{endpoint}", android["SECRET"], LOOPBACK)
                    entries = json.loads(result)
                    assert set(entries) == {"tcp", "udp"}, entries
                    expected_trace = []
                    for network, entry in entries.items():
                        identity = EMPTY if find_mode == "off" else (PACKAGE, "", PACKAGE_UID)
                        verify_flow(entry, identity, "AND" if mode == "rule" else "")
                        if find_mode != "off":
                            source = f"{LOOPBACK}:{entry['metadata']['sourcePort']}"
                            udp = network == "udp"
                            expected_trace.append({"network": network, "source": source,
                                                   "raw_source": source if udp else "",
                                                   "raw_destination": f"{LOOPBACK}:{ports['udp']}" if udp else "",
                                                   "process": "", "process_path": "", "uid": 0})
                    assert [json.loads(line) for line in device.shell("cat", trace).splitlines()] == expected_trace
            print(f"{binary}: passed 6 Android CMFA package resolver flows", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path)
    parser.add_argument("--original-cmfa", type=Path)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--build-cmfa", type=Path)
    parser.add_argument("--serial", help="run the CMFA builds on the specified ADB target")
    parser.add_argument("--android-client", type=Path, help="Android build of process-routing-probe.go")
    args = parser.parse_args()
    if args.serial:
        if not args.android_client or not args.original_cmfa or not args.build_cmfa:
            parser.error("--serial requires --android-client, --original-cmfa and --build-cmfa")
        verify_android(args.serial, args.android_client,
                       ((args.original_cmfa, "original-cmfa"), (args.build_cmfa, "mahoro-cmfa")))
        return
    with ExitStack() as stack:
        local = (LOOPBACK, 0)
        tcp = stack.enter_context(serving(socketserver.ThreadingTCPServer(local, process["TcpEcho"])))
        udp = stack.enter_context(serving(socketserver.UDPServer(local, socks["Echo"])))
        for binary, cmfa in ((args.original, False), (args.original_cmfa, True),
                             (args.build, False), (args.build_cmfa, True)):
            if binary:
                verify(str(binary.resolve()), cmfa, tcp, udp)


if __name__ == "__main__":
    main()
