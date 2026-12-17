#!/usr/bin/env python3
"""Compare CLI and controller timestamps on Android against the pinned Mihomo build."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import shlex
import subprocess
import tempfile
import time
from urllib.parse import urlencode


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
android = runpy.run_path(str(CASES / "process-routing-android-parity.py"))
Device, controller = android["Device"], android["controller"]
LOOPBACK, SECRET = controller["LOOPBACK"], controller["SECRET"]
request, websocket = controller["request"], controller["websocket"]
process = android["process"]
STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)")
MARSHAL_TIME = "json: error calling MarshalJSON for type *time.Time: timezone hour outside of range [0,23]\n"
FILE_DATES = ("202607011200", "202601011200")


def environment(zone):
    return ["env", "-u", "TZ"] if zone is None else ["env", f"TZ={zone}"]


def read_offset(device, zone):
    offset = device.shell(*environment(zone), "date", "+%z")
    assert re.fullmatch(r"[+-]\d{4}", offset), offset
    seconds = 3600 * int(offset[1:3]) + 60 * int(offset[3:])
    return -seconds if offset[0] == "-" else seconds


def suffix(offset):
    minutes = abs(offset) // 60
    sign = "-" if offset <= -60 else "+"
    return f"{sign}{minutes // 60:02d}:{minutes % 60:02d}" if offset else "Z"


def wall_clock(instant, offset):
    return (instant + timedelta(seconds=offset)).strftime("%Y-%m-%dT%H:%M:%S") + suffix(offset)


def verify_now(value, offset, earliest, *, precision="trimmed"):
    match = STAMP.fullmatch(value)
    assert match and match[3] == suffix(offset), (value, offset)
    if precision == "nanos":
        assert match[2] and len(match[2]) == 10, value
    if precision == "trimmed" and match[2]:
        assert not match[2].endswith("0"), value
    if precision == "seconds":
        assert match[2] is None, value
    instant = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc) - timedelta(seconds=offset)
    assert earliest <= instant.timestamp() <= earliest + 60, (value, instant, earliest)


def json_response(ctl, path):
    status, _, value = request(ctl, "GET", path)
    assert status == 200, (path, status, value)
    return value


def check_error(ctl, path, *marshalers):
    status, _, value = request(ctl, "GET", path)
    expected = "".join(f"json: error calling MarshalJSON for type {name}: " for name in marshalers)
    assert (status, value) == (500, expected + MARSHAL_TIME), (path, status, value)


def replace_file(device, path, contents):
    device.adb("shell", f"printf '%s' {shlex.quote(contents)} >{shlex.quote(str(path))}")


@contextmanager
def daemon(device, binary, directory, env, ctl, remote_ctl, mixed):
    args = [*env, binary, "-d", directory, "-f", directory / "config.json",
            "-ext-ctl", f"{LOOPBACK}:{remote_ctl}", "-secret", SECRET]
    with device.running(args, directory / "daemon.log"):
        for _ in range(100):
            try:
                status, _, body = request(ctl, "GET", "/configs")
                if status == 200 and body["mixed-port"] == mixed:
                    break
            except OSError:
                pass
            time.sleep(0.025)
        else:
            raise AssertionError(f"{binary} failed to start")
        yield


def verify_controller(ctl, mixed, ports, earliest, offset):
    if abs(offset) >= 86400:
        check_error(ctl, "/providers/proxies", "*provider.ProxySetProvider")
        check_error(ctl, "/providers/rules", "*provider.RuleSetProvider")
    else:
        proxies = json_response(ctl, "/providers/proxies")["providers"]
        assert proxies["default"]["updatedAt"] == "0001-01-01T00:00:00Z", proxies["default"]
        verify_now(proxies["z-inline"]["updatedAt"], offset, earliest)
        rules = json_response(ctl, "/providers/rules")["providers"]
        verify_now(rules["z-inline"]["updatedAt"], offset, earliest)

    url = f"http://{LOOPBACK}:{ports['http']}/"
    delay_path = "/proxies/DIRECT/delay?" + urlencode({
        "url": url, "timeout": 2000, "expected": 204,
    })
    assert "delay" in json_response(ctl, delay_path)
    with process["grpc"]["tunnel"](mixed, ports["tcp"], b"Android timezone"):
        if abs(offset) >= 86400:
            check_error(ctl, "/rules")
            check_error(ctl, "/providers/proxies/file", "*provider.ProxySetProvider")
            check_error(ctl, "/proxies/DIRECT", "*adapter.Proxy")
            check_error(ctl, "/connections")
            return
        extra = json_response(ctl, "/rules")["rules"][0]["extra"]
        assert extra["missAt"] == wall_clock(datetime.fromtimestamp(0, timezone.utc), offset), extra
        verify_now(extra["hitAt"], offset, earliest)
        proxy = json_response(ctl, "/providers/proxies/file")
        rule = json_response(ctl, "/providers/rules")["providers"]["file"]
        for provider, date in zip((proxy, rule), FILE_DATES):
            instant = datetime.strptime(date, "%Y%m%d%H%M").replace(tzinfo=timezone.utc)
            assert provider["updatedAt"] == wall_clock(instant, offset), provider
        direct = json_response(ctl, "/proxies/DIRECT")
        verify_now(direct["history"][-1]["time"], offset, earliest)
        verify_now(direct["extra"][url]["history"][-1]["time"], offset, earliest)
        verify_now(json_response(ctl, "/connections")["connections"][0]["start"], offset, earliest)
        with websocket(ctl, f"/connections?token={SECRET}") as receive:
            verify_now(receive()["connections"][0]["start"], offset, earliest)


def verify_log_clock(ctl, http_port, earliest, offset):
    with websocket(ctl, f"/logs?token={SECRET}&format=structured") as receive:
        status, _, data = request(ctl, "PATCH", "/configs", {"port": http_port})
        assert status == 204, data
        clock = receive()["time"]
        parsed = datetime.strptime(clock, "%H:%M:%S")
        seconds = (parsed.hour * 60 + parsed.minute) * 60 + parsed.second
        assert (seconds - earliest - offset) % 86400 <= 60, (clock, offset, earliest)


def verify(device, binary, home, ctl, host_mixed, ports):
    directory = home / (binary.name + "-config")
    device.shell("mkdir", directory)
    config = {
        "mixed-port": ports["mixed"], "rules": ["MATCH,DIRECT"],
        "proxy-providers": {
            "z-inline": {"type": "inline", "payload": [{"name": "inline-node", "type": "direct"}]},
            "file": {"type": "file", "path": "./proxies.yaml"},
        },
        "rule-providers": {
            "z-inline": {"type": "inline", "behavior": "domain", "payload": ["example.net"]},
            "file": {"type": "file", "path": "./rules.yaml", "behavior": "domain"},
        },
    }
    replace_file(device, directory / "config.json", json.dumps(config))
    replace_file(device, directory / "proxies.yaml", "proxies:\n- {name: node, type: direct}\n")
    replace_file(device, directory / "rules.yaml", "payload:\n- example.org\n")
    for name, date in zip(("proxies.yaml", "rules.yaml"), FILE_DATES):
        device.shell("env", "TZ=UTC", "touch", "-t", date + ".00", directory / name)

    fallback = directory / "fallback.log"
    zones = [
        (None, read_offset(device, None)),
        ("America/New_York", read_offset(device, "America/New_York")),
        ("Asia/Kathmandu", 20700), ("America/St_Johns", read_offset(device, "America/St_Johns")),
        ("UTC-02:30:45", 9045), ("UTC+00:00:45", -45),
        ("", 0), ("Unknown/Mahoro", 0), ("UTC-24", 86400), ("UTC-25", 90000),
    ]
    for zone, offset in zones:
        env = [*environment(zone), f"RUST_ANYTHING_FALLBACK_LOG={fallback}"]
        earliest = int(device.shell("date", "-u", "+%s"))
        result = device.shell(*env, binary, "-d", directory, "-f", directory / "config.json", "-t")
        times = re.findall(r'(?m)^time="([^"]+)"', result)
        assert times, result
        for value in times:
            verify_now(value, offset, earliest, precision="nanos")
        for command in ("keygen", "keygen-pq"):
            result = device.shell(*env, binary, "age", command)
            created = re.search(r"(?m)^# created: (.+)$", result)
            assert created, f"{binary.name}: missing creation time from age {command}"
            verify_now(created[1], offset, earliest, precision="seconds")
        with daemon(device, binary, directory, env, ctl, ports["controller"], ports["mixed"]):
            verify_controller(ctl, host_mixed, ports, earliest, offset)
            verify_log_clock(ctl, ports["httpProxy"], earliest, offset)
        print(f"{binary.name}: {zone!r} CLI, REST and connection stream passed", flush=True)

    if binary.name == "front-door":
        assert not device.shell("cat", fallback)
    print(f"{binary.name}: passed {len(zones)}/{len(zones)} Android timezone cases", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="NDK clang for the device ABI")
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    args = parser.parse_args()
    device = Device(args.serial)
    architecture = {"x86_64": "amd64", "arm64-v8a": "arm64",
                    "armeabi-v7a": "arm", "x86": "386"}[device.shell("getprop", "ro.product.cpu.abi")]

    with ExitStack() as stack:
        temp = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-android-time-"))
        probe = Path(temp, "probe")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", str(probe), str(CASES.parent / "fixtures/process-routing-probe.go")],
            cwd=ROOT / "reference/mihomo", check=True,
            env=dict(os.environ, GOOS="android", GOARCH=architecture, CGO_ENABLED="1", CC=args.cc),
        )
        home = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-time.XXXXXX"))
        assert home.parent == PurePosixPath("/data/local/tmp") and home.name.startswith("mahoro-time.")
        stack.callback(device.shell, "rm", "-rf", home)

        def install(path, name):
            remote = home / name
            device.adb("push", path.resolve(), remote)
            device.shell("chmod", "700", remote)
            return remote

        def forward(remote_port):
            host = int(device.adb("forward", "tcp:0", f"tcp:{remote_port}").stdout)
            stack.callback(device.adb, "forward", "--remove", f"tcp:{host}", check=False)
            return host

        remote_probe = install(probe, "probe")
        echo_log = home / "probe.log"
        stack.enter_context(device.running([remote_probe, "echo"], echo_log))
        for _ in range(50):
            result = device.shell("cat", echo_log, check=False)
            if result:
                ports = json.loads(result)
                break
            time.sleep(0.02)
        else:
            raise AssertionError("probe did not publish its ports")

        ctl = forward(ports["controller"])
        host_mixed = forward(ports["mixed"])
        for binary, name in ((args.original, "reference"), (args.build, "mahoro"), (args.front_door, "front-door")):
            if binary:
                remote = install(binary, name)
                verify(device, remote, home, ctl, host_mixed, ports)


if __name__ == "__main__":
    main()
