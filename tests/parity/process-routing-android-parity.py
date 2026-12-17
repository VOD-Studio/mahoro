#!/usr/bin/env python3
"""Compare Android command-line process routing on an ADB target."""

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import shlex
import subprocess
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
CASES = Path(__file__).resolve().parent
process = runpy.run_path(str(CASES / "process-routing-parity.py"))
controller = process["socks"]["controller"]
config, verify_metadata = process["config"], process["verify_metadata"]
LOOPBACK, SECRET, request = (controller[key] for key in ("LOOPBACK", "SECRET", "request"))


class Device:
    def __init__(self, serial):
        self.command = ["adb", "-s", serial]

    def adb(self, *args, check=True):
        result = subprocess.run([*self.command, *map(str, args)], check=False,
                                capture_output=True, text=True, timeout=30)
        if check and result.returncode:
            raise RuntimeError(result.stderr or result.stdout or f"adb returned {result.returncode}")
        return result

    def shell(self, *args, check=True):
        return self.adb("shell", shlex.join(map(str, args)), check=check).stdout.strip()

    @contextmanager
    def running(self, args, log):
        start = f"{shlex.join(map(str, args))} >{shlex.quote(str(log))} 2>&1 </dev/null & echo $!"
        pid = int(self.adb("shell", start).stdout)
        try:
            yield
        except Exception:
            print(self.shell("cat", log, check=False), flush=True)
            raise
        finally:
            self.shell("kill", "-TERM", pid, check=False)
            for _ in range(50):
                # A background process may still have a procfs entry after it exits.
                stat = self.shell("cat", f"/proc/{pid}/stat", check=False)
                if not stat or stat.rsplit(")", 1)[1].split()[0] == "Z":
                    break
                time.sleep(0.02)
            else:
                self.shell("kill", "-KILL", pid, check=False)


@contextmanager
def daemon(device, binary, directory, body, ctl, remote_ctl, mixed, fallback):
    config_path = directory / "config.yaml"
    device.adb("shell", f"printf '%s' {shlex.quote(body)} >{shlex.quote(str(config_path))}")
    args = ["env", f"RUST_ANYTHING_FALLBACK_LOG={fallback}"] if fallback else []
    args.extend([binary, "-d", directory, "-f", config_path,
                 "-ext-ctl", f"{LOOPBACK}:{remote_ctl}", "-secret", SECRET])
    with device.running(args, directory / "process.log"):
        for _ in range(100):
            try:
                status, _, current = request(ctl, "GET", "/configs")
                if status == 200 and current["mixed-port"] == mixed:
                    break
            except OSError:
                pass
            time.sleep(0.025)
        else:
            raise RuntimeError(f"{binary} failed to start")
        yield


def verify(device, binary, home, probe, ctl, ports, uid, *, front_door):
    mixed = ports["mixed"]
    remote_ctl = ports["controller"]
    directory = home / (binary.name + "-config")
    device.shell("mkdir", directory)
    fallback = directory / "fallback.log" if front_door else None
    identity = (probe.name, probe.name, uid)
    empty = ("", "", 0)
    count = 0

    def exchange(label, listen, bind, expected, rule):
        print(f"{binary.name}: {listen} {label}", flush=True)
        host = f"[{listen}]" if listen == "::1" else listen
        result = device.shell(probe, f"{host}:{mixed}", f"{LOOPBACK}:{ports['tcp']}",
                              f"{LOOPBACK}:{ports['udp']}", f"http://{LOOPBACK}:{remote_ctl}", SECRET, bind)
        entries = json.loads(result)
        assert set(entries) == {"tcp", "udp"}, entries
        for entry in entries.values():
            verify_metadata(entry, expected, rule)

    for listen, any_address in ((LOOPBACK, "0.0.0.0"), ("::1", "::")):
        binding = {"allow-lan": True, "bind-address": f"[{listen}]" if listen == "::1" else listen,
                   "ipv6": listen == "::1"}
        cases = [
            ("name", "strict", [f"PROCESS-NAME,{probe.name},DIRECT", "MATCH,REJECT"], identity, "ProcessName"),
            ("path", "strict", [f"PROCESS-PATH,{probe.name},DIRECT", "MATCH,REJECT"], identity, "ProcessPath"),
            ("disabled lookup", "off", [f"PROCESS-NAME,{probe.name},REJECT", "MATCH,DIRECT"], empty, "Match"),
            ("unused rule", "strict", ["MATCH,DIRECT", f"PROCESS-NAME,{probe.name},REJECT"], empty, "Match"),
            ("UID zero", "strict", ["UID,0,REJECT", "MATCH,DIRECT"], identity, "Match"),
        ]
        if uid:
            cases.append(("owning UID", "strict", [f"UID,{uid},DIRECT", "MATCH,REJECT"], identity, "Uid"))

        for label, mode, rules, expected, rule in cases:
            body = config(mixed, rules=rules, **binding, **{"find-process-mode": mode})
            with daemon(device, binary, directory, body, ctl, remote_ctl, mixed, fallback):
                exchange(label, listen, listen, expected, rule)
                count += 2
                if label == "name":
                    exchange("wildcard UDP bind", listen, any_address, expected, rule)
                    count += 2

        body = config(mixed, rules=["MATCH,DIRECT"], **binding)
        with daemon(device, binary, directory, body, ctl, remote_ctl, mixed, fallback):
            for mode, find_mode, expected, rule in (
                ("rule", "always", identity, "Match"),
                ("direct", "always", identity, ""),
                ("direct", "off", empty, ""),
            ):
                status, _, data = request(ctl, "PATCH", "/configs", {"mode": mode, "find-process-mode": find_mode})
                assert status == 204, data
                exchange(f"PATCH {mode} {find_mode}", listen, any_address, expected, rule)
                count += 2

    if fallback:
        assert not device.shell("cat", fallback)
    print(f"{binary.name}: passed {count} Android process routing cases", flush=True)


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
    uid = int(device.shell("id", "-u"))

    with ExitStack() as stack:
        directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-process-android-"))
        probe = Path(directory, "process-routing-probe")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-o", str(probe), str(CASES.parent / "fixtures/process-routing-probe.go")],
            cwd=ROOT / "reference/mihomo", check=True,
            env=dict(os.environ, GOOS="android", GOARCH=architecture, CGO_ENABLED="1", CC=args.cc),
        )
        home = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-process.XXXXXX"))
        assert home.parent == PurePosixPath("/data/local/tmp") and home.name.startswith("mahoro-process.")
        stack.callback(device.shell, "rm", "-rf", home)

        def install(path, name):
            remote = home / name
            device.adb("push", path.resolve(), remote)
            device.shell("chmod", "700", remote)
            return remote

        remote_probe = install(probe, probe.name)
        echo_log = home / "echo.log"
        stack.enter_context(device.running([remote_probe, "echo"], echo_log))
        for _ in range(50):
            result = device.shell("cat", echo_log, check=False)
            if result:
                ports = json.loads(result)
                break
            time.sleep(0.02)
        else:
            raise RuntimeError("echo fixture did not publish its ports")
        ctl = int(device.adb("forward", "tcp:0", f"tcp:{ports['controller']}").stdout)
        stack.callback(device.adb, "forward", "--remove", f"tcp:{ctl}")

        for path, name in ((args.original, "reference"), (args.build, "mahoro"), (args.front_door, "front-door")):
            if path:
                binary = install(path, name)
                verify(device, binary, home, remote_probe, ctl, ports, uid, front_door=name == "front-door")


if __name__ == "__main__":
    main()
