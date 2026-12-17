#!/usr/bin/env python3
"""Compare the pinned Android CMFA DNS hooks and the C and Java VPN hosts.

All resolvers bind inside a private, loopback-only network namespace on a
disposable rooted emulator. No application install or system DNS change occurs.
"""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path, PurePosixPath
import runpy
import subprocess
import tempfile


CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
ANDROID = ROOT / "crates/mahoro-cli/android"
FIXTURES = CASES.parent / "fixtures"
transparent = runpy.run_path(str(CASES / "android-transparent-parity.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="NDK clang wrapper for the emulator ABI")
    parser.add_argument("--library", type=Path, help="libmahoro_cli.so built with android-cmfa")
    parser.add_argument("--android-jar", type=Path)
    parser.add_argument("--d8", type=Path)
    args = parser.parse_args()
    if (args.android_jar or args.d8) and not (args.library and args.android_jar and args.d8):
        parser.error("JNI requires --library, --android-jar and --d8")
    device = transparent["Device"](args.serial)
    if device.shell("id", "-u") != "0" or device.shell("getprop", "ro.kernel.qemu") != "1":
        raise SystemExit("requires adb root on a disposable Android emulator")
    arch = {"x86_64": "amd64", "arm64-v8a": "arm64"}[device.shell("getprop", "ro.product.cpu.abi")]
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-android-dns-")))
        base = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-dns.XXXXXX"))
        assert base.parent == PurePosixPath("/data/local/tmp") and base.name.startswith("mahoro-dns.")
        stack.callback(device.shell, "rm", "-rf", base)

        def install(path, name, mode="700"):
            target = base / name
            device.adb("push", path.resolve(), target)
            device.shell("chmod", mode, target)
            return target

        driver = work / "dns"
        subprocess.run(["go", "build", "-mod=readonly", "-tags", "with_gvisor,cmfa", "-o", driver,
                        FIXTURES / "android-dns-probe.go"], check=True, cwd=ROOT / "reference/mihomo",
                       env=dict(os.environ, GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=args.cc))
        probe = install(driver, "driver")
        candidates = [("go", probe)]
        if args.library:
            library = install(args.library, "libmahoro_cli.so")
            host = work / "c-host"
            subprocess.run([args.cc, "-Wall", "-Wextra", "-Werror", "-std=c11", "-o", host,
                            "-I", ANDROID, FIXTURES / "android-dns-host.c",
                            "-L", args.library.parent, "-lmahoro_cli", "-Wl,-rpath,$ORIGIN"], check=True)
            candidates.append(("c", install(host, "c-host")))
            if args.android_jar:
                classes = work / "classes"
                classes.mkdir()
                subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-cp", args.android_jar,
                                "-d", classes, ANDROID / "java/org/mahoro/android/Mahoro.java",
                                FIXTURES / "AndroidDnsProbe.java"], check=True)
                archive = work / "dns.jar"
                subprocess.run([args.d8, "--lib", args.android_jar, "--min-api", "28", "--output", archive,
                                *sorted(classes.rglob("*.class"))], check=True)
                install(archive, "dns.jar", "400")
                candidates.append(("jni", library))
        for flavor, candidate in candidates:
            home = base / flavor
            device.shell("mkdir", home)
            with transparent["namespace"](device, home / "ns.pid") as (_, ns):
                device.shell(*ns, "ip", "link", "set", "lo", "up")
                assert not device.shell(*ns, "ip", "route", "show", "default")
                assert not device.shell(*ns, "ip", "-6", "route", "show", "default")
                print(device.shell(*ns, probe, home, flavor, candidate), flush=True)


if __name__ == "__main__":
    main()
