#!/usr/bin/env python3
"""Exercise caller and daemon-owned TUNs in private Android emulator networks."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path, PurePosixPath
import runpy
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
transparent = runpy.run_path(str(CASES / "android-transparent-parity.py"))
MODES = ("startup", "patch", "device", "gso", "packages", "route", "users", "exclude-users",
         "vpn", "keep-vpn", "redirect")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="NDK clang wrapper for this emulator")
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--case", action="append", choices=MODES)
    parser.add_argument("--cmfa", action="store_true", help="test the embedded controller policy")
    parser.add_argument("--library", type=Path, help="libmahoro_cli.so built with android-cmfa")
    parser.add_argument("--android-jar", type=Path, help="Android SDK platform android.jar for JNI")
    parser.add_argument("--d8", type=Path, help="Android SDK build-tools d8 for JNI")
    args = parser.parse_args()
    if args.cmfa and args.case:
        parser.error("--case selects normal daemon cases only")
    if args.library and not args.cmfa:
        parser.error("--library requires --cmfa")
    if args.android_jar or args.d8:
        if not (args.library and args.android_jar and args.d8):
            parser.error("JNI requires --library, --android-jar and --d8")
    device = transparent["Device"](args.serial)
    if device.shell("id", "-u") != "0" or device.shell("getprop", "ro.kernel.qemu") != "1":
        raise SystemExit("requires adb root on a disposable Android emulator")
    arch = {"x86_64": "amd64", "arm64-v8a": "arm64"}[device.shell("getprop", "ro.product.cpu.abi")]
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-android-tun-")))
        base = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-tun.XXXXXX"))
        assert base.parent == PurePosixPath("/data/local/tmp") and base.name.startswith("mahoro-tun.")
        stack.callback(device.shell, "rm", "-rf", base)

        def install(path, name):
            target = base / name
            device.adb("push", path.resolve(), target)
            device.shell("chmod", "700", target)
            return target

        def build(name):
            path = work / name
            subprocess.run(["go", "build", "-mod=readonly", "-o", path,
                            CASES.parent / "fixtures" / f"android-{name}-probe.go"], check=True,
                           cwd=ROOT / "reference/mihomo",
                           env=dict(os.environ, GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=args.cc))
            return install(path, name)

        peer, driver = build("transparent"), build("tun")
        modes = ("cmfa",) if args.cmfa else (args.case or MODES)
        candidates = []
        for flavor, path in (("go", args.original), ("native", args.build), ("front", args.front_door)):
            if path:
                candidates.append((flavor, install(path, flavor), modes))
        if args.library:
            library = install(args.library, "libmahoro_cli.so")
            probe = work / "c-probe"
            subprocess.run(
                [args.cc, "-Wall", "-Wextra", "-Werror", "-std=c11", "-o", probe,
                 "-I", ROOT / "crates/mahoro-cli/android", CASES.parent / "fixtures/android-cmfa-probe.c",
                 "-L", args.library.parent, "-lmahoro_cli", "-Wl,-rpath,$ORIGIN"],
                check=True,
            )
            candidates.append(("embedded", install(probe, "c-probe"), ("c",)))
            if args.android_jar:
                classes = work / "classes"
                classes.mkdir()
                subprocess.run(
                    ["javac", "--release", "8", "-Xlint:-options", "-cp", args.android_jar,
                     "-d", classes, ROOT / "crates/mahoro-cli/android/java/org/mahoro/android/Mahoro.java",
                     CASES.parent / "fixtures/AndroidCmfaProbe.java"],
                    check=True,
                )
                archive = work / "probe.jar"
                subprocess.run(
                    [args.d8, "--lib", args.android_jar, "--min-api", "28", "--output",
                     archive, *sorted(classes.rglob("*.class"))],
                    check=True,
                )
                device.shell("chmod", "400", install(archive, "probe.jar"))
                candidates.append(("embedded", library, ("jni",)))
        for flavor, binary, checks in candidates:
            for mode in checks:
                home = base / f"{flavor}-{mode}"
                device.shell("mkdir", home)
                with ExitStack() as processes:
                    ns = transparent["networks"](device, home, peer, processes)
                    print(device.shell(*ns, driver, home, binary, flavor, mode), flush=True)


if __name__ == "__main__":
    main()
