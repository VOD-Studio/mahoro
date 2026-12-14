#!/usr/bin/env python3
"""Pass real TUN descriptors to Android daemons in private emulator networks."""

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="NDK clang wrapper for this emulator")
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path)
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--cmfa", action="store_true", help="test the embedded controller policy")
    args = parser.parse_args()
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
                            CASES / "fixtures" / f"android-{name}-probe.go"], check=True,
                           cwd=ROOT / "reference/mihomo",
                           env=dict(os.environ, GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=args.cc))
            return install(path, name)

        peer, driver = build("transparent"), build("tun")
        for flavor, path in (("go", args.original), ("native", args.build), ("front", args.front_door)):
            if not path:
                continue
            binary = install(path, flavor)
            for mode in (("cmfa",) if args.cmfa else ("startup", "patch")):
                home = base / f"{flavor}-{mode}"
                device.shell("mkdir", home)
                with ExitStack() as processes:
                    ns = transparent["networks"](device, home, peer, processes)
                    print(device.shell(*ns, driver, home, binary, flavor, mode), flush=True)


if __name__ == "__main__":
    main()
