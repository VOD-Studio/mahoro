#!/usr/bin/env python3
"""Run Mieru interoperability suites on a disposable, rooted Android emulator."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path, PurePosixPath
import platform
import runpy
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tarfile
import tempfile

CASES = Path(__file__).resolve().parent
ROOT = CASES.parents[1]
REFERENCE = ROOT / "reference/mihomo"
UNIT = ROOT / "rust/units/mieru-framing-rs"
Device = runpy.run_path(str(CASES / "process-routing-android-parity.py"))["Device"]
DAEMON_SUITES = ("outbound", "traffic", "packet", "packet-lifetime")
SUITES = ("unit", "named", *DAEMON_SUITES)
TARGETS = {
    "x86_64": ("x86_64", "amd64"),
    "arm64-v8a": ("aarch64", "arm64"),
}


def go_fixtures(work, arch, cc, named, packet):
    def go(*args):
        return subprocess.check_output(
            ["go", *args], cwd=REFERENCE, text=True,
            env=dict(os.environ, GOOS="android", GOARCH=arch, CGO_ENABLED="1", CC=cc, GOWORK="off"),
        ).strip()

    if packet:
        go("build", "-mod=readonly", "-o", work / "close", CASES / "fixtures/mieru-packet-close.go")
    if named:
        module = "github.com/enfein/mieru/v3"
        source = go("list", "-mod=readonly", "-m", "-f", "{{.Dir}}", module)
        if not source:
            raise RuntimeError(f"missing pinned Go module {module}")
        scratch = work / "reference"
        shutil.copytree(source, scratch)
        package = scratch / "pkg/protocol"
        package.chmod(0o700)
        for name in ("mux_trace", "mux_server", "mux_client", "udp_session"):
            shutil.copy(UNIT / "tests" / f"reference_{name}_test.go", package)
        for case in CASES.glob("mieru-*_test.go"):
            shutil.copy(case, package)
        for suffix in ("mod", "sum"):
            shutil.copyfile(REFERENCE / f"go.{suffix}", work / f"mihomo.{suffix}")
        flag = f"-modfile={work / 'mihomo.mod'}"
        go("mod", "edit", flag, "-replace", f"{module}={scratch}")
        go("test", "-mod=readonly", flag, "-c", "-o", work / "named", f"{module}/pkg/protocol")


def python_fixture(work, arch):
    """Stage the Linux loopback test driver and its standard library for this guest CPU."""
    if sys.platform != "linux" or platform.machine() != arch:
        raise SystemExit("daemon suites require a Linux Python driver matching the emulator CPU")
    # Load the exact driver modules to include their standard extension dependencies.
    runpy.run_path(str(CASES / "mieru-packet-lifetime-parity.py"))
    std = Path(sysconfig.get_path("stdlib"))
    dynload = std / "lib-dynload"
    extensions = [path for path in dynload.glob("*.so") if path.name.split(".", 1)[0] in sys.modules]
    deps = subprocess.check_output(["ldd", sys.executable, *extensions], text=True)
    libraries = {}
    for line in deps.splitlines():
        src = Path(line.strip().split(" => ")[-1].split(" ")[0])
        if src.is_absolute() and src.is_file():
            libraries[src.name] = src
    loader = next(name for name in libraries if name.startswith("ld-linux"))
    with tarfile.open(work / "driver.tar", "w", dereference=True) as archive:
        archive.add(sys.executable, "bin/python")
        for name, source in libraries.items():
            archive.add(source, f"lib/{name}")
        # Copy only CPython's standard modules. Exclude local and site packages.
        for source in std.iterdir():
            if source.is_dir() and source.name in sys.stdlib_module_names:
                for module in source.rglob("*.py"):
                    archive.add(module, f"lib/{std.name}/{module.relative_to(std)}")
            elif source.stem in sys.stdlib_module_names and source.suffix == ".py":
                archive.add(source, f"lib/{std.name}/{source.name}")
        for module in dynload.glob("*.so"):
            archive.add(module, f"lib/{std.name}/lib-dynload/{module.name}")
        for name in ("controller", "socks-udp", "vless-vision", "udp-receive-window",
                     *(f"mieru-{case}" for case in DAEMON_SUITES)):
            archive.add(CASES / f"{name}-parity.py", f"{name}-parity.py")
    return loader


def unit_binaries(work, arch, cc):
    target = f"{arch}-linux-android"
    build = subprocess.check_output(
        ["cargo", "test", "--manifest-path", UNIT / "Cargo.toml", "--target", target,
         "--target-dir", work / "cargo", "--tests", "--no-run", "--message-format=json-render-diagnostics"],
        text=True, env=os.environ | {f"CARGO_TARGET_{target.upper().replace('-', '_')}_LINKER": cc},
    )
    binaries = {}
    for line in build.splitlines():
        result = json.loads(line)
        if result.get("executable") and result["profile"]["test"]:
            binaries[result["target"]["name"]] = Path(result["executable"])
    assert binaries, "no standalone unit tests built"
    return binaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--cc", required=True, help="NDK clang wrapper for this guest CPU")
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--front-door", type=Path, required=True)
    parser.add_argument("--suite", nargs="+", choices=SUITES, default=SUITES)
    args = parser.parse_args()
    device = Device(args.serial)
    if device.shell("id", "-u") != "0" or device.shell("getprop", "ro.kernel.qemu") != "1":
        raise SystemExit("requires adb root on a disposable Android emulator")
    arch, goarch = TARGETS[device.shell("getprop", "ro.product.cpu.abi")]
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="mahoro-mieru-android-")))
        go_fixtures(work, goarch, args.cc, "named" in args.suite, "packet" in args.suite)
        binaries = unit_binaries(work, arch, args.cc) if "unit" in args.suite else {}
        suites = [name for name in args.suite if name in DAEMON_SUITES]
        loader = python_fixture(work, arch) if suites else None
        base = PurePosixPath(device.shell("mktemp", "-d", "/data/local/tmp/mahoro-mieru.XXXXXX"))
        assert base.parent == PurePosixPath("/data/local/tmp") and base.name.startswith("mahoro-mieru.")
        stack.callback(device.shell, "rm", "-rf", base)

        def install(path, name):
            remote = base / name
            device.adb("push", path.resolve(), remote)
            device.shell("chmod", "700", remote)
            return remote

        def run(*command):
            # Each process tree has only its own loopback network. Android
            # binaries inherit the normal system linker and library search path.
            argv = ["env", f"HOME={base}", f"TMPDIR={base}", *map(str, command)]
            script = f"cd {base} && ip link set lo up && exec {shlex.join(argv)}"
            shell = shlex.join(["unshare", "-n", "--", "sh", "-c", script])
            subprocess.run([*device.command, "shell", shell], check=True, timeout=600)

        for name, path in binaries.items():
            print(f"Checking Android unit {name}", flush=True)
            run(install(path, name), "--test-threads=2")
        if "named" not in args.suite and not suites:
            return
        paths = {"go": install(args.original, "reference"), "native": install(args.build, "mahoro"),
                 "front": install(args.front_door, "mihomo")}
        if "named" in args.suite:
            named = install(work / "named", "named")
            for flavor, binary in paths.items():
                print(f"Checking Android named listener {flavor}", flush=True)
                run(f"MAHORO_MIERU_NAMED_DAEMON={binary}", f"MAHORO_MIERU_NAMED_FLAVOR={flavor}",
                    named, "-test.v", "-test.timeout", "4m",
                    "-test.run", "^TestMahoro(NamedMieruInbound|MieruNoWait|NamedMieruTCPIdle)$")
        if suites:
            archive = install(work / "driver.tar", "driver.tar")
            device.shell("tar", "-xf", archive, "-C", base)
            if "packet" in suites:
                install(work / "close", "close")
            for suite in suites:
                print(f"Checking Android Mieru {suite}", flush=True)
                run(f"PYTHONHOME={base}", f"MAHORO_MIERU_CLOSE_PROBE={base / 'close'}",
                    base / "lib" / loader, "--library-path", base / "lib", base / "bin/python",
                    "-S", "-B", "-u", f"mieru-{suite}-parity.py", "--original", paths["go"],
                    "--build", paths["native"], "--front-door", paths["front"])


if __name__ == "__main__":
    main()
