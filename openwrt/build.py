#!/usr/bin/env python3
"""Package verified Mahoro release artifacts for stock OpenWrt (no cross compiler)."""

import argparse
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent
REPOSITORY = "https://github.com/VOD-Studio/mahoro"
VERSION = "1.19.34"
# SHA-256 of the complete upstream tarball (including the license notices).
TARGETS = {
    "x86_64": ("amd64-musl", "ddf162ee736ae318d54211d59e129ac6d6fb39014793b6027f6c3588a0330fc6"),
    "aarch64_generic": ("arm64-musl", "1647aa39342c5b1c8a7d6691632dad51ded30ed88c73d7a884c83bccd1ba71ed"),
    "arm_cortex-a7_neon-vfpv4": ("armv7-musl-low-memory", "0b84e1e04d27842791a4cf4f6801e2d52f36075e7a80a8eca79310331d28bc32"),
    "riscv64_generic": ("riscv64-musl-low-memory", "a0031010925ae988bf3055fad657d515e60a44ea6ee3daf76ce21308c6cf4ed8"),
}
PACKAGES = {
    # firewall4 pulls in nftables-json and the fs/uci/ubus ucode modules.
    # Do not re-declare base-files' essential dependencies: opkg may prune
    # them as orphans when replacing an unpacked package after a bad update.
    "mahoro": ("Mahoro proxy and managed procd service", "firewall4 ubus uci"),
    "luci-app-mahoro": ("LuCI management for Mahoro", "mahoro luci-base rpcd"),
}
CONFFILES = ["/etc/config/mahoro", "/etc/mahoro/policy.json"]


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unpack_release(cache, arch, tree):
    target, digest = TARGETS[arch]
    asset = f"mahoro-linux-{target}-v{VERSION}.tar.gz"
    archive = cache / asset
    if sha256(archive) != digest:
        raise SystemExit(f"Release checksum mismatch: {asset}")
    notices = tree / "usr/share/mahoro"
    notices.mkdir(parents=True)
    (notices / "source").write_text(f"{REPOSITORY}/releases/download/v{VERSION}/{asset}\nsha256:{digest}\n")
    with tarfile.open(archive) as upstream:
        for entry in upstream:
            if not entry.isfile() or ".." in Path(entry.name).parts:
                raise ValueError(entry.name)
            if entry.name == "mahoro":
                dest = tree / "usr/bin/mahoro"
            elif entry.name == "LICENSE" or entry.name.startswith("licenses/"):
                dest = notices / entry.name
            else:
                raise ValueError(entry.name)
            dest.parent.mkdir(exist_ok=True, parents=True)
            with upstream.extractfile(entry) as source, dest.open("wb") as output:
                shutil.copyfileobj(source, output)
            dest.chmod(0o755 if entry.name == "mahoro" else 0o644)
    for name in CONFFILES:
        (tree / name[1:]).chmod(0o600)


def pack_tar(tree, archive):
    def normalize(info):
        info.uid = info.gid = info.mtime = 0
        info.uname = info.gname = "root"
        return info

    with archive.open("wb") as output, gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0, compresslevel=5) as gz:
        with tarfile.open(fileobj=gz, mode="w|", format=tarfile.GNU_FORMAT) as tar:
            for child in sorted(tree.iterdir()):
                tar.add(child, arcname=f"./{child.name}", filter=normalize)


def ipk(tree, output, name, version, arch, description, depends, hooks):
    control = tree.parent / "control"
    control.mkdir()
    (control / "control").write_text(
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n"
        f"Depends: {', '.join(depends.split())}\nDescription: {description}\n"
        f"Source: {REPOSITORY}\nMaintainer: Mahoro contributors\nLicense: GPL-3.0-only\n"
        f"Installed-Size: {sum(p.stat().st_size for p in tree.rglob('*') if p.is_file())}\n"
    )
    if name == "mahoro":
        (control / "conffiles").write_text("\n".join(CONFFILES) + "\n")
    for script, path in hooks.items():
        shutil.copy(path, control / script)
    outer = tree.parent / "ipk"
    outer.mkdir()
    (outer / "debian-binary").write_text("2.0\n")
    pack_tar(control, outer / "control.tar.gz")
    pack_tar(tree, outer / "data.tar.gz")
    pack_tar(outer, output / f"{name}_{version}_{arch}.ipk")


def apk(tree, output, name, version, arch, description, depends, hooks):
    meta = tree / "lib/apk/packages"
    files = sorted("/" + str(p.relative_to(tree)) for p in tree.rglob("*") if p.is_file())
    meta.mkdir(parents=True)
    (meta / f"{name}.list").write_text("\n".join(files) + "\n")
    if name == "mahoro":
        (meta / f"{name}.conffiles").write_text("\n".join(CONFFILES) + "\n")
        (meta / f"{name}.conffiles_static").write_text("".join(
            f"{path} {sha256(tree / path[1:])}\n" for path in CONFFILES
        ))
    # mkpkg resolves the input files' owners. Map our uid to root, never ship
    # files owned by the workstation user and never require host privileges.
    command = [] if os.getuid() == 0 else ["unshare", "-Ur"]
    command += [os.environ.get("APK", "apk"), "mkpkg", "--files", str(tree),
                "--output", str(output / f"{name}-{version}.apk")]
    for key, value in {"name": name, "version": version, "arch": arch, "description": description,
                       "license": "GPL-3.0-only", "url": REPOSITORY, "depends": depends}.items():
        command.extend(["--info", f"{key}:{value}"])
    for key, stages in {"postinst": ["post-install", "post-upgrade"],
                        "prerm": ["pre-deinstall"], "postrm": ["post-deinstall"]}.items():
        if key in hooks:
            for stage in stages:
                command.extend(["--script", f"{stage}:{hooks[key]}"])
    for path in tree.rglob("*"):
        os.utime(path, (0, 0))
    subprocess.run(command, check=True, env={**os.environ, "SOURCE_DATE_EPOCH": "0"})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=TARGETS, required=True)
    parser.add_argument("--format", choices=["ipk", "apk"], required=True)
    parser.add_argument("--cache", type=Path, required=True, help="directory with the tagged release tarball")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", type=int, default=1)
    args = parser.parse_args()
    if args.revision < 1:
        parser.error("revision must be positive")
    os.umask(0o022)
    args.output.mkdir(parents=True, exist_ok=True)
    version = f"{VERSION}-r{args.revision}"
    for name, (description, depends) in PACKAGES.items():
        with tempfile.TemporaryDirectory() as workspace:
            tree = Path(workspace) / "data"
            package = ROOT / name
            shutil.copytree(package / "files", tree)
            if name == "mahoro":
                unpack_release(args.cache, args.arch, tree)
            hooks = {path.name: path for path in (package / "hooks").iterdir()}
            build = ipk if args.format == "ipk" else apk
            build(tree, args.output, name, version, args.arch, description, depends, hooks)


if __name__ == "__main__":
    main()
