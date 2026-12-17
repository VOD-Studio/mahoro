#!/usr/bin/env python3
"""Package a native binary and check the payload read by the core updater."""

import argparse
import gzip
import hashlib
from pathlib import Path
import shutil
import tarfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
# Keep in sync with mahoro-core/src/core_update.rs.
PACKAGE_LIMIT = 32 * 1024 * 1024


def notices():
    yield ROOT / "LICENSE", "LICENSE"
    for name in ("mahoro-kcptun/LICENSE-kcp-go", "mahoro-kcptun-snappy/LICENSE",
                 "mahoro-rules/src/mrs/zstd_block/LICENSE"):
        yield ROOT / "crates" / name, f"licenses/{name}"


def check_payload(package, source, payload):
    if package.stat().st_size >= PACKAGE_LIMIT:
        raise ValueError(f"{package.name} exceeds the updater download limit")
    with source.open("rb") as file:
        if hashlib.file_digest(file, "sha256").digest() != hashlib.file_digest(payload, "sha256").digest():
            raise ValueError(f"{package.name} did not preserve the executable")


def package(binary, asset, tag, output):
    output.mkdir(parents=True, exist_ok=True)
    # Mihomo names the baseline x86-64 instruction set explicitly.
    base = "mahoro-" + asset.replace("-amd64", "-amd64-v1")
    if asset.startswith("windows-"):
        archive = output / f"{base}-{tag}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
            bundle.write(binary, f"{base}.exe")
            for file, name in notices():
                bundle.write(file, name)
        with zipfile.ZipFile(archive) as bundle, bundle.open(f"{base}.exe") as payload:
            check_payload(archive, binary, payload)
    else:
        # /upgrade expects gzip of the executable itself. Keep a tarball with
        # the executable name, mode and license files for manual installations.
        archive = output / f"{base}-{tag}.gz"
        with binary.open("rb") as source, gzip.open(archive, "wb", compresslevel=9) as stream:
            shutil.copyfileobj(source, stream)
        with gzip.open(archive, "rb") as payload:
            check_payload(archive, binary, payload)
        with tarfile.open(output / f"mahoro-{asset}-{tag}.tar.gz", "w:gz") as bundle:
            bundle.add(binary, "mahoro")
            for file, name in notices():
                bundle.add(file, name)
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("asset")
    parser.add_argument("tag")
    parser.add_argument("--output", type=Path, default=Path("dist"))
    args = parser.parse_args()
    print(package(args.binary, args.asset, args.tag, args.output))
