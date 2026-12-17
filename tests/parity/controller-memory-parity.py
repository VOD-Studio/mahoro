#!/usr/bin/env python3
"""Verify native RSS reporting and Linux HOST_PROC sample retention."""

import argparse
import os
from pathlib import Path
import runpy
import tempfile


ROOT = Path(__file__).resolve().parents[2]
controller = runpy.run_path(str(Path(__file__).with_name("controller-parity.py")))
PREFIX = (
    "sh",
    "-c",
    'mkdir -p "$HOST_PROC/$$" && printf "123 42 0 0 0 0 0\n" > "$HOST_PROC/$$/statm" && exec "$@"',
    "memory-fixture",
)


def exercise(binary, home, fallback):
    proc = home / "proc"
    port, mixed = controller["free_ports"](2)
    page_size = os.sysconf("SC_PAGE_SIZE")
    with controller["daemon"](
        str(binary.resolve()),
        f"mixed-port: {mixed}\nlog-level: warning\n",
        port, mixed, home=home, prefix=PREFIX,
        env={"HOST_PROC": str(proc), "RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
    ):
        statm, = proc.glob("*/statm")
        with controller["websocket"](port, f"/memory?{controller['TOKEN_QUERY']}") as receive:
            def sample(expected):
                assert receive() == {"inuse": expected * page_size, "oslimit": 0}

            sample(0)
            sample(42)
            updated = statm.with_suffix(".new")
            updated.write_text("321 84 0 0 0 0 0\n")
            updated.replace(statm)
            sample(84)
            statm.unlink()
            sample(84)
        status, _, snapshot = controller["request"](port, "GET", "/connections")
        assert status == 200 and snapshot["memory"] == 84 * page_size, snapshot
    print(f"{binary}: process memory 5/5")


def native_sample(binary, home, fallback):
    port, mixed = controller["free_ports"](2)
    with controller["daemon"](
        str(binary.resolve()), f"mixed-port: {mixed}\nlog-level: warning\n",
        port, mixed, home=home, env={"RUST_ANYTHING_FALLBACK_LOG": str(fallback)},
    ):
        with controller["websocket"](port, f"/memory?{controller['TOKEN_QUERY']}") as receive:
            assert receive() == {"inuse": 0, "oslimit": 0}
            current = receive()
            assert current["oslimit"] == 0 and current["inuse"] > 0, current
        status, _, snapshot = controller["request"](port, "GET", "/connections")
        assert status == 200 and snapshot["memory"] > 0, snapshot
        print(f"{binary}: native RSS {current['inuse']} and {snapshot['memory']} bytes", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", type=Path, default=ROOT / "reference/mihomo/bin/mihomo")
    parser.add_argument("--build", type=Path, default=ROOT / "target/debug/mahoro")
    parser.add_argument("--front-door", type=Path)
    parser.add_argument("--native", action="store_true", help="use real OS memory samples")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-memory-parity-") as directory:
        root = Path(directory)
        fallback = root / "fallback.log"
        for label, binary in (("original", options.original), ("build", options.build),
                              ("front-door", options.front_door)):
            if binary is not None:
                home = root / label
                home.mkdir()
                (native_sample if options.native else exercise)(binary, home, fallback)
        if options.front_door:
            assert not fallback.exists() or fallback.stat().st_size == 0


if __name__ == "__main__":
    main()
