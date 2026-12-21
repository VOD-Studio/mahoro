"""Count glibc allocations in a separate instrumented run, never a timing run.

Use build(tmp) once, then a new `with measure(library) as counter:` per
subprocess. Pass counter.env only to that child. Read cumulative snapshots
at quiescent boundaries (individual fields, not the group, are atomic).
Requested bytes include the full new size on successful realloc. Live/peak
are allocator-usable, not requested or resident, bytes of interposed calls.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import struct
import subprocess
import tempfile


FIELDS = ("allocations", "requested_bytes", "live_blocks", "live_usable_bytes", "peak_usable_bytes", "frees")
LAYOUT = struct.Struct("=6Q")


def build(tmp):
    library = Path(tmp, "allocations.so").resolve()
    if any(c.isspace() or c == ":" for c in str(library)):
        raise ValueError("LD_PRELOAD library path may not contain whitespace or ':'")
    subprocess.run(["cc", "-std=c11", "-O2", "-shared", "-fPIC", "-o", library,
                    Path(__file__).with_suffix(".c")], check=True)
    return library


class Counter:
    def __init__(self, library, stream):
        self.env = {"LD_PRELOAD": str(library), "MAHORO_BENCH_ALLOCATIONS": stream.name}
        self.fd = stream.fileno()

    def snapshot(self):
        data = LAYOUT.unpack(os.pread(self.fd, LAYOUT.size, 0))
        if not data[0] or any(n >= 1 << 63 for n in data):
            raise RuntimeError(f"inactive or unbalanced glibc allocation probe: {data}")
        return dict(zip(FIELDS, data, strict=True))


@contextmanager
def measure(library):
    with tempfile.NamedTemporaryFile(prefix="mahoro-allocations-") as stream:
        stream.truncate(LAYOUT.size)
        yield Counter(library, stream)
