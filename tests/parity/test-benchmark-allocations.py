#!/usr/bin/env python3
"""Exercise the Linux allocation counters across live, failed and freed requests."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

probe = runpy.run_path(str(Path(__file__).with_name("benchmark-allocations.py")))

# Use system calls for stage boundaries: buffered stdio allocates on first use.
CLIENT = r"""
#include <stdint.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
static void checkpoint(void) {
    char ch = 'x';
    if (write(1, &ch, 1) != 1 || read(0, &ch, 1) != 1) _exit(1);
}
int main(void) {
    checkpoint();
    void *a = malloc(123), *b = calloc(3, 25), *c;
    if (!a || !b || posix_memalign(&c, 256, 100) || (uintptr_t)c % 256) return 2;
    a = realloc(a, 2048);
    volatile size_t huge = SIZE_MAX;
    if (!a || realloc(a, huge) || calloc(huge, 2)) return 3;
    pid_t pid = fork();
    if (pid == 0) _exit(malloc(50000) ? 0 : 1);
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0) return 4;
    checkpoint();
    free(a);
    free(b);
    free(c);
    checkpoint();
    return 0;
}
"""


class Allocations(unittest.TestCase):
    def test_realloc_and_alignment_do_not_corrupt_live_totals(self):
        with tempfile.TemporaryDirectory() as tmp, probe["measure"](probe["build"](tmp)) as counter:
            exe = Path(tmp, "client")
            subprocess.run(["cc", "-fno-builtin", "-o", exe, "-xc", "-"], input=CLIENT, text=True, check=True)
            with subprocess.Popen([exe], env={**os.environ, **counter.env}, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as child:
                snapshots = []
                for _ in range(3):
                    self.assertEqual(child.stdout.read(1), b"x")
                    snapshots.append(counter.snapshot())
                    child.stdin.write(b"x")
                    child.stdin.flush()
                self.assertEqual(child.wait(timeout=3), 0)
        start, live, drained = snapshots
        self.assertEqual(live["allocations"] - start["allocations"], 4)
        self.assertEqual(live["requested_bytes"] - start["requested_bytes"], 123 + 75 + 100 + 2048)
        self.assertEqual(live["live_blocks"] - start["live_blocks"], 3)
        self.assertGreaterEqual(live["live_usable_bytes"] - start["live_usable_bytes"], 75 + 100 + 2048)
        self.assertGreaterEqual(drained["peak_usable_bytes"], live["live_usable_bytes"])
        self.assertEqual(drained["frees"] - start["frees"], 3)
        for key in ("live_blocks", "live_usable_bytes"):
            self.assertEqual(drained[key], start[key])


if __name__ == "__main__":
    unittest.main()
