#!/usr/bin/env python3
"""Compare UDP dispatcher admission after a controlled loopback burst."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import signal
import struct
import sys
import tempfile


socks = runpy.run_path(str(Path(__file__).with_name("socks-udp-parity.py")))
LOOPBACK = socks["LOOPBACK"]
SEQUENCE = struct.Struct("!H")
BURST = 100
EXPECTED = list(range(65))


def verify(binary, prefix, env):
    control, mixed = socks["free_ports"](2)
    config = f"""
mixed-port: {mixed}
log-level: warning
mode: rule
rules: ["MATCH,DIRECT"]
"""
    with ExitStack() as stack:
        source = socks["start_client"](stack)
        sink = socks["start_client"](stack, seconds=0.25)
        address = (LOOPBACK, mixed)
        destination = b"\0\0\0" + socks["target"](LOOPBACK, sink.getsockname()[1])
        home = stack.enter_context(
            socks["daemon"](binary, config, control, mixed, prefix=prefix, env=env),
        )
        pid = int(Path(home, "daemon.pid").read_text())
        for _ in range(12):
            source.sendto(destination + b"warm", address)
            try:
                assert sink.recv(65535) == b"warm"
                break
            except TimeoutError:
                continue
        else:
            raise TimeoutError("UDP route did not warm up")

        exact_bursts = 0
        for _ in range(16):
            # Fill the kernel receive queue before letting a single daemon worker run.
            os.kill(pid, signal.SIGSTOP)
            try:
                _, status = os.waitpid(pid, os.WUNTRACED)
                assert os.WIFSTOPPED(status), status
                for sequence in range(BURST):
                    source.sendto(destination + SEQUENCE.pack(sequence), address)
            finally:
                os.kill(pid, signal.SIGCONT)

            received = []
            while True:
                try:
                    received.append(SEQUENCE.unpack(sink.recv(65535))[0])
                except TimeoutError:
                    break
            assert received == sorted(set(received)), (binary, received)
            assert received[:64] == EXPECTED[:64] and received[-1] < BURST, (binary, received)
            # The worker can start draining before the kernel is done receiving.
            # Count the bursts that show the entire queue's admission boundary.
            if received == EXPECTED:
                exact_bursts += 1
                if exact_bursts == 5:
                    break
        assert exact_bursts == 5, (binary, exact_bursts)
    print(f"{binary}: five bursts admitted one handoff and 64 FIFO packets", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original", default="reference/mihomo/bin/mihomo")
    parser.add_argument("--build", default="target/debug/mahoro")
    parser.add_argument("--front-door")
    parser.add_argument("--reference-only", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mahoro-udp-dispatch-") as directory:
        registrar = Path(directory, "register.py")
        registrar.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "Path(sys.argv[3], 'daemon.pid').write_text(str(os.getpid()))\n"
            "os.execv(sys.argv[1], sys.argv[1:])\n",
        )
        fallback = Path(directory, "fallback.jsonl")
        env = {
            "GOMAXPROCS": "1",
            "TOKIO_WORKER_THREADS": "1",
            "RUST_ANYTHING_FALLBACK_LOG": str(fallback),
        }
        prefix = (sys.executable, str(registrar))
        verify(args.original, prefix, env)
        if not args.reference_only:
            verify(args.build, prefix, env)
            if args.front_door:
                verify(args.front_door, prefix, env)
        assert not fallback.exists() or not fallback.read_text(), fallback.read_text()


if __name__ == "__main__":
    main()
