#!/usr/bin/env python3
"""Keep DIRECT traffic constant across headless and detailed admissions (Linux)."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

CASES = Path(__file__).resolve().parent
live = runpy.run_path(str(CASES / 'benchmark-connection-memory.py'))
streams = runpy.run_path(str(CASES / 'benchmark-streams.py'))


def measure(binary, name, headless, load, index, rows, args):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        work = live['work']['Workload'](stack, home / 'config.yaml', headless)
        # Linux affinity is inherited at exec. Keep the generator apart from
        # the relay without altering affinity on any pre-existing process.
        original = os.sched_getaffinity(0)
        try:
            if args.daemon_cpus:
                os.sched_setaffinity(0, args.daemon_cpus)
            proc, _ = stack.enter_context(live['daemon'](binary, home, ['-f', work.path]))
        finally:
            if args.daemon_cpus:
                os.sched_setaffinity(0, original)
        work.verify_sockets(proc, wait=True)
        totals = {'upload': 0, 'download': 0}
        for workers, mib in ((1, args.single_mib), (16, 4)):
            for direction in streams['DIRECTIONS']:
                repeats = args.download_repeats if workers == 1 and direction == 'download' else 1
                for attempt in range(1, repeats + 1):
                    row = streams['transfer'](load, work.mixed, direction, workers, mib, proc, None, 'DIRECT')
                    rows.append(dict(row, name=name, round=index, headless=headless, workers=workers,
                                     direction=direction, attempt=attempt))
                    work.verify_sockets(proc, wait=True)
                    # Prefix + response prime the route. The marker and final ACK
                    # travel in opposite directions, reversed on a download.
                    for leg in totals:
                        totals[leg] += workers + (row['bytes'] + 4 * workers if direction == leg else 2 * workers)
        if headless:
            work.ctl, = live['work']['free_ports'](1)
            work.reload(proc)
        code, _, body = live['work']['request'](work.ctl, 'GET', '/connections')
        assert code == 200 and not body['connections']
        assert (body['uploadTotal'], body['downloadTotal']) == (totals['upload'], totals['download']), (body, totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', required=True, type=Path)
    parser.add_argument('--build', required=True, type=Path)
    parser.add_argument('--rounds', type=int, default=4)
    parser.add_argument('--daemon-cpus', nargs='+', type=int, help='optional CPUs for daemon only')
    parser.add_argument('--single-mib', type=int, default=32, help='increase for very short loopback samples')
    parser.add_argument('--download-repeats', type=int, default=1,
                        help='single downloads on fresh sockets in the same daemon after the upload control')
    parser.add_argument('--json-out', required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or min(args.rounds, args.single_mib, args.download_repeats) < 1:
        parser.error('assertions and positive rounds, repeats and sizes required')
    rows, hashes = [], {}
    binaries = {'baseline': args.baseline.resolve(), 'build': args.build.resolve()}
    for name, path in binaries.items():
        with path.open('rb') as binary:
            os.fsync(binary.fileno())
            hashes[name] = hashlib.file_digest(binary, 'sha256').hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        load = Path(tmp, 'load')
        subprocess.run(['go', 'build', '-o', load, CASES.parent / 'fixtures/stream-load.go'], check=True)
        order = [(name, headless) for name in binaries for headless in (True, False)]
        for index in range(args.rounds):
            for name, headless in order:
                measure(binaries[name], name, headless, load, index, rows, args)
            order = order[1:] + order[:1]
    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps({'sha256': hashes, 'samples': rows, 'daemon_cpus': args.daemon_cpus,
                                         'generator_cpus': sorted(os.sched_getaffinity(0))}, indent=2) + '\n')
    print(f'{len(rows)} transfers: CRC, half-close, exact byte totals and complete drain passed')


if __name__ == '__main__':
    main()
