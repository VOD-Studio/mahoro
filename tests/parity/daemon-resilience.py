#!/usr/bin/env python3
"""Linux-only, loopback daemon fault injection. Requires cc, ip and unprivileged namespaces."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime
import errno
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import random
import resource
import runpy
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time


CASES = Path(__file__).resolve().parent
DNS = runpy.run_path(str(CASES / 'dns-listener-parity.py'))
IP, daemon, ports, request = (DNS[k] for k in ('LOOPBACK', 'daemon', 'free_ports', 'request'))
QUERY = DNS['question']('local.test')
RULES = '/providers/rules/feed'
MIB = 1024 * 1024


# Only the child reads this descriptor. CLOCK_MONOTONIC and the parent clock
# remain untouched. Provider timestamps below verify that the offset took effect.
CLOCK = r'''
#define _GNU_SOURCE
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
static int offset = -1;
__attribute__((constructor)) static void init(void) {
    offset = atoi(getenv("MAHORO_TEST_CLOCK"));
}
int clock_gettime(clockid_t clock, struct timespec *ts) {
    int rc = syscall(SYS_clock_gettime, clock, ts);
    if (!rc && clock == CLOCK_REALTIME && offset >= 0) {
        int delta;
        if (pread(offset, &delta, sizeof delta, 0) != sizeof delta) _exit(125);
        ts->tv_sec += delta;
    }
    return rc;
}
'''


def elapsed(start):
    return round((time.monotonic() - start) * 1000, 3)


def sample(process):
    assert process.poll() is None, process.returncode
    root = Path('/proc', str(process.pid))
    fields = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines())
    return {**{name: int(fields[name].split()[0]) for name in ('VmRSS', 'VmHWM', 'VmSize')},
            'fd': len(list((root / 'fd').iterdir()))}


@contextmanager
def limit(process, key, soft):
    previous = resource.prlimit(process.pid, key)
    resource.prlimit(process.pid, key, (soft, previous[1]))
    try:
        yield
    finally:
        if process.poll() is None:
            resource.prlimit(process.pid, key, previous)


@contextmanager
def full_volume(path):
    filler = path / 'filler'
    with filler.open('wb', buffering=0) as out:
        stats = os.statvfs(path)
        space = stats.f_bavail * stats.f_frsize
        assert 0 < space <= 24 * MIB
        os.posix_fallocate(out.fileno(), 0, space)
        out.seek(space)
        try:
            out.write(b'x')
        except OSError as error:
            if error.errno != errno.ENOSPC:
                raise
        else:
            raise AssertionError('expected ENOSPC on private tmpfs')
        try:
            yield
        finally:
            filler.unlink()


@contextmanager
def tmpfs(path, size):
    subprocess.run(['mount', '-t', 'tmpfs', '-o', f'size={size}', 'tmpfs', path], check=True)
    try:
        yield
    finally:
        subprocess.run(['umount', path], check=True)


def cache_pressure(binary, work):
    ctl, mixed = ports(2)
    config = f'mixed-port: {mixed}\nlog-level: warning\n'
    with tempfile.TemporaryDirectory(dir=work) as temp, tmpfs(Path(temp), '24m'):
        home = Path(temp)
        with daemon(binary, config, ctl, mixed, home=home, with_process=True) as (_, process):
            assert request(ctl, 'PUT', '/storage/before', '1')[0] == 204
            inode = (home / 'mahoro-cache.redb').stat().st_ino
            with full_volume(home):
                status, _, _ = request(ctl, 'PUT', '/storage/failed', json.dumps('x' * 500000))
                assert status in (204, 503), status
            start = time.monotonic()
            after, _, _ = request(ctl, 'PUT', '/storage/after', '2')
            assert after in (204, 503), after
            values = []
            for key in ('before', 'failed', 'after'):
                code, _, value = request(ctl, 'GET', f'/storage/{key}')
                assert code == 200, (key, code, value)
                values.append(value)
            assert values[:2] == [1, None], 'lost prior data or installed a failed write'
            assert (home / 'mahoro-cache.redb').stat().st_ino == inode
            assert process.poll() is None
            return {'full_status': status, 'restored_status': after,
                    'recovered_ms': elapsed(start) if values[2] == 2 else None}


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        mode = self.server.mode
        if mode == 'reset':
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            return
        large = mode == 'memory'
        body = bytes(65536) if large else self.server.content
        repeat = 768 if large else 1
        self.send_response(503 if mode == 'offline' else 200)
        self.send_header('Content-Length', str(len(body) * repeat))
        self.end_headers()
        try:
            for _ in range(repeat):
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            if not large:
                raise


def provider(ctl):
    status, _, result = request(ctl, 'GET', '/providers/rules')
    assert status == 200, result
    return result['providers']['feed']


def provider_faults(ctl, origin, path, process, failures):
    timings = {}
    for failure in failures:
        saved = path.read_bytes()
        count = provider(ctl)['ruleCount']
        origin.content = saved + f'{failure}.test\n'.encode()
        origin.mode = failure
        with ExitStack() as stack:
            if failure == 'disk':
                stack.enter_context(full_volume(path.parent))
            if failure == 'memory':
                cap = sample(process)['VmSize'] * 1024 + 12 * MIB
                stack.enter_context(limit(process, resource.RLIMIT_AS, cap))
            status, _, result = request(ctl, 'PUT', RULES)
            assert status == 503 and result['message'], (failure, status, result)
            if failure == 'disk':
                assert 'No space' in result['message'], result
            if failure == 'memory':
                assert 'allocat' in result['message'].lower(), result
            assert path.read_bytes() == saved and provider(ctl)['ruleCount'] == count
            assert set(path.parent.iterdir()) - {path, path.parent / 'filler'} == set()
        origin.mode = 'healthy'
        start = time.monotonic()
        assert request(ctl, 'PUT', RULES)[0] == 204
        assert provider(ctl)['ruleCount'] == count + 1 and path.read_bytes() == origin.content
        timings[failure] = {'error': result['message'], 'recovered_ms': elapsed(start)}
    return timings


def clock_jump(ctl, clock):
    stamps = []
    for seconds, name in [(86400, 'old'), (-86400, 'new'), (0, 'large')]:
        os.pwrite(clock, struct.pack('i', seconds), 0)
        assert request(ctl, 'PUT', RULES)[0] == 204
        stamp = datetime.fromisoformat(provider(ctl)['updatedAt']).timestamp()
        assert abs(stamp - time.time() - seconds) < 5, (seconds, stamp)
        stamps.append(stamp)
        body = '0' if name != 'large' else json.dumps('x' * (MIB - 3))
        assert request(ctl, 'PUT', f'/storage/{name}', body)[0] == 204
    return {'jump_seconds': round(stamps[1] - stamps[0]),
            'newest_retained': request(ctl, 'GET', '/storage/new')[2] == 0
                               and request(ctl, 'GET', '/storage/old')[2] is None}


def validate(reply, wire):
    flags, answers, _ = DNS['decode'](reply, wire)
    assert flags == 0x8580 and answers == [(1, 1, 10, socket.inet_aton('192.0.2.14'))], answers


def check_reply(stream, wire):
    validate(DNS['tcp_query'](stream, wire), wire)


def no_descriptors(process, port):
    with socket.create_connection((IP, port), timeout=2) as established:
        check_reply(established, QUERY)
        with limit(process, resource.RLIMIT_NOFILE, 0):
            with socket.create_connection((IP, port), timeout=1) as pending:
                pending.settimeout(0.15)
                try:
                    pending.sendall(struct.pack('!H', len(QUERY)) + QUERY)
                    assert not pending.recv(1), 'descriptor fault was not exercised'
                    observed = 'closed'
                except (TimeoutError, ConnectionError) as error:
                    observed = type(error).__name__
        start = time.monotonic()
        try:
            with socket.create_connection((IP, port), timeout=2) as fresh:
                check_reply(fresh, QUERY)
            check_reply(established, QUERY)
        except OSError as error:
            return {'during': observed, 'recovered_ms': None, 'error': str(error)}
        return {'during': observed, 'recovered_ms': elapsed(start)}


def exercise_dns(process, port, clients, rounds):
    # Each generated malformed input is followed by a valid case with a random
    # query ID and EDNS size. Check the full answer, not just process liveness.
    rng = random.Random(20261228)
    samples = []
    with ExitStack() as stack:
        streams = [stack.enter_context(socket.create_connection((IP, port), timeout=3))
                   for _ in range(clients)]
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=clients))
        for stream in streams:
            stream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            check_reply(stream, QUERY)
        for _ in range(rounds):
            cases = []
            for _ in streams:
                cut = rng.randrange(len(QUERY) + 1)
                mutant = QUERY[:cut] + rng.randbytes(rng.choice((0, 1, 8, 64, 512, 1500)))
                udp.sendto(mutant, (IP, port))
                cases.append(DNS['question']('local.test', identifier=rng.randrange(65536),
                                             edns=rng.choice((0, 512, 1232, 4096))))
            start = time.monotonic()
            list(pool.map(check_reply, streams, cases))
            samples.append({'wave_ms': elapsed(start), **sample(process)})
            validate(DNS['udp_query'](port, cases[0]), cases[0])
    window = max(1, rounds // 4)
    times = [row['wave_ms'] for row in samples]
    return {'tcp_checked': clients * rounds, 'udp_checked': rounds, 'mutations_sent': clients * rounds,
            'first_quarter_ms': statistics.median(times[:window]),
            'last_quarter_ms': statistics.median(times[-window:]), 'samples': samples}


def storage_burst(ctl):
    size = 64
    gate = threading.Barrier(size, timeout=5)

    def put(index):
        gate.wait()
        result = request(ctl, 'PUT', f'/storage/burst-{index}', {'n': index, 'data': 'x' * 4096})
        assert result[0] in (204, 503), result
        return result[0]

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=size) as pool:
        codes = list(pool.map(put, range(size)))
    duration = elapsed(start)
    for index, code in enumerate(codes):
        status, _, value = request(ctl, 'GET', f'/storage/burst-{index}')
        assert status == 200
        assert value == ({'n': index, 'data': 'x' * 4096} if code == 204 else None)
    return {'accepted': codes.count(204), 'busy': codes.count(503), 'elapsed_ms': duration}


def contention(binary, home, ctl, process):
    path = home / 'mahoro-cache.redb'
    inode = path.stat().st_ino
    other = home / 'other.yaml'
    other.write_text('mode: direct\n')
    with subprocess.Popen([binary, '-d', home, '-f', other], stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as child:
        try:
            output, _ = child.communicate(timeout=2)
            rejected = child.returncode != 0 and b'lock' in output.lower()
        except subprocess.TimeoutExpired:
            child.terminate()
            child.wait(timeout=3)
            rejected = False
    assert request(ctl, 'PUT', '/storage/committed', {'generation': 42})[0] == 204
    assert process.poll() is None
    process.kill()
    assert process.wait(timeout=3) == -signal.SIGKILL
    return {'lock_rejected': rejected, 'original_inode': inode == path.stat().st_ino}


def run(binary, clients, rounds, work, library, *, baseline=False):
    ctl, mixed, listen = ports(3)
    origin = http.server.ThreadingHTTPServer((IP, 0), Origin)
    origin.mode, origin.content = 'healthy', b'seed.test\n'
    config = f'''mixed-port: {mixed}
log-level: warning
find-process-mode: off
hosts: {{local.test: 192.0.2.14}}
dns:
  enable: true
  listen: {IP}:{listen}
  use-system-hosts: false
  nameserver: [{IP}:9]
rule-providers:
  feed: {{type: http, path: volume/feed, url: 'http://{IP}:{origin.server_port}/', behavior: domain, format: text}}
rules: ['MATCH,DIRECT']
'''
    with tempfile.TemporaryDirectory(dir=work) as temp, DNS['serving'](origin):
        home = Path(temp)
        volume = home / 'volume'
        volume.mkdir()
        with tmpfs(volume, '256k'), tempfile.TemporaryFile() as offset:
            clock = offset.fileno()
            os.write(clock, bytes(4))
            env = {'LD_PRELOAD': str(library), 'MAHORO_TEST_CLOCK': str(clock),
                   'MALLOC_ARENA_MAX': '2', 'TOKIO_WORKER_THREADS': '2'}
            with daemon(binary, config, ctl, mixed, home=home, with_process=True,
                        env=env, pass_fds=(clock,)) as (_, process):
                info = {'initial': sample(process)}
                info['faults'] = provider_faults(ctl, origin, volume / 'feed', process,
                                                ('reset', 'offline', 'disk'))
                info['clock'] = clock_jump(ctl, clock)
                info['burst'] = storage_burst(ctl)
                info['dns'] = exercise_dns(process, listen, clients, rounds)
                info['emfile'] = no_descriptors(process, listen)
                info['after'] = sample(process)
                info['cache'] = contention(binary, home, ctl, process)
            assert 'panicked at' not in (home / 'process.log').read_text()
            start = time.monotonic()
            env.pop('LD_PRELOAD')
            with daemon(binary, config, ctl, mixed, home=home, env=env, with_process=True) as (_, process):
                info['cache']['ack_survived_kill'] = request(ctl, 'GET', '/storage/committed')[2] == {'generation': 42}
                info['restart_ms'] = elapsed(start)
                assert provider(ctl)['ruleCount'] == 4
                try:
                    info['faults'].update(provider_faults(ctl, origin, volume / 'feed', process, ('memory',)))
                    info['unexpected_exits'] = 0
                except (ConnectionError, TimeoutError, http.client.RemoteDisconnected):
                    if not baseline or process.wait(timeout=20) != -signal.SIGABRT:
                        raise
                    log = (home / 'process.log').read_text()
                    assert 'memory allocation of' in log, log
                    info['faults']['memory'] = {'error': 'SIGABRT on allocation', 'recovered_ms': None}
                    info['unexpected_exits'] = 1
            assert 'panicked at' not in (home / 'process.log').read_text()
            return info


def inside():
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise RuntimeError('requires assertions and a fresh loopback-only namespace')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, default=Path('target/debug/mahoro'))
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--clients', type=int, default=32)
    parser.add_argument('--rounds', type=int, default=32)
    parser.add_argument('--json-out', type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.clients <= 192 or not 4 <= args.rounds <= 10000:
        parser.error('clients must be 1..192 and rounds 4..10000')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    data = {'clients': args.clients, 'rounds': args.rounds}
    with tempfile.TemporaryDirectory() as temp:
        library = Path(temp, 'clock.so')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-x', 'c', '-', '-o', library],
                       input=CLOCK, text=True, check=True)
        for label, path in [('baseline', args.baseline), ('build', args.build)]:
            if path:
                row = data[label] = run(path.resolve(), args.clients, args.rounds, temp, library,
                                        baseline=label == 'baseline')
                row['cache_disk'] = cache_pressure(path.resolve(), temp)
                with path.open('rb') as binary:
                    row['sha256'] = hashlib.file_digest(binary, 'sha256').hexdigest()
                args.json_out.parent.mkdir(parents=True, exist_ok=True)
                args.json_out.write_text(json.dumps(data, indent=2) + '\n')
                print(label, {k: v for k, v in row.items() if k != 'dns'}, flush=True)
    candidate = data['build']
    assert all(candidate['cache'].values()), candidate['cache']
    disk = candidate['cache_disk']
    assert (disk['full_status'], disk['restored_status']) == (503, 204), disk
    assert disk['recovered_ms'] is not None, disk
    assert candidate['clock']['newest_retained'], candidate['clock']
    assert candidate['burst']['busy'] == 0, candidate['burst']
    assert candidate['emfile']['recovered_ms'] is not None, candidate['emfile']


if __name__ == '__main__':
    child = 'import runpy,sys; script=sys.argv.pop(1); runpy.run_path(script)["inside"]()'
    sys.exit(subprocess.call(['unshare', '-Urnm', sys.executable, '-B', '-c', child,
                              str(Path(__file__).resolve()), *sys.argv[1:]]))
