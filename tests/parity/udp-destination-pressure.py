#!/usr/bin/env python3
"""Refuse one large allocation during UDP fan-out in an isolated Linux/glibc daemon."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import select
import signal
import socket
import struct
import subprocess
import tempfile
import time


socks = runpy.run_path(str(Path(__file__).with_name('socks-udp-parity.py')))
IP = socks['LOOPBACK']

# Arm after startup. The child consumes one token, reports the denied size and
# immediately resumes normal allocations. No Rust hash table layout constants.
FAULT = r'''
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>
extern void *__libc_malloc(size_t);
static int control = -1;
__attribute__((constructor)) static void init(void) {
    if (prctl(PR_SET_DUMPABLE, 0)) _exit(125);
    control = atoi(getenv("MAHORO_TEST_ALLOC_FD"));
}
void *malloc(size_t n) {
    if (control >= 0 && n >= 65536) {
        char token;
        int saved = errno;
        if (recv(control, &token, 1, MSG_DONTWAIT) == 1) {
            uint64_t bytes = n;
            if (send(control, &bytes, sizeof bytes, MSG_NOSIGNAL) != sizeof bytes) _exit(126);
            errno = ENOMEM;
            return NULL;
        }
        errno = saved;
    }
    return __libc_malloc(n);
}
'''


def exercise(binary, library, kind, baseline):
    with ExitStack() as stack:
        control, child = socket.socketpair(type=socket.SOCK_DGRAM)
        stack.enter_context(control)
        stack.enter_context(child)
        ctl, port = socks['free_ports'](2)
        config = {'mixed-port': port, 'mode': 'rule', 'log-level': 'warning', 'ipv6': False,
                  'find-process-mode': 'off', 'connection-trace': {'enable': True},
                  'hosts': {'*.domain.test': IP}, 'rules': ['MATCH,DIRECT']}
        env = {'LD_PRELOAD': str(library), 'MAHORO_TEST_ALLOC_FD': str(child.fileno()),
               'TOKIO_WORKER_THREADS': '1'}
        home, process = stack.enter_context(socks['daemon'](
            binary.resolve(), json.dumps(config), ctl, port, env=env,
            pass_fds=(child.fileno(),), with_process=True))
        peer = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        peer.bind(('0.0.0.0', 0))
        upstream = peer.getsockname()[1]
        origin = b'\0\0\0' + socks['target'](IP, upstream)
        healthy = socks['start_client'](stack)
        expanding = socks['start_client'](stack)

        def exchange(client, name, index):
            body = index.to_bytes(4, 'big')
            header = b'\0\0\0' + socks['target'](name, upstream)
            client.sendto(header + body, (IP, port))
            ready, _, _ = select.select([peer, control], [], [], 3)
            if control in ready:
                assert peer not in ready, 'forwarded despite failure to record destination'
                return struct.unpack('=Q', control.recv(8))[0]
            assert peer in ready, (index, process.poll())
            data, source = peer.recvfrom(64)
            assert data == body
            peer.sendto(data, source)
            assert client.recvfrom(64) == (origin + body, (IP, port))
            return None

        for client in (healthy, expanding):
            assert exchange(client, IP, 0) is None
        stable, failed = (socks['connection'](ctl, c)['id'] for c in (healthy, expanding))
        control.send(b'!')
        for index in range(1, 32769):
            name = f'{index}.domain.test' if kind == 'domain' else f'127.2.{index >> 8}.{index & 255}'
            denied = exchange(expanding, name, index)
            if denied:
                break
        else:
            raise AssertionError('did not exercise a table growth failure')
        start = time.monotonic()
        result = {'kind': kind, 'pid': process.pid, 'destinations': index, 'denied_bytes': denied}
        if baseline:
            try:
                status = process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass  # A baseline with the fix must pass the same recovery checks.
            else:
                assert status == -signal.SIGABRT and 'memory allocation of' in (home / 'process.log').read_text()
                return {**result, 'exit': 'SIGABRT'}
        socks['connection'](ctl, expanding, wanted=False)
        code, _, trace = socks['request'](ctl, 'GET', '/mahoro/traces/' + failed)
        assert code == 200 and trace['status'] == 'failed' and not trace['has_tracker'], trace
        terminal = trace['terminal']
        assert terminal['reason'] == 'io_error' and terminal['error'] == 'out of memory', trace
        # One warm-up and index - 1 successes, not the rejected datagram.
        assert terminal['upload_bytes'] == terminal['download_bytes'] == 4 * index, trace
        assert exchange(healthy, IP, index + 1) is None
        assert socks['connection'](ctl, healthy)['id'] == stable
        assert exchange(expanding, name, index + 2) is None
        recovered = round((time.monotonic() - start) * 1000, 3)
        assert socks['connection'](ctl, expanding)['id'] != failed
        assert process.poll() is None
        return {**result, 'terminal': trace['terminal'], 'recovered_ms': recovered}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--build', type=Path, default=Path('target/release/mahoro'))
    args = parser.parse_args()
    if not __debug__ or {name for _, name in socket.if_nameindex()} != {'lo'}:
        parser.error('run without -O in an isolated loopback network namespace')
    with tempfile.TemporaryDirectory() as home:
        library = Path(home, 'pressure.so')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-x', 'c', '-', '-o', library],
                       input=FAULT, text=True, check=True)
        for label, path in [('baseline', args.baseline), ('build', args.build)]:
            if path:
                for kind in ('domain', 'ipv4'):
                    result = exercise(path, library, kind, label == 'baseline')
                    print(json.dumps({'name': label, **result}), flush=True)


if __name__ == '__main__':
    main()
