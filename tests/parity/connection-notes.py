#!/usr/bin/env python3
"""Exercise the Mahoro-only, in-memory decision window on real loopback flows."""
import argparse
import asyncio
from contextlib import AsyncExitStack, closing
import json
from pathlib import Path
import runpy
import socket
import tempfile
import time


HERE = Path(__file__).parent
fault = runpy.run_path(str(HERE / 'benchmark-group-faults.py'))
ctl = fault['ctl']
service = runpy.run_path(str(HERE / 'controller-sighup-parity.py'))
IP = fault['IP']
PATH = '/mahoro/notes'
KEY = 'Bearer test-key'


def query(port, path=PATH, token=KEY, status=200, payload=None):
    with closing(service['tcp'](port)) as conn:
        method = 'GET' if payload is None else 'PUT'
        code, _, data = service['request'](conn, path, token=token, method=method, body=payload)
    assert code == status, (path, code, data)
    assert b'test-key' not in data and b'alpha.test' not in data and b'bravo.test' not in data
    return json.loads(data) if status == 200 else None


def udp(mixed):
    with socket.socket(type=socket.SOCK_DGRAM) as peer, socket.socket(type=socket.SOCK_DGRAM) as client:
        peer.bind((IP, 0))
        peer.settimeout(2)
        client.settimeout(2)
        header = b'\0\0\0\x01' + socket.inet_aton(IP) + peer.getsockname()[1].to_bytes(2)
        client.sendto(header + b'test-key', (IP, mixed))
        body, src = peer.recvfrom(512)
        assert body == b'test-key'
        peer.sendto(b'ok', src)
        assert client.recv(512) == header + b'ok'


async def check(binary):
    net = fault['Network']('pair')
    async with AsyncExitStack() as stack:
        await net.start(stack, 'a')
        net.phase = 'warmup'
        control, mixed, unused = ctl['free_ports'](3)
        config = json.loads(net.config(mixed, 'fallback', False))
        config.update({'external-controller': f'{IP}:{control}', 'secret': 'test-key',
                       'connection-notes': True, 'connection-trace': {'enable': True}})
        config['rules'].insert(0, 'NETWORK,udp,DIRECT')
        config['rules'].insert(1, f'DST-PORT,{unused},DIRECT')
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (home / 'nodes.yaml').write_bytes(net.provider('a'))
        path = home / 'config.yaml'
        path.write_text(json.dumps(config))
        stack.enter_context(service['daemon'](binary, home, ['-f', str(path)]))
        await asyncio.to_thread(service['await_result'], lambda: service['check_mode'](service['tcp'](control), 'rule', KEY))
        for token in (None, 'Bearer wrong'):
            query(control, PATH + '?token=test-key', token, 401)
        results = await asyncio.gather(*(fault['fetch'](mixed, 'warmup', site, i, time.monotonic(), 2)
                                         for i, site in enumerate(fault['SITES'])), asyncio.to_thread(udp, mixed))
        assert all(row['exit'] == 'a' for row in results[:-1]), results
        assert not net.errors, net.errors
        flows = query(control)['flows']
        assert sorted(f['network'] for f in flows) == ['tcp', 'tcp', 'udp'], flows
        assert len({f['id'] for f in flows}) == 3
        for flow in flows:
            row = query(control, PATH + '/' + flow['tracker'])
            assert row['id'] == flow['id']
            code, _, trace = ctl['request'](control, 'GET', '/mahoro/traces/' + flow['tracker'], auth=KEY)
            assert code == 200 and trace['id'] == flow['tracker'], trace
            assert trace['network'] == flow['network']
            # A finished TCP flow retains its ID, not the live tracker.
            assert trace['status'] in ('active', 'closed'), trace
            assert trace['has_tracker'] == (trace['status'] == 'active'), trace
            assert any(e['stage'] == 'first_reply' for e in trace['events']), trace
            events = row['events']
            times = [event['elapsed_us'] for event in events]
            assert times == sorted(times)
            assert {'rule', 'dial', 'first-reply'} <= {event['stage'] for event in events}, events
            if flow['network'] == 'tcp':
                hops = [(e['stage'], e['label']) for e in events if 'label' in e]
                assert ('member', 'a') in hops and ('dialer-proxy', 'front') in hops, hops
                assert any(k == 'policy' and v in ('end0', 'end1') for k, v in hops)
        with ctl['proxy_client'](mixed, unused, 'socks5') as client:
            client.settimeout(10)
            try:
                assert not await asyncio.to_thread(client.recv, 1)
            except ConnectionResetError:
                pass
        failed = query(control)['flows'][0]
        assert failed['outcome'] in ('refused', 'error', 'timeout') and 'tracker' not in failed, failed
        assert any(e['stage'] == 'dial' for e in query(control, PATH + '/' + failed['id'])['events'])
        for enabled in (True, False):
            config['connection-notes'] = enabled
            query(control, '/configs?force=true', status=204, payload=json.dumps({'payload': json.dumps(config)}))
            query(control, PATH + '/' + failed['id'], status=404)
            if enabled:
                assert not query(control)['flows']
            else:
                query(control, status=404)
    with tempfile.TemporaryDirectory() as tmp:
        config = {'external-controller': f'{IP}:{control}', 'connection-notes': True}
        Path(tmp, 'config.yaml').write_text(json.dumps(config))
        with service['daemon'](binary, Path(tmp), []):
            service['await_result'](lambda: service['check_mode'](service['tcp'](control), 'rule'))
            query(control, status=404)
    print('connection notes: concurrent chains, UDP, failed dial, authorization, redaction and reload passed')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', default='target/debug/mahoro')
    asyncio.run(check(parser.parse_args().build))
