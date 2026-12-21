#!/usr/bin/env python3
"""Named carrier health: observe both origin bytes and authenticated state."""
import argparse
import asyncio
from contextlib import AsyncExitStack
from functools import partial
import json
from pathlib import Path
import runpy
import time
from urllib.parse import urlencode


bench = runpy.run_path(str(Path(__file__).with_name('benchmark-group-faults.py')))
ctl = bench['ctl']
HEALTH = '/mahoro/groups/front/health'


async def check(binary, group):
    net = bench['Network']('pair')
    async with AsyncExitStack() as stack:
        stack.push_async_callback(net.close)
        for node in 'abc':
            origin = await net.listen(stack, partial(net.origin, node))
            net.ports[node] = await net.listen(stack, partial(net.relay, node, origin))
        port, mixed = ctl['free_ports'](2)
        config = net.config(mixed, group, True)
        home = stack.enter_context(ctl['daemon'](binary, config, port, mixed, {'nodes.yaml': net.provider('ab')}))
        query = urlencode({'url': f"http://{bench['IP']}:{bench['PROBE']}/health", 'timeout': 500})

        async def request(method, path, *args, status=200, **kwargs):
            code, _, data = await asyncio.to_thread(ctl['request'], port, method, path, *args, **kwargs)
            assert code == status, (code, data, path)
            return data

        async def fetch(index):
            result = await bench['fetch'](mixed, net.phase, bench['SITES'][index], 0, time.monotonic(), 3)
            assert result['exit'], result
            return result['exit']

        async def evidence(index, member):
            result = await request('GET', HEALTH)
            assert all(site not in json.dumps(result) for site in bench['SITES'])
            return next(r for r in result['pairs'] if r['member'] == member and
                        r['landing'].endswith(':' + str(net.landing[index])))

        await request('GET', HEALTH, auth=None, status=401)
        await request('GET', '/group/front/delay?' + query)
        affected = net.affected = await fetch(0)
        assert await fetch(1) == affected
        other = 'b' if affected == 'a' else 'a'
        net.phase = 'fault'
        assert await fetch(0) == other
        assert net.injected == 2, net.injected
        # Provider members are not top-level proxies. Probe the unchained
        # members through their group and verify the affected one answered.
        probes = await request('GET', '/group/front/delay?' + query)
        assert affected in probes, probes
        row = await evidence(0, affected)
        assert row['state'] == 'blocked' and row['reason'] == 'closed-before-reply', row
        assert row['failures'] == 2 and 0 < row['retryInMs'] < row['expiresInMs']
        assert await fetch(0) == other and await fetch(1) == affected
        assert net.injected == 2
        assert (await evidence(1, affected))['state'] == 'healthy'
        net.phase = 'restored'
        # A probe of end0 has to traverse the carrier and the landing handshake.
        await request('GET', '/proxies/end0/delay?' + query)
        row = await evidence(0, affected)
        assert row['state'] == 'healthy' and row['reason'] == 'chain-probe-passed', row
        assert await fetch(0) == affected
        await request('PUT', '/proxies/front', {'name': other}, status=204)
        assert await fetch(0) == other and await fetch(1) == other
        await request('DELETE', '/proxies/front', status=204)
        (home / 'nodes.yaml').write_bytes(net.provider('c'))
        await request('PUT', '/providers/proxies/nodes', status=204)
        assert not (await request('GET', HEALTH))['pairs']
        assert await fetch(0) == 'c'
        assert not net.errors, net.errors
        print(group, 'isolated 2 early EOFs, direct probe ignored, full probe recovered, pins and replacement passed')


async def smart_sites(binary):
    net = bench['Network']('site-reset')
    async with AsyncExitStack() as stack:
        stack.push_async_callback(net.close)
        for node in 'ab':
            origin = await net.listen(stack, partial(net.origin, node))
            net.ports[node] = await net.listen(stack, partial(net.relay, node, origin))
        port, mixed = ctl['free_ports'](2)
        config = json.loads(net.config(mixed, 'smart', False))
        config['proxy-groups'].append({'name': 'empty', 'type': 'smart', 'use': ['nodes'], 'filter': '^missing$'})
        stack.enter_context(ctl['daemon'](binary, json.dumps(config), port, mixed, {'nodes.yaml': net.provider('ab')}))

        async def get(path):
            code, _, data = await asyncio.to_thread(ctl['request'], port, 'GET', path)
            assert code == 200, (path, code, data)
            return data

        async def origin(index):
            row = await bench['fetch'](mixed, net.phase, bench['SITES'][index], 1, time.monotonic(), 2)
            return row['exit']

        empty = await get('/proxies/empty')
        assert not empty.get('all') and not empty.get('now') and not empty['udp'], empty
        query = urlencode({'url': f"http://{bench['IP']}:{bench['PROBE']}/health", 'timeout': 500})
        await get('/group/front/delay?' + query)
        front = await get('/proxies/front')
        assert front['type'] == 'Smart' and not front['udp'], front
        net.affected = await origin(0)
        assert net.affected and await origin(1) == net.affected
        net.phase = 'fault'
        for _ in range(2):
            assert await origin(0) is None
        alternative = await origin(0)
        assert alternative and alternative != net.affected
        assert net.injected == 2
        state = await get(HEALTH)
        assert state == {'reason': 'site-ejection', 'pairs': []}, state
        assert await origin(1) == net.affected
        assert (await get(HEALTH))['reason'] == 'site-affinity'
        assert not net.errors
        print('smart: two pre-reply resets, independent healthy site, no implicit fallback or leaked site keys')


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--group', action='append', choices=('url-test', 'fallback', 'smart'))
    args = parser.parse_args()
    for group in args.group or ('url-test', 'fallback'):
        await check(args.build.resolve(), group)
        if group == 'smart':
            await smart_sites(args.build.resolve())


if __name__ == '__main__':
    asyncio.run(main())
