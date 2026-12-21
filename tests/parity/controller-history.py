#!/usr/bin/env python3
"""Check operational and aggregate history in independent daemon generations."""
import argparse
from contextlib import closing, contextmanager
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


notes = runpy.run_path(str(Path(__file__).with_name('connection-notes.py')))
service = notes['service']
BOOK = '/mahoro/logbook'
LEDGER = '/mahoro/traffic-ledger'
KEY = notes['KEY']


def verify(binary, home):
    control, mixed = notes['ctl']['free_ports'](2)
    path = home / 'config.yaml'
    config = {'mixed-port': mixed, 'find-process-mode': 'off', 'secret': 'test-key',
              'external-controller': f'127.0.0.1:{control}',
              'proxy-groups': [{'name': 'choice', 'type': 'select', 'proxies': ['REJECT', 'DIRECT']}],
              'rules': ['MATCH,DIRECT'], 'logbook': {'enable': True}, 'traffic-ledger': {'enable': True}}
    path.write_text(json.dumps(config))

    def call(url, method='GET', status=200, value=None):
        with closing(service['tcp'](control)) as conn:
            code, _, data = service['request'](conn, url, token=KEY, method=method,
                                                body=json.dumps(value) if value else None)
        assert code == status, (url, code, data)
        if code == 200:
            assert not any(label in data for label in (b'127.0.0.1', b'test-key', b'private.test'))
            return json.loads(data)

    @contextmanager
    def daemon():
        with service['daemon'](binary, home, ['-f', str(path)]) as (process, _):
            service['await_result'](lambda: service['check_mode'](service['tcp'](control), 'rule', KEY))
            yield process

    def events():
        page = call(BOOK)
        assert page['dropped'] == page['write_failures'] == 0
        return [e['kind'] for e in page['events']]

    def persisted():
        row, = call(LEDGER)['days'][0]['rows']
        assert (row['connections'], row['upload'], row['download']) == (1, 8, 2), row

    with daemon() as first:
        assert events() == ['start']
        call('/proxies/choice', 'PUT', 204, {'name': 'DIRECT'})
        for _ in range(2):
            call('/configs?force=true', 'PUT', 400, {'payload': 'rules: ["DOMAIN,private.test,missing"]'})
        failed, = call(BOOK + '?kind=reload-failed')['events']
        assert failed['count'] == 2
        call('/configs?force=true', 'PUT', 204, {'payload': json.dumps(config)})
        assert events()[:3] == ['reloaded', 'reload-failed', 'group-switch']
        notes['udp'](mixed)
    assert first.returncode == 0
    subprocess.run([binary, '-d', home, '-f', path, '-t'], check=True, capture_output=True)
    with daemon() as second:
        assert events()[:3] == ['start', 'clean-stop', 'reloaded']
        persisted()
        second.kill()
        second.wait(timeout=5)
    with daemon():
        assert events()[:3] == ['start', 'unclean-stop', 'start']
        call(BOOK, 'DELETE', 204)
        persisted()
        call(LEDGER, 'DELETE', 204)
        assert not events()
        for enabled in (False, True):
            for key in ('logbook', 'traffic-ledger'):
                config[key]['enable'] = enabled
            call('/configs?force=true', 'PUT', 204, {'payload': json.dumps(config)})
            for endpoint in (BOOK, LEDGER):
                call(endpoint, status=200 if enabled else 404)
        assert events()[:2] == ['enabled', 'disabled']
        assert not any(day['rows'] for day in call(LEDGER)['days'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    with tempfile.TemporaryDirectory() as directory:
        verify(parser.parse_args().build.resolve(), Path(directory))
    print('Controller histories: live reload, privacy, clean and abnormal restart, separate clearing passed')
