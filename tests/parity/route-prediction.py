#!/usr/bin/env python3
"""Compare the two read-only prediction entry points and actual SOCKS routing."""
import argparse
import json
from pathlib import Path
import runpy
import socket
import subprocess

ctl = runpy.run_path(str(Path(__file__).with_name('controller-parity.py')))
request = ctl['request']
API = '/mahoro/route/test'


def check(binary):
    port, mixed, target = ctl['free_ports'](3)
    config = {
        'mixed-port': mixed, 'log-level': 'silent', 'find-process-mode': 'strict',
        'hosts': {'mapped.test': '192.0.2.2'},
        'dns': {'enable': True, 'enhanced-mode': 'fake-ip', 'fake-ip-range': '198.18.0.1/16'},
        'proxy-groups': [{'name': 'rr', 'type': 'load-balance', 'strategy': 'round-robin',
                          'proxies': ['DIRECT', 'REJECT']}],
        'sub-rules': {'nested': ['DOMAIN,blocked.test,REJECT', 'MATCH,DIRECT']},
        'rules': ['DOMAIN,blocked.test,REJECT', 'SUB-RULE,(NETWORK,TCP),nested',
                  'PROCESS-NAME,private-app,REJECT', 'IP-CIDR,192.0.2.0/24,REJECT,no-resolve',
                  'IP-CIDR,10.0.0.0/8,REJECT'],
    }
    # Put the round-robin target first for one live, fixed-state comparison.
    config['rules'].insert(0, f'DST-PORT,{target},rr')
    with ctl['daemon'](binary, json.dumps(config), port, mixed) as home:
        file = home / 'predict.yaml'
        file.write_text(json.dumps(config))
        cmd = [binary, 'route', 'test', '-d', str(home), '-f', str(file)]
        before = request(port, 'GET', '/rules')[2]

        def predict(**fields):
            fields.setdefault('port', 443)
            body = json.dumps(fields)
            status, _, value = request(port, 'POST', API, fields)
            assert status == 200, (fields, value)
            predicted = json.loads(subprocess.check_output([*cmd, body]))
            for v in (predicted, value):
                assert v['kind'] == 'prediction' and 'private-app' not in json.dumps(v)
                for event in v.get('explanation', {}).get('events', []):
                    del event['elapsed_us']
            assert predicted == value, (predicted, value)
            return value

        assert predict(host='blocked.test')['decision']['rule_index'] == 2
        assert predict(host='unknown.test', network='udp', process='private-app')['decision']['blocked']
        assert predict(host='unknown.test', network='udp', process='other')['unknown'] == 'dns'
        assert predict(ip='198.18.1.10')['unknown'] == 'missing-fakeip'
        assert predict(host='mapped.test', network='udp', process='other')['decision']['resolved_ip'] == '192.0.2.2'
        assert predict(ip='192.0.2.2', network='udp', process='other')['decision']['rule_index'] == 5
        assert predict(host='blocked.test', policy='DIRECT')['decision']['direct']
        assert predict(host='other.test', explain=True)['decision']['rule_index'] == 3
        for bad in [{}, {'host': 'x', 'port': 0}, {'ip': '::1', 'host': 'x', 'port': 80},
                    {'host': 'https://example.test/?private', 'port': 80}, {'host': 'x', 'network': 'all', 'port': 80}]:
            assert request(port, 'POST', API, bad)[0] == 400
            assert subprocess.run([*cmd, json.dumps(bad)], capture_output=True).returncode == 2
        for _ in range(3):
            result = predict(ip='127.0.0.1', port=target, source='127.0.0.1:44000', inbound='SOCKS5')
            assert result['decision']['chain'] == ['rr', 'DIRECT']
        assert request(port, 'GET', '/rules')[2] == before
        assert not request(port, 'GET', '/connections')[2]['connections']
        assert request(port, 'PATCH', '/rules/disable', {'1': True})[0] == 204
        row = request(port, 'POST', API, {'host': 'blocked.test', 'port': 443, 'explain': True})[2]
        assert row['decision']['rule_index'] == 3 and row['decision']['blocked'], row
        assert any(e['stage'] == 'sub-rule' for e in row['explanation']['events'])
        with socket.socket() as peer:
            peer.bind(('127.0.0.1', target))
            peer.settimeout(3)
            peer.listen()
            with ctl['proxy_client'](mixed, target, 'socks5') as client:
                client.sendall(b'ping')
                conn, _ = peer.accept()
                with conn:
                    assert ctl['read_exact'](conn, 4) == b'ping'
                    assert request(port, 'GET', '/connections')[2]['connections'][0]['chains'] == ['DIRECT', 'rr']
    print('route prediction: CLI, authenticated Controller, fixed state and live relay agree')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', default='target/debug/mahoro')
    check(parser.parse_args().build)
