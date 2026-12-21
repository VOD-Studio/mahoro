#!/usr/bin/env python3
"""Pin detail eligibility at admission across daemon controller replacements."""
import argparse
from contextlib import ExitStack, closing
import http.client
import json
from pathlib import Path
import runpy
import ssl
import tempfile

work = runpy.run_path(str(Path(__file__).with_name('connection-workload.py')))
service = runpy.run_path(str(Path(__file__).with_name('controller-sighup-parity.py')))
request = work['request']


def single_transport(binary, tls):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        load = work['Workload'](stack, home / 'config.yaml', True)
        config = json.loads(load.path.read_text())
        auth = None
        if tls:
            port, = work['free_ports'](1)
            cert, key = stack.enter_context(service['restart']['loopback_certificate']())
            (home / 'cert.pem').write_bytes(cert.read_bytes())
            (home / 'key.pem').write_bytes(key.read_bytes())
            config['external-controller-tls'] = f"{work['IP']}:{port}"
            config['tls'] = {'certificate': 'cert.pem', 'private-key': 'key.pem'}
            config['secret'] = work['controller']['SECRET']
            auth = work['controller']['BEARER']
            context = ssl.create_default_context(cafile=cert)

            def connect():
                return http.client.HTTPSConnection(work['IP'], port, timeout=2, context=context)
        else:
            config['external-controller-unix'] = 'ctl.sock'

            def connect():
                return service['restart']['LocalConnection'](home / 'ctl.sock')

        load.path.write_text(json.dumps(config))
        stack.enter_context(service['daemon'](binary, home, ['-f', load.path]))
        service['await_result'](lambda: service['check_mode'](connect(), 'rule', auth))
        keys = {load.open('tcp'), load.open('udp')}
        with closing(connect()) as connection:
            code, _, data = service['request'](connection, '/connections', token=auth)
        assert code == 200
        for entry in json.loads(data)['connections']:
            meta = entry['metadata']
            keys.remove((meta['network'], int(meta['sourcePort'])))
            assert entry['chains'] == ['DIRECT', 'Bench'] and entry['rule'] == 'IPCIDR'
            with closing(connect()) as connection:
                path = '/connections/' + entry['id']
                assert service['request'](connection, path, token=auth, method='DELETE')[0] == 204
        assert not keys


def check(binary):
    with ExitStack() as stack:
        home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        load = work['Workload'](stack, home / 'config.yaml', True)
        process, _ = stack.enter_context(service['daemon'](binary, home, ['-f', load.path]))
        load.verify_sockets(process, wait=True)

        def switch(active):
            load.ctl = work['free_ports'](1)[0] if active else None
            load.reload(process)
            if active:
                service['await_result'](lambda: request(load.ctl, 'GET', '/connections')[0] == 200)
            for flow in load.flows.values():
                load.exchange(flow)

        def visible(keys):
            load.snapshot(details=False)
            code, _, snapshot = request(load.ctl, 'GET', '/connections')
            assert code == 200
            remaining = set(keys)
            for item in snapshot['connections'] or []:
                meta = item['metadata']
                key = meta['network'], int(meta['sourcePort'])
                remaining.remove(key)
                flow = load.flows[key]
                assert flow.identifier in (None, item['id'])
                flow.identifier = item['id']
                assert item['chains'] == ['DIRECT', 'Bench']
                assert item['rule'] == 'IPCIDR' and item['rulePayload'] == '127.0.0.0/8'
                assert item['upload'] == flow.exchanges * work['UPLOAD']
                assert item['download'] == flow.exchanges * work['DOWNLOAD']
            assert not remaining, remaining

        def pair():
            return [load.open(protocol) for protocol in ('tcp', 'udp')]

        pair()
        switch(True)
        visible([])
        detailed = pair()
        visible(detailed)
        with work['controller']['websocket'](load.ctl, '/connections', work['controller']['BEARER']) as receive:
            assert {item['id'] for item in receive()['connections']} == {load.flows[k].identifier for k in detailed}
        # A rejected candidate must not disable the working router. A successful
        # PUT also retains that router, even if its payload omits the address.
        assert request(load.ctl, 'PUT', '/configs?force=true', {'payload': 'rules: [bad]'})[0] == 400
        detailed.extend(pair())
        visible(detailed)
        candidate = json.loads(load.path.read_text())
        del candidate['external-controller']
        assert request(load.ctl, 'PUT', '/configs?force=true', {'payload': json.dumps(candidate)})[0] == 204
        detailed.extend(pair())
        visible(detailed)
        switch(False)
        pair()
        switch(True)
        visible(detailed)
        for key in detailed[:2]:
            flow = load.flows.pop(key)
            assert request(load.ctl, 'DELETE', '/connections/' + flow.identifier)[0] == 204
            flow.close()
        load.verify_sockets(process, wait=True)
        visible(detailed[2:])
        assert request(load.ctl, 'DELETE', '/connections')[0] == 204
        load.close()
        load.verify_sockets(process, wait=True)
        load.snapshot()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path, required=True)
    binary = parser.parse_args().build.resolve()
    single_transport(binary, tls=False)
    single_transport(binary, tls=True)
    check(binary)
    print('Controller attachment: paired TCP/UDP admissions, PUT rollback, rebind, exact totals and drain passed')
