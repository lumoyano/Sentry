import json
import socket
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

import admin_console
from admin_client import Client
import baselines
import config
import monitor
import portable
import probes
import storage


class AdminConsoleTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inventory = self.root / 'hosts.toml'
        self.inventory.write_text('[[endpoints]]\nname="test_host"\nping="192.0.2.3"\nrole="host"\n', encoding='utf-8')
        self.wifi = self.root / 'wifi.toml'
        self.wired = self.root / 'home-ethernet.toml'
        for path, interface in [(self.wifi, 'wlan0'), (self.wired, 'eth0')]:
            path.write_text(f'database="{interface}.sqlite3"\ninterface="{interface}"\nendpoints_file="hosts.toml"\n',
                            encoding='utf-8')
            storage.initialize(config.load(path)['database'])
        self.console = admin_console.Console([self.wifi, self.wired], monitor.queue_speed)
        primary = config.load(self.wifi)
        secondary = config.load(self.wired)

        class Quiet(monitor.api_handler(primary, [secondary], self.console)):
            def log_message(self, *_):
                pass

        server = self.enterContext(monitor.ThreadingHTTPServer(('127.0.0.1', 0), Quiet))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        self.origin = f'http://127.0.0.1:{server.server_port}'
        self.port = server.server_port
        self.opener = build_opener(ProxyHandler({}))
        self.console.start_dashboard(Quiet)
        self.addCleanup(self.console.dashboard.close)

    def request(self, path, body=None, *, auth=True, origin=None, headers=None):
        request_headers = dict(headers or {})
        if auth:
            request_headers['Authorization'] = 'Bearer ' + self.console.token
        if body is not None:
            request_headers['Content-Type'] = 'application/json'
            request_headers['Origin'] = origin or self.origin
        request = Request(self.origin + path, data=json.dumps(body).encode() if body is not None else None,
                          headers=request_headers)
        try:
            response = self.opener.open(request, timeout=3)
        except HTTPError as exc:
            response = exc
        with response:
            payload = response.read()
            if response.headers.get_content_type() == 'application/json':
                payload = json.loads(payload)
            return response.code, payload, response.headers

    def test_console_requires_local_origin_and_token_for_actions(self):
        self.assertEqual(self.request('/admin/', auth=False)[0], 404)
        self.assertEqual(self.request('/admin/api/workspace', auth=False)[0], 401)
        self.assertEqual(self.request('/admin/', headers={'Host': 'evil.invalid:8766'})[0], 403)
        action = {'profile': 'wlan0', 'action': 'baseline', 'minutes': 15}
        self.assertEqual(self.request('/admin/api/action', action, origin='http://evil.invalid')[0], 403)
        client = Client(self.port, self.console.token)
        self.assertEqual(len(client.admin('workspace')['profiles']), 2)
        self.assertIn('queued', client.admin('action', action)['message'])
        self.assertIsNotNone(baselines.queued(config.load(self.wifi)))
        self.assertEqual(self.request('/v1/status', action)[0], 404)

    def test_inventory_edits_apply_to_both_profiles_with_revision_checks(self):
        code, doc, _ = self.request('/admin/api/document?id=inventory-1')
        self.assertEqual(code, 200)
        target = {**doc['values']['endpoints'][0], 'label': 'Server', 'incident_on_failure': False}
        mutation = {'document': doc['id'], 'revision': doc['revision'], 'operation': 'target',
                    'original_name': 'test_host', 'target': target}
        result, saved, _ = self.request('/admin/api/save', mutation)
        self.assertEqual(result, 200)
        self.assertEqual(saved['affected_profiles'], ['wlan0', 'eth0'])
        self.assertEqual(self.request('/admin/api/save', mutation)[0], 409)
        for profile in (self.wifi, self.wired):
            self.assertFalse(config.load(profile)['endpoints'][0]['incident_on_failure'])
        view = self.request('/v1/status?profile=eth0')[1]['monitored_hosts']['test_host']
        self.assertFalse(view['incident_on_failure'])
        self.assertEqual(view['label'], 'Server')

    def test_config_refuses_immutable_changes_and_cross_profile_invalid_edit(self):
        wifi = self.request('/admin/api/document?id=wlan0')[1]
        mutation = {'document': 'wlan0', 'revision': wifi['revision'], 'operation': 'text',
                    'text': wifi['text'].replace('wlan0.sqlite3', 'alternate.sqlite3')}
        self.assertEqual(self.request('/admin/api/save', mutation)[0], 400)
        self.assertEqual(self.wifi.read_text(), wifi['text'])
        status, inventory, _ = self.request('/admin/api/document?id=inventory-1')
        self.assertEqual(status, 200)
        self.assertEqual(self.request('/admin/api/save', {'document': 'inventory-1', 'revision': inventory['revision'],
                         'operation': 'remove-target', 'original_name': 'test_host'})[0], 400)
        self.assertEqual(self.inventory.read_text(), inventory['text'])

    def test_device_can_use_profile_ping_cadence_and_an_hourly_http_status(self):
        document = self.request('/admin/api/document?id=eth0')[1]
        target = {'name': 'vm', 'role': 'host', 'ping': '192.0.2.20',
                  'hourly_url': 'http://192.0.2.20:8080/health', 'hourly_expected_status': 204}
        save = {'document': 'eth0', 'revision': document['revision'], 'operation': 'target', 'target': target}
        other_host = {**target, 'hourly_url': 'http://192.0.2.21/health'}
        self.assertEqual(self.request('/admin/api/save', {**save, 'target': other_host})[0], 400)
        self.assertEqual(self.request('/admin/api/save', save)[0], 200)
        profiles = self.request('/admin/api/workspace')[1]['profiles']
        device = next(item for item in profiles[1]['targets'] if item['name'] == 'vm')
        self.assertEqual(device, {**target, 'interval_s': 30, 'document': 'eth0'})
        self.assertTrue(all(item['name'] != 'vm' for item in profiles[0]['targets']))

    def test_config_reset_keeps_history_and_access_and_supports_an_empty_profile(self):
        inventory_text = self.inventory.read_text()
        token_file = admin_console.token_path(self.wifi)
        token = token_file.read_text()
        document = self.request('/admin/api/document?id=wlan0')[1]
        settings = {'document': 'wlan0', 'revision': document['revision'], 'operation': 'settings',
                    'values': {'connection_name': 'Edited Wi-Fi', 'interval_s': 20, 'raw_retention_days': 30,
                               'speed': {'url': 'http://192.0.2.4/speed'}}}
        self.assertEqual(self.request('/admin/api/save', settings)[0], 200)
        database = self.console.profiles['wlan0']['database']
        with closing(storage.connect(database)) as db, db:
            storage.begin_diagnostic(db, 'hourly', '1', 60, False)

        reset = {'action': 'reset-configuration', 'confirm': True}
        self.assertEqual(self.request('/admin/api/action', reset, auth=False)[0], 401)
        self.assertEqual(self.request('/admin/api/action', reset, origin='http://evil.invalid')[0], 403)
        self.assertEqual(self.request('/admin/api/action', {**reset, 'confirm': 1})[0], 400)
        self.assertEqual(config.load(self.wifi)['interval_s'], 20)
        dashboard = self.console.dashboard.snapshot()

        status, response, _ = self.request('/admin/api/action', reset)
        self.assertEqual(status, 200)
        self.assertCountEqual(response['affected_profiles'], ('wlan0', 'eth0'))
        self.assertEqual(self.request('/admin/api/action', reset)[1]['affected_profiles'], [])
        self.assertEqual(self.request('/admin/api/workspace')[0], 200)
        self.assertEqual(self.request('/v1/diagnostics?profile=wlan0')[1]['diagnostics'][0]['kind'], 'hourly')
        self.assertEqual(config.load(self.wifi)['database'], database)
        self.assertEqual(config.load(self.wifi)['raw_retention_days'], 30)
        self.assertEqual(config.load(self.wifi)['connection_name'], 'wlan0')
        self.assertIsNone(config.load(self.wifi)['speed'])
        self.assertEqual(config.load(self.wired)['endpoints'], [])
        self.assertEqual(self.inventory.read_text(), inventory_text)
        self.assertEqual(token_file.read_text(), token)
        self.assertEqual(self.console.dashboard.snapshot(), dashboard)

        document = self.request('/admin/api/document?id=eth0')[1]
        add_target = {'document': 'eth0', 'revision': document['revision'], 'operation': 'target',
                      'target': {'name': 'new_host', 'role': 'host', 'ping': '192.0.2.5'}}
        self.assertEqual(self.request('/admin/api/save', add_target)[0], 200)
        self.assertEqual(config.load(self.wired)['endpoints'][0]['name'], 'new_host')

    def test_config_reset_rolls_back_if_a_profile_cannot_be_written(self):
        originals = {path: path.read_bytes() for path in (self.wifi, self.wired)}
        write = admin_console._atomic_write

        def fail_wired(path, content):
            if path == self.wired:
                raise OSError('Wired profile is unavailable')
            write(path, content)

        with patch('admin_console._atomic_write', side_effect=fail_wired):
            code, response, _ = self.request('/admin/api/action', {'action': 'reset-configuration', 'confirm': True})
        self.assertEqual(code, 400)
        self.assertIn('Wired profile is unavailable', response['error'])
        for path, original in originals.items():
            self.assertEqual(path.read_bytes(), original)
        self.assertTrue(self.console.profiles['wlan0']['endpoints'])

    def test_supervised_roles_restore_and_abort_unfinished_diagnostics(self):
        calls = []
        active_wifi = 'Home Wi-Fi'
        reject_hotspot = False

        def run(*args, timeout=65):
            nonlocal active_wifi
            calls.append(args)
            if args[:2] == ('nmcli', '-g'):
                return active_wifi
            if args[:5] == ('nmcli', '--wait', '15', 'connection', 'up'):
                if reject_hotspot:
                    raise ValueError('Hotspot unavailable')
                active_wifi = 'Sentry Management'
            if args[:5] == ('nmcli', '--wait', '15', 'connection', 'down'):
                active_wifi = 'Home Wi-Fi'
            return ''

        wifi_unit, wired_unit = 'sentry@wifi.service', 'sentry@home-ethernet.service'
        units = {'wlan0': wifi_unit, 'eth0': wired_unit}
        with patch.object(admin_console.Console, '_unit', side_effect=units.get), patch('interface_roles._run', run):
            def console():
                result = admin_console.Console([self.wifi, self.wired], monitor.queue_speed, manage_roles=True)
                self.addCleanup(result.close)
                return result

            managed = console()
            self.console.roles = managed.roles
            self.assertEqual(self.request('/admin/api/workspace')[1]['operating']['roles'],
                             {'eth0': 'sentry', 'wlan0': 'admin'})
            self.assertEqual(active_wifi, 'Sentry Management')
            self.assertIn(('systemctl', '--user', 'start', wired_unit), calls)
            invalid = {'action': 'roles', 'roles': {'eth0': 'portable', 'wlan0': 'sentry'}}
            self.assertEqual(self.request('/admin/api/action', invalid)[0], 400)
            self.assertFalse((self.root / 'interface-roles.json').exists())

            database = config.load(self.wired)['database']
            with closing(storage.connect(database)) as db, db:
                storage.begin_diagnostic(db, 'hourly', '1', 60, False)
            active = {'eth0': 'portable', 'wlan0': 'admin'}
            self.assertEqual(self.request('/admin/api/action', {'action': 'roles', 'roles': active})[0], 200)
            self.assertEqual(calls[-2], ('systemctl', '--user', 'stop', wired_unit, wifi_unit))
            self.assertEqual(self.request('/admin/api/action', {'profile': 'eth0', 'action': 'start'})[0], 400)
            with closing(storage.connect(database)) as db:
                self.assertEqual(storage.diagnostics(db, 1)[0]['kind'], 'hourly_aborted')
            self.assertEqual(console().roles.snapshot(), {'roles': active, 'error': None})
            both = {'eth0': 'sentry', 'wlan0': 'sentry'}
            self.assertEqual(self.request('/admin/api/action', {'action': 'roles', 'roles': both})[0], 200)
            self.assertEqual(active_wifi, 'Home Wi-Fi')
            self.assertEqual(calls[-1], ('systemctl', '--user', 'start', wired_unit, wifi_unit))
            reject_hotspot = True
            self.assertEqual(self.request('/admin/api/action', {'action': 'roles', 'roles': active})[0], 400)
            self.assertEqual(json.loads((self.root / 'interface-roles.json').read_text()), both)
            self.assertEqual(calls[-1], ('systemctl', '--user', 'start', wired_unit, wifi_unit))

    def test_portable_records_connection_partial_results_and_manual_script(self):
        link_up = threading.Event()
        probe_started, release_probe = threading.Event(), threading.Event()
        profile = self.console.profiles['eth0']
        profile['endpoints'].append({'name': 'other', 'ping': '192.0.2.4', 'role': 'host'})
        sessions = self.console.portable = portable.Sessions(self.root, lambda: self.console.profiles)

        def carrier(_interface):
            return probes.result('pass') if link_up.is_set() else probes.result('fail', 'carrier_down')

        def check(endpoint, *_args):
            if endpoint['name'] == 'other':
                probe_started.set()
                release_probe.wait(3)
            return probes.result('pass', latency_ms=1)

        def wait_for(condition):
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                if condition():
                    return
                time.sleep(.01)
            self.fail('Portable state did not arrive')

        def data():
            return self.request('/admin/api/portable')[1]

        facts = {'link': {'carrier': probes.result('pass'), 'addresses': ['192.0.2.2/24'],
                          'gateway_ipv4': '192.0.2.1', 'dns_servers': [], 'lldp': {'neighbors': []}}}
        script = {'state': 'complete', 'exit_status': 0, 'output': 'link facts', 'truncated': False}
        with (patch('portable.POLL_SECONDS', .015), patch('probes.carrier', carrier),
              patch('network_check.run', return_value=facts), patch('probes.check', side_effect=check) as probe,
              patch.object(sessions, '_script_available', return_value=True),
              patch('portable_script.run', return_value=script) as bash):
            try:
                sessions.select('eth0')
                self.assertEqual(self.request('/admin/api/portable', auth=False)[0], 401)
                link_up.set()
                # The session starts and persists before any admin read.
                wait_for(lambda: sessions.history()['sessions'] and not sessions.history()['running'])
                first = data()['sessions'][0]['id']
                probe.assert_not_called()
                bash.assert_not_called()
                action = {'action': 'portable-script', 'id': first}
                self.assertEqual(self.request('/admin/api/action', action, auth=False)[0], 401)
                self.assertEqual(self.request('/admin/api/action', action)[0], 200)
                wait_for(lambda: not sessions.history()['running'])
                self.assertEqual(self.request(f'/admin/api/portable/report?id={first}')[1]['script'], script)
                self.assertEqual(self.request('/admin/api/action', action)[0], 400)

                self.assertEqual(self.request('/admin/api/action', {'action': 'portable-run', 'include_targets': True})[0], 200)
                self.assertTrue(probe_started.wait(3))
                second = data()['current_id']
                self.assertIn('test_host', self.request(f'/admin/api/portable/report?id={second}')[1]['checks'])
                link_up.clear()
                wait_for(lambda: not sessions.history()['connected'])
                release_probe.set()
                wait_for(lambda: not sessions.history()['running'])
                partial = self.request(f'/admin/api/portable/report?id={second}')[1]
                self.assertEqual((partial['state'], partial['reason']), ('aborted', 'carrier_down'))
                link_up.set()
                wait_for(lambda: sessions.history()['current_id'] not in (None, second))
            finally:
                release_probe.set()
                sessions.select(None)
        reopened = portable.Sessions(self.root, lambda: self.console.profiles)
        self.assertEqual(reopened.report(first)['script']['output'], 'link facts')
        self.assertEqual(reopened.report(second)['state'], 'aborted')

    def test_dashboard_has_independent_read_only_permissions_and_exact_origin(self):
        client = Client(self.port, self.console.token)
        initial = client.admin('dashboard')
        self.assertFalse(initial['listening'])
        with socket.socket() as candidate:
            candidate.bind(('127.0.0.1', 0))
            port = candidate.getsockname()[1]
        origin = 'https://dashboard.example'
        payload = {'revision': initial['revision'], 'enabled': True, 'address': '127.0.0.1', 'port': port, 'origin': origin}
        current = client.admin('dashboard', payload)
        self.assertTrue(current['listening'])
        self.assertEqual(self.request('/admin/api/dashboard', payload)[0], 409)
        self.assertNotEqual(current['token'], self.console.token)

        def fetch(path, *, token=None, method='GET', custom=None):
            headers = dict(custom or {})
            if token:
                headers['Authorization'] = 'Bearer ' + token
            req = Request(f'http://127.0.0.1:{port}{path}', headers=headers, method=method)
            try:
                response = self.opener.open(req, timeout=3)
            except HTTPError as exc:
                response = exc
            with response:
                return response.status, response.headers, response.read()

        self.assertEqual(fetch('/v1/connections')[0], 401)
        self.assertEqual(fetch('/v1/dashboard/profiles')[0], 401)
        self.assertEqual(fetch('/v1/dashboard/profiles', token=current['token'])[0], 200)
        self.assertEqual(fetch('/v1/connections', token=self.console.token)[0], 401)
        self.assertEqual(fetch('/admin/api/workspace', token=current['token'])[0], 404)
        self.assertEqual(fetch('/v1/connections', token=current['token'], method='POST')[0], 405)
        self.assertEqual(fetch('/v1/connections', token=current['token'], custom={'Origin': 'https://other.example'})[0], 403)
        valid = fetch('/v1/connections', token=current['token'], custom={'Origin': origin})
        self.assertEqual(valid[0], 200)
        self.assertEqual(valid[1]['Access-Control-Allow-Origin'], origin)
        self.assertEqual(len(json.loads(valid[2])['profiles']), 2)
        preflight = fetch('/v1/summary', method='OPTIONS', custom={'Origin': origin,
                          'Access-Control-Request-Method': 'GET', 'Access-Control-Request-Headers': 'authorization'})
        self.assertEqual(preflight[0], 204)
        self.assertEqual(preflight[1]['Access-Control-Allow-Origin'], origin)
        rotated = client.admin('dashboard', {**payload, 'revision': current['revision'], 'rotate_token': True})
        self.assertEqual(fetch('/v1/connections', token=current['token'])[0], 401)
        self.assertEqual(fetch('/v1/connections', token=rotated['token'])[0], 200)
        self.assertEqual(json.loads((self.root / 'dashboard-feed.json').read_text())['token'], rotated['token'])
        previous = self.console.dashboard
        previous.close()
        self.console.start_dashboard(previous.api_handler)
        self.addCleanup(self.console.dashboard.close)
        self.assertEqual(client.admin('dashboard'), rotated)
        self.assertEqual(fetch('/v1/connections', token=rotated['token'])[0], 200)

    def test_dashboard_ranges_preserve_gaps_and_page_tied_events(self):
        start = int(time.time() // 30) * 30 - 7200
        end = start + 180 * 30
        incident_at = start + 30
        database = self.console.profiles['eth0']['database']
        with closing(storage.connect(database)) as db, db:
            for index in range(181):
                if index == 10:
                    continue
                reading = probes.result('fail', 'timeout') if index == 5 else probes.result('pass', latency_ms=9)
                db.execute('INSERT INTO samples(observed_at,payload) VALUES(?,?)',
                           (start + index * 30, json.dumps({'checks': {'test_host': reading}, 'flag': False})))
            storage.track(db, 'unreachable', 'test_host', incident_at - 35, probes.result('fail', 'timeout'), 1, 1)
            storage.track(db, 'unreachable', 'test_host', incident_at, probes.result('pass', latency_ms=9), 1, 1)
            for kind in ('hourly', 'manual'):
                diagnostic = storage.begin_diagnostic(db, kind, '1', incident_at, False)
                storage.finish_diagnostic(db, diagnostic, incident_at + 1, {'speed': None}, 2)
            db.execute('INSERT INTO collection_gaps VALUES(?,?,?)', (incident_at, incident_at + 30, 'missed_samples'))

        scope = {'profile': 'eth0', 'from': start * 1000, 'to': end * 1000, 'target': 'test_host'}

        def read(view, **override):
            status, payload, _ = self.request('/v1/dashboard/' + view + '?' + urlencode({**scope, **override}))
            self.assertEqual(status, 200, payload)
            return payload

        metrics = read('metrics')['rows']
        self.assertEqual(len(metrics), 180)
        self.assertEqual((metrics[5]['failed'], metrics[5]['latency_ms']), (1, None))
        self.assertEqual((metrics[10]['failed'], metrics[10]['latency_ms']), (None, None))
        self.assertEqual(metrics[-1]['time'], storage.utc(end - 30))
        first = read('events', limit=2)
        second = read('events', limit=2, before=first['next_before'])
        self.assertEqual([event['kind'] for event in first['rows'] + second['rows']], ['missed_samples', 'manual', 'hourly'])
        self.assertIsNone(second['next_before'])
        incident = read('incidents')['rows'][0]
        self.assertEqual((incident['state'], incident['started']), ('closed', storage.utc(incident_at - 35)))
        trend = read('incident-trend')['rows']
        self.assertEqual(sum(row['opened'] for row in trend), 0)
        self.assertEqual(sum(row['recovered'] for row in trend), 1)
        self.assertEqual(read('targets')['rows'][0]['destination'], '192.0.2.3')
        self.assertEqual(self.request('/v1/dashboard/metrics?from=0&to=999999999999')[0], 400)

        dashboard = json.loads(Path('dashboards/sentry-network-health.json').read_text(encoding='utf-8'))
        panels = dashboard['panels'] + [child for panel in dashboard['panels'] for child in panel.get('panels', [])]
        queries = [query for panel in panels for query in panel.get('targets', [])]
        queries += [entry['query']['infinityQuery'] for entry in dashboard['templating']['list']]
        for query in queries:
            url = (query['url'].replace('${profile:percentencode}', 'eth0').replace('${target:percentencode}', 'test_host')
                   .replace('${__timeFrom}', str(start * 1000)).replace('${__timeTo}', str(end * 1000)))
            code, payload, _ = self.request(url)
            self.assertEqual(code, 200, url)
            for row in payload[query['root_selector']]:
                self.assertTrue({column['selector'] for column in query['columns']} <= row.keys(), url)

    def test_busy_dashboard_address_keeps_previous_listener_and_config(self):
        client = Client(self.port, self.console.token)
        with socket.socket() as candidate:
            candidate.bind(('127.0.0.1', 0))
            port = candidate.getsockname()[1]
        initial = client.admin('dashboard')
        data = {'revision': initial['revision'], 'enabled': True, 'address': '127.0.0.1', 'port': port, 'origin': ''}
        active = client.admin('dashboard', data)
        result = self.request('/admin/api/dashboard', {**data, 'revision': active['revision'], 'port': self.port})
        self.assertEqual(result[0], 400)
        self.assertEqual(client.admin('dashboard'), active)
        with self.opener.open(Request(active['url'] + 'connections', headers={'Authorization': 'Bearer ' + active['token']})) as response:
            self.assertEqual(response.status, 200)
        self.assertFalse(client.admin('dashboard', {**data, 'revision': active['revision'], 'enabled': False})['listening'])


if __name__ == '__main__':
    unittest.main()
