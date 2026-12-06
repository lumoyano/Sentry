import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

import admin_console
import baselines
import config
import monitor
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
        self.opener = build_opener(ProxyHandler({}))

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
        code, page, headers = self.request('/admin/', auth=False)
        self.assertEqual(code, 200)
        self.assertIn(b'Sentry', page)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(self.request('/admin/api/workspace', auth=False)[0], 401)
        self.assertEqual(self.request('/admin/', headers={'Host': 'evil.invalid:8766'})[0], 403)
        action = {'profile': 'wlan0', 'action': 'baseline', 'minutes': 15}
        self.assertEqual(self.request('/admin/api/action', action, origin='http://evil.invalid')[0], 403)
        self.assertEqual(self.request('/admin/api/action', action)[0], 200)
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


if __name__ == '__main__':
    unittest.main()
