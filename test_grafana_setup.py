import json
import socket
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import grafana_setup as setup


class GrafanaSetupTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.home = Path(self.directory.name) / 'grafana'
        self.home.mkdir()
        self.units = self.home.parent / 'units'
        self.feed = self.home.parent / 'dashboard-feed.json'
        self.feed.write_text(json.dumps({'enabled': True, 'token': 'a' * 32, 'address': '127.0.0.1',
                                         'port': 8770, 'origin': ''}), encoding='utf-8')

    def test_provisioning_serves_all_ipv4_and_keeps_feed_credentials_out_of_dashboard(self):
        setup.provision(self.home, 'http://127.0.0.1:8770', 'a' * 32, 3000)
        config = (self.home / 'grafana.ini').read_text()
        self.assertIn('http_addr = 0.0.0.0', config)
        self.assertIn('enforce_domain = false', config)
        self.assertIn('[auth.anonymous]\nenabled = false', config)
        datasource, = json.loads((self.home / 'provisioning/datasources/sentry.yaml').read_text())['datasources']
        self.assertEqual(datasource['url'], 'http://127.0.0.1:8770')
        self.assertEqual(datasource['secureJsonData']['bearerToken'], '$SENTRY_FEED_TOKEN')
        dashboard = json.loads((self.home / 'dashboards/sentry-network-health.json').read_text())
        self.assertEqual(dashboard['uid'], 'sentry-network-health')
        self.assertNotIn('__inputs', dashboard)
        self.assertEqual(dashboard['templating']['list'][0]['datasource']['uid'], 'sentry-json')

    def test_install_reuses_data_credentials_and_port_across_attempts(self):
        binary = self.home / 'grafana-release'
        with patch.object(setup.platform, 'system', return_value='Linux'), \
                patch.object(setup.platform, 'machine', return_value='aarch64'), \
                patch.object(setup, 'HOME', self.home), patch.object(setup, 'emit'), \
                patch.object(setup, 'user_systemctl', return_value=SimpleNamespace(stdout='', returncode=0)) as systemd, \
                patch.object(setup, 'download_binary', return_value=binary), \
                patch.object(setup, 'read_json', side_effect=[{'rows': []}, {'database': 'ok'}] * 2):
            with socket.socket() as candidate:
                candidate.bind(('127.0.0.1', 0))
                port = candidate.getsockname()[1]
            first = setup.install(self.home, self.units, self.feed, port)
            second = setup.install(self.home, self.units, self.feed, port)
            self.assertEqual(first, second)
            self.assertEqual(setup.installed_port(), port)
            systemd.assert_any_call('enable', setup.UNIT)
            systemd.assert_any_call('restart', setup.UNIT)
        service = (self.units / setup.UNIT).read_text()
        self.assertIn('WantedBy=default.target', service)
        self.assertIn('first-sign-in.env', service)
        self.assertNotIn(first['password'], service)

    def test_preserves_initialized_account_after_bootstrap_secret_is_cleared(self):
        database = self.home / 'state/grafana.db'
        database.parent.mkdir()
        with closing(sqlite3.connect(database)) as conn, conn:
            conn.execute('CREATE TABLE "user" (id INTEGER, is_admin INTEGER)')
            conn.execute('INSERT INTO "user" VALUES (1, 1)')
        self.assertIsNone(setup.credentials(self.home))
        self.assertFalse(setup.initial_password(self.home).exists())

    def test_port_conflict_and_stopped_feed_fail_before_install(self):
        with socket.socket() as other:
            other.bind(('0.0.0.0', 0))
            other.listen()
            with patch.object(setup.platform, 'system', return_value='Linux'), \
                    patch.object(setup.platform, 'machine', return_value='aarch64'), \
                    patch.object(setup, 'user_systemctl', return_value=SimpleNamespace(stdout='', returncode=0)):
                with self.assertRaisesRegex(ValueError, 'port|Port'):
                    setup.install(self.home, self.units, self.feed, other.getsockname()[1])
        with patch.object(setup, 'read_json', side_effect=OSError('Connection refused')):
            with self.assertRaisesRegex(ValueError, 'Cannot read the Sentry dashboard feed'):
                setup.feed_settings(self.feed)
        self.assertFalse((self.home / 'grafana.ini').exists())
