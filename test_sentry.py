import http.server
import ipaddress
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, ExitStack
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

import bench_host
import baselines
import config
import insights
import monitor
import probes
import resolver
import storage
import telemetry
import target_details
import struct


class IncidentsTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'history.sqlite3'
        storage.initialize(self.path)

    def sample(self, db, at, result, missed=0):
        storage.add_sample(db, at, {'checks': {'service_1': probes.result(result)},
                                    'flag': result == 'fail', 'missed_rounds': missed}, 2, 2)

    def test_gateway_incident_exposes_historical_opening_and_recovery_routes(self):
        routed = {'interface': 'eth0', 'source_ipv4': '192.0.2.15', 'next_hop': '192.0.2.1',
                  'destination_ipv4': '198.51.100.1', 'kind': 'routed'}
        direct = {'interface': 'eth0', 'source_ipv4': '198.51.100.15', 'next_hop': None,
                  'destination_ipv4': '198.51.100.1', 'kind': 'on_link'}
        with closing(storage.connect(self.path)) as db, db:
            # Older recordings have a route inside the reading and no separate destination field.
            storage.track(db, 'unreachable', 'home_gateway', 10, probes.result('fail', 'no_reply', route=routed), 1, 1)
            storage.track(db, 'unreachable', 'home_gateway', 15, probes.result('pass', route=direct), 1, 1)
            incident = storage.incidents(db, 1)[0]
        self.assertEqual(incident['opening_path']['route'], routed)
        self.assertEqual(incident['recovery_path']['route'], direct)
        self.assertEqual(target_details.destination_text(incident['opening_path']), '198.51.100.1')
        report = storage._report(incident)
        self.assertIn('192.0.2.15 → 192.0.2.1 → 198.51.100.1', report)
        self.assertIn('198.51.100.15 → 198.51.100.1 (on-link)', report)

    def test_missing_opening_route_is_not_replaced_with_recovery(self):
        with closing(storage.connect(self.path)) as db, db:
            storage.track(db, 'unreachable', 'home_gateway', 10,
                          probes.result('fail', 'no_reply', destination='192.0.2.1'), 1, 1)
            recovered = {'interface': 'eth0', 'destination_ipv4': '192.0.2.1', 'kind': 'on_link'}
            storage.track(db, 'unreachable', 'home_gateway', 15, probes.result('pass', route=recovered), 1, 1)
            incident = storage.incidents(db, 1)[0]
        self.assertEqual(incident['opening_path']['destination'], '192.0.2.1')
        self.assertIsNone(incident['opening_path']['route'])
        self.assertEqual(incident['recovery_path']['route'], recovered)

    def test_failure_and_recovery_reset_candidate_on_gap_and_keep_open_id_on_restart(self):
        with closing(storage.connect(self.path)) as db, db:
            self.sample(db, 10, 'fail')
            self.sample(db, 25, 'fail', missed=2)
            self.assertEqual(storage.incidents(db, 10), [])
            self.sample(db, 30, 'fail')
            incident = storage.incidents(db, 10)[0]
            self.assertEqual(incident['started_at'], storage.utc(25))
            self.sample(db, 35, 'pass')
        storage.initialize(self.path)
        with closing(storage.connect(self.path)) as db, db:
            self.sample(db, 45, 'pass')
            self.assertEqual(storage.incidents(db, 10)[0]['status'], 'open')
            self.sample(db, 50, 'pass')
            exact = storage.incidents(db, 10)[0]
            self.assertEqual((exact['id'], exact['ended_at'], exact['coverage']),
                             (incident['id'], storage.utc(45), 'incomplete'))
            self.assertEqual(exact['observed_window_s'], 20)
            storage.prune(db, 60)
            self.assertEqual(storage.samples(db, 10), [])
            self.assertIn('Recovery, confirmed', db.execute('SELECT report FROM incidents').fetchone()[0])

    def test_duration_bounds_use_the_observations_around_each_transition(self):
        with closing(storage.connect(self.path)) as db, db:
            for at, outcome in [(0, 'pass'), (5, 'fail'), (10, 'fail'), (15, 'fail'), (20, 'pass'), (25, 'pass')]:
                self.sample(db, at, outcome)
            incident = storage.incidents(db, 1)[0]
            report = db.execute('SELECT report FROM incidents').fetchone()[0]
        self.assertEqual(incident['observed_window_s'], 15)
        self.assertEqual(incident['duration_bounds'], {'min_s': 10, 'max_s': 20})
        self.assertIn('Outage duration between adjacent checks: 10.0–20.0 s', report)

    def test_incident_report_lists_gap_and_does_not_call_it_outage_duration(self):
        with closing(storage.connect(self.path)) as db, db:
            for at, outcome in [(0, 'pass'), (5, 'fail'), (10, 'fail')]:
                self.sample(db, at, outcome)
        storage.initialize(self.path)
        with closing(storage.connect(self.path)) as db, db:
            for at, outcome in [(3600, 'pass'), (3605, 'pass')]:
                storage.add_sample(db, at, {'checks': {'service_1': probes.result(outcome)},
                                           'missed_rounds': 0}, 2, 2, starting=at == 3600)
            incident = storage.incidents(db, 1)[0]
            self.assertEqual(storage.gaps(db, 1)[0]['reason'], 'collector_restart')
        self.assertIsNone(incident['duration_bounds'])
        self.assertEqual(incident['collection_gaps'][0]['between_samples_s'], 3590)
        report = storage._report(incident)
        self.assertIn('Outage duration is unknown', report)
        self.assertNotIn('Sampled window:', report)

    def test_slow_target_retains_its_own_timestamp_between_polls(self):
        endpoints = [{'name': 'app', 'role': 'service', 'interval_s': 30}]
        with closing(storage.connect(self.path)) as db, db:
            storage.add_sample(db, 10, {'checks': {'app': probes.result('pass')}, 'flag': False, 'missed_rounds': 0}, 2, 2)
            storage.add_sample(db, 15, {'checks': {}, 'flag': False, 'missed_rounds': 0}, 2, 2)
            state = storage.status(db, 16, 15, endpoints)
            self.assertEqual(state['monitored_services']['app']['observed_at'], storage.utc(10))
            self.assertFalse(state['monitored_services']['app']['stale'])

    def test_status_only_host_is_visible_offline_without_an_incident_or_global_flag(self):
        endpoints = [{'name': 'notebook', 'role': 'host', 'label': 'Personal notebook', 'incident_on_failure': False},
                     {'name': 'server', 'role': 'host'}]
        with closing(storage.connect(self.path)) as db, db:
            for second in (5, 10):
                checks = {'notebook': probes.result('fail', 'no_reply', incident_on_failure=False),
                          'server': probes.result('pass')}
                storage.add_sample(db, second, {'checks': checks, 'missed_rounds': 0}, 2, 2)
            status = storage.status(db, 11, 15, endpoints)
            self.assertEqual(status['status'], 'normal')
            self.assertFalse(status['latest']['flag'])
            self.assertEqual(status['monitored_hosts']['notebook']['label'], 'Personal notebook')
            self.assertEqual(status['monitored_hosts']['notebook']['result'], 'fail')
            self.assertFalse(status['monitored_hosts']['notebook']['incident_on_failure'])
            self.assertEqual(storage.incidents(db, 5), [])
            for second in (15, 20):
                checks['server'] = probes.result('fail', 'no_reply')
                storage.add_sample(db, second, {'checks': checks, 'missed_rounds': 0}, 2, 2)
            self.assertEqual([item['target'] for item in storage.incidents(db, 5)], ['server'])

    def test_same_host_can_be_reachable_through_one_profile_when_the_other_is_blocked(self):
        other = self.path.with_name('other.sqlite3')
        storage.initialize(other)
        endpoint = {'name': 'server', 'role': 'host', 'ping': '192.0.2.248'}
        profiles = {'wlan0': {'database': self.path, 'interface': 'wlan0', 'endpoints': [endpoint],
                             'configuration_id': 'wifi', 'interval_s': 5, 'speed': None},
                    'eth0': {'database': other, 'interface': 'eth0', 'endpoints': [endpoint],
                             'configuration_id': 'wired', 'interval_s': 5, 'speed': None}}
        for key, state, reason in (('wlan0', 'pass', None), ('eth0', 'skipped', 'upstream_path_unverified')):
            profile = profiles[key]
            with closing(storage.connect(profile['database'])) as db, db:
                storage.add_sample(db, 10, {'checks': {'server': probes.result(state, reason)},
                                            'configuration_id': profile['configuration_id'], 'missed_rounds': 0}, 2, 2)
        group = monitor.paths_overview(profiles, 11)['targets'][0]
        self.assertEqual(group['state'], 'reachable_degraded')
        self.assertEqual(group['paths']['wlan0']['result'], 'pass')
        self.assertEqual(group['paths']['eth0']['reason'], 'upstream_path_unverified')

    def test_switching_to_status_only_closes_an_open_incident_without_claiming_recovery(self):
        with closing(storage.connect(self.path)) as db, db:
            self.sample(db, 10, 'fail')
            self.sample(db, 15, 'fail')
        storage.initialize(self.path, ('service_1',))
        with closing(storage.connect(self.path)) as db:
            incident = storage.incidents(db, 1)[0]
            report = db.execute('SELECT report FROM incidents').fetchone()[0]
        self.assertEqual(incident['status'], 'closed')
        self.assertEqual(incident['closure_reason'], 'incident_policy_disabled')
        self.assertIsNone(incident['recovery'])
        self.assertIsNone(incident['observed_window_s'])
        self.assertIn('Recovery time is unknown', report)

    def test_speed_needs_repeated_measurements_and_follows_up_when_latency_recovers(self):
        with closing(storage.connect(self.path)) as db, db:
            for at, reading in [(100, 'fail'), (160, 'fail'), (220, 'pass'), (280, 'pass')]:
                diag = storage.begin_diagnostic(db, 'triggered', str(at), at, True)
                storage.finish_diagnostic(db, diag, at + 1, {'speed': probes.result(reading, mbps=2)}, 2)
                self.assertEqual(storage.monitoring_speed(db), at < 280)
            incident = storage.incidents(db, 10)[0]
            self.assertEqual((incident['kind'], incident['status'], incident['coverage']),
                             ('slow_speed', 'closed', 'periodic'))

    def test_persisted_budget_counts_all_transfer_types_and_expires(self):
        settings = {'speed': {'cooldown_s': 60, 'max_tests_per_day': 2}}
        now = 100000
        with closing(storage.connect(self.path)) as db, db:
            storage.begin_diagnostic(db, 'baseline', 'first', now - 86399, True)
            storage.begin_diagnostic(db, 'hourly', 'second', now - 100, True)
            storage.begin_diagnostic(db, 'hourly', 'no-transfer', now - 10, False)
        with closing(storage.connect(self.path)) as db:
            last = storage.last_speed(db)
            self.assertEqual(monitor.speed_block_reason(settings, db, now, last), 'speed_budget_exhausted')
            self.assertIsNone(monitor.speed_block_reason(settings, db, now + 1, last))
            self.assertEqual(monitor.speed_block_reason(settings, db, now - 80, last), 'speed_cooldown')

    def test_summary_and_comparison_use_matching_observations_and_usable_baseline(self):
        settings = {'interface': None, 'endpoints': [{'name': 'web'}], 'configuration_id': 'bench-a',
                    'interval_s': 5, 'speed': {'bytes': 65536, 'timeout_s': 8}}
        now = 2000
        with closing(storage.connect(self.path)) as db, db:
            for offset in range(1, 21):
                storage.add_sample(db, now - offset, {'checks': {'web': probes.result('pass', latency_ms=offset)},
                                                     'missed_rounds': 0, 'configuration_id': 'bench-a'}, 2, 2)
            for offset, state, missed, bench in [(21, 'fail', 0, 'bench-a'), (22, 'skipped', 1, 'bench-a'),
                                                  (23, 'unavailable', 0, 'bench-a'), (24, 'fail', 0, 'bench-b'),
                                                  (301, 'fail', 0, 'bench-a')]:
                storage.add_sample(db, now - offset, {'checks': {'web': probes.result(state)},
                                                     'missed_rounds': missed, 'configuration_id': bench}, 2, 2)

            def diagnostic(kind, slot, at, usable, bench, mbps):
                identifier = storage.begin_diagnostic(db, kind, slot, at, True)
                storage.finish_diagnostic(db, identifier, at + 1, {
                    'speed': probes.result('pass', complete=True, bytes=65536, mbps=mbps),
                    'valid_baseline': usable, 'configuration_id': bench,
                    'summary': {'web': {'median_latency_ms': 7}},
                }, 2)
                return identifier

            expected = diagnostic('baseline', 'usable', now - 100, True, 'bench-a', 20)
            diagnostic('baseline', 'unusable', now - 90, False, 'bench-a', 30)
            diagnostic('baseline', 'other-bench', now - 80, True, 'bench-b', 40)
            diagnostic('triggered', 'speed', now - 50, False, 'bench-a', 15)
            diagnostic('triggered', 'other-speed', now - 40, False, 'bench-b', 50)
            summary = insights.recent_summary(db, now, settings)
            comparison = insights.baseline_comparison(db, now, settings)
        self.assertEqual((summary['rounds'], summary['missed_rounds']), (23, 1))
        self.assertEqual(summary['targets']['web'], {'attempted': 21, 'passed': 20, 'failed': 1,
                         'skipped': 1, 'unavailable': 1, 'latency_count': 20,
                         'median_latency_ms': 10.5, 'p95_latency_ms': 19})
        self.assertEqual(comparison['baseline']['id'], expected)
        self.assertEqual(comparison['targets']['web']['delta_ms'], 3.5)
        self.assertEqual(comparison['speed']['delta_mbps'], -5)


class ScheduleTest(unittest.TestCase):
    def test_hourly_throughput_runs_with_latency_triggers_off(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'wifi.toml'
            path.write_text('interface="wlan0"\nendpoints=[]\nhourly_speed=true\n[speed]\n')
            settings = config.load(path)
            self.assertEqual(settings['speed']['provider'], 'cloudflare')
            self.assertEqual(settings['speed']['max_tests_per_day'], 30)
            self.assertFalse(settings['speed']['automatic'])
            storage.initialize(settings['database'])
            with closing(storage.connect(settings['database'])) as db, db:
                at = datetime(2026, 12, 6, 2).timestamp()
                slot, _, end = monitor.hourly_window(settings, at)
                self.assertEqual([item[0] for item in monitor.scheduled_diagnostics(db, settings, at)], ['hourly'])
                storage.begin_diagnostic(db, 'hourly', slot, at, False)
                candidates = monitor.scheduled_diagnostics(db, settings, at + 300)
                self.assertEqual([item[0] for item in candidates], ['hourly_speed'])
                self.assertEqual(candidates[0][-1], end)
                storage.begin_diagnostic(db, 'hourly_speed', slot, at + 300, True)
                self.assertIsNone(storage.begin_diagnostic(db, 'hourly_speed', slot, at + 330, True))
            storage.initialize(settings['database'])
            with closing(storage.connect(settings['database'])) as db:
                stored = storage.diagnostics(db, 1, speed_only=True)[0]
                self.assertEqual(stored['measurements']['speed_skip_reason'], 'collector_interrupted')
                self.assertIsNone(monitor.profile_status(db, at + 330, settings)['latest_speed'])
                with db:
                    storage.begin_diagnostic(db, 'hourly', str(int(slot) + 1), at + 3600, False)
                    storage.abort_diagnostics(db)
                self.assertNotIn('hourly', [item[0] for item in monitor.scheduled_diagnostics(db, settings, at + 3630)])

    def test_target_selection_is_local_and_disabled_incidents_have_no_recovery(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'inventory.toml').write_text('[[endpoints]]\nname="app"\nrole="host"\nping="192.0.2.1"\n')
            profiles = {}
            for name in ('eth0', 'wlan0'):
                path = root / (name + '.toml')
                policy = 'excluded_targets=["app"]\nregular_checks=false\n' if name == 'eth0' else ''
                path.write_text(f'interface="{name}"\nendpoints_file="inventory.toml"\n{policy}')
                profiles[name] = config.load(path)
            self.assertEqual(profiles['eth0']['collection_targets'], [])
            self.assertEqual(profiles['wlan0']['collection_targets'], profiles['wlan0']['endpoints'])
            path = profiles['eth0']['database']
            storage.initialize(path)
            with closing(storage.connect(path)) as db, db:
                for at in (100, 130):
                    storage.track(db, 'unreachable', 'app', at, probes.result('fail', 'ping_timeout'), 2, 2)
            storage.initialize(path, active_targets={'ethernet'}, disabled_targets={'app'})
            with closing(storage.connect(path)) as db:
                incident = storage.incidents(db, 1)[0]
                self.assertEqual(incident['closure_reason'], 'check_disabled')
                self.assertIsNone(incident['recovery'])
                status = monitor.profile_status(db, 131, profiles['eth0'])
                self.assertEqual(status['monitored_hosts']['app']['reason'], 'check_disabled')

    def test_two_interfaces_stagger_and_daily_speed_can_run_without_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'profile.toml'
            path.write_text('interface="eth0"\nendpoints=[]\nbaseline_capture=false\nbaseline_speed=true\n[speed]\n')
            settings = config.load(path)
            at = datetime(2026, 12, 6, 3, 0, 5).timestamp()
            wifi = {**settings, 'connection_medium': 'wifi'}
            self.assertEqual(monitor.hourly_window(wifi, at)[1], at - 5)
            self.assertEqual(monitor.next_hourly_start(settings, at), at + 1795)
            self.assertEqual(monitor.hourly_window({**settings, 'hourly_interval_s': 600}, at + 300)[1], at + 295)
            storage.initialize(settings['database'])
            with closing(storage.connect(settings['database'])) as db, db:
                self.assertEqual([item[0] for item in monitor.scheduled_diagnostics(db, settings, at)], ['daily_speed'])
                self.assertEqual([item[0] for item in monitor.scheduled_diagnostics(db, settings, at + 1800)], ['hourly'])
                self.assertEqual(monitor.scheduled_diagnostics(db, settings, at + 2400), [])

    def test_cloudflare_needs_interface_dns_and_wan_route(self):
        settings = {'speed': {'provider': 'cloudflare'}, 'interface': 'eth0', 'dns_server': None}
        routes = Mock()
        with patch('monitor.probes.carrier', return_value={'result': 'pass'}):
            routes.gateway.return_value = None
            self.assertEqual(monitor.speed_path_reason(settings, routes), 'routed_path_required')
            routes.gateway.return_value = '192.0.2.1'
            with patch('monitor.network_check._network_manager', return_value=([], {})):
                self.assertEqual(monitor.speed_path_reason(settings, routes), 'dns_not_configured')
            routes.lookup.return_value = None
            self.assertEqual(monitor.speed_path_reason({**settings, 'dns_server': '192.0.2.2'}, routes),
                             'dns_no_interface_route')
            routes.lookup.return_value = {'interface': 'eth0'}
            self.assertIsNone(monitor.speed_path_reason({**settings, 'dns_server': '192.0.2.2'}, routes))

    def test_budget_can_cover_hourly_and_daily_baseline_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'wifi.toml'
            path.write_text('interface="wlan0"\nhourly_speed=true\nbaseline_speed=true\n'
                            '[[endpoints]]\nname="gateway"\nrole="gateway"\n'
                            'ping="192.0.2.1"\n[speed]\nurl="http://192.0.2.1/speed.bin"\n'
                            'automatic=false\nmax_tests_per_day=30\n')
            settings = config.load(path)
        self.assertEqual(settings['speed']['max_tests_per_day'], 30)
        self.assertTrue(settings['hourly_speed'] and settings['baseline_speed'])

    def test_destination_survives_an_unavailable_route_and_omits_query(self):
        routes = telemetry.RouteInspector('eth0')
        with patch.object(routes, 'lookup', return_value=None):
            result = probes.check({'url': 'https://192.0.2.1/health?secret=sample'}, 'eth0', 1, routes=routes)
        self.assertEqual(result['reason'], 'no_interface_route')
        self.assertEqual(result['destination'], 'https://192.0.2.1/health')
        self.assertEqual(result['destination_ipv4'], '192.0.2.1')

    def test_explicit_inventory_loads_every_host_and_supports_a_dynamic_gateway(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'hosts.toml').write_text('[[endpoints]]\nname="server"\nrole="host"\nping="192.0.2.20"\n')
            path = root / 'profile.toml'
            path.write_text('interface="eth0"\nendpoints_file="hosts.toml"\n'
                            'allowed_ipv4_subnets=["192.0.2.0/24","198.51.100.0/24"]\nroute_anchor="upstream"\n'
                            'endpoint_intervals={server=30}\n'
                            '[[endpoints]]\nname="gateway"\nrole="gateway"\nping="@gateway"\n'
                            '[[endpoints]]\nname="upstream"\nrole="gateway"\nping="192.0.2.1"\n')
            settings = config.load(path)
            self.assertEqual([item['name'] for item in settings['endpoints']], ['gateway', 'upstream', 'server'])
            self.assertEqual(settings['endpoints'][2]['interval_s'], 30)
            self.assertTrue(telemetry.in_configured_subnet(settings, ['198.51.100.17']))
            self.assertFalse(telemetry.in_configured_subnet(settings, ['203.0.113.131']))

    def test_routed_targets_wait_for_upstream_while_the_local_gateway_is_tested(self):
        routes = telemetry.RouteInspector('eth0')
        endpoints = [{'name': 'server', 'ping': '192.0.2.20'}, {'name': 'local', 'ping': '@gateway'},
                     {'name': 'upstream', 'ping': '192.0.2.1'}]
        settings = {'interface': 'eth0', 'route_anchor': 'upstream', 'interval_s': 5,
                    'probe_timeout_s': 1, 'endpoints': endpoints}
        def ip_rows(*args):
            if args[1] == 'show':
                return [{'gateway': '198.51.100.1', 'metric': 100}]
            row = {'dev': 'eth0', 'prefsrc': '198.51.100.21'}
            if args[2].startswith('192.0.2.'):
                row['gateway'] = '198.51.100.1'
            return [row]
        with patch('telemetry._ip_json', side_effect=ip_rows) as kernel, \
                patch('probes.carrier', return_value=probes.result('pass')), patch('probes._ping') as ping:
            ping.side_effect = lambda ip, *_: probes.result('fail' if ip == '192.0.2.1' else 'pass')
            blocked = monitor.round_checks(settings, None, routes=routes)
            self.assertEqual([call.args[0] for call in ping.call_args_list], ['192.0.2.1', '198.51.100.1'])
            self.assertEqual(blocked['server']['reason'], 'upstream_path_unverified')
            self.assertEqual(blocked['local']['route']['kind'], 'on_link')
            lookups = kernel.call_count
            ping.side_effect = lambda *_: probes.result('pass')
            recovered = monitor.round_checks(settings, None, routes=routes)
            self.assertEqual(kernel.call_count, lookups)
        self.assertEqual(recovered['server']['result'], 'pass')
        self.assertEqual(recovered['server']['route']['next_hop'], '198.51.100.1')

    def test_passive_neighbors_do_not_include_mac_or_unresolved_entries(self):
        with patch('telemetry._ip_json', return_value=[
            {'dst': '192.0.2.1', 'lladdr': 'aa:bb:cc:dd:ee:ff', 'state': ['STALE']},
            {'dst': '192.0.2.2', 'state': ['FAILED']},
        ]) as kernel:
            result = telemetry.neighbors('eth0')
        kernel.assert_called_once_with('neigh', 'show', 'dev', 'eth0')
        self.assertEqual(result, [{'ipv4': '192.0.2.1', 'state': ['STALE']}])
    def test_status_policy_is_validated_without_changing_measurement_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.toml'
            basic = 'interface="wlan0"\n[[endpoints]]\nname="notebook"\nrole="host"\nping="192.0.2.7"\n'
            path.write_text(basic, encoding='utf-8')
            base = config.load(path)
            path.write_text(basic + 'incident_on_failure=false\nlabel="Personal notebook"\n', encoding='utf-8')
            changed = config.load(path)
            self.assertEqual(changed['configuration_id'], base['configuration_id'])
            self.assertFalse(changed['endpoints'][0]['incident_on_failure'])
            path.write_text(basic + 'incident_on_failure=0\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'incident_on_failure'):
                config.load(path)

    def test_subnet_standby_sends_no_host_probes(self):
        settings = {'interface': 'eth0', 'required_ipv4_subnet': ipaddress.IPv4Network('192.0.2.0/24'),
                    'endpoints': [{'name': 'home_server', 'ping': '192.0.2.248'}], 'probe_timeout_s': 1}
        with patch('telemetry.interface_ipv4', return_value=['198.51.100.22']), \
                patch('probes.carrier', return_value=probes.result('pass')), patch('probes.check') as probe:
            checks = monitor.round_checks(settings, None)
            probe.assert_not_called()
        self.assertEqual(checks['home_server']['reason'], 'outside_configured_subnet')
        with patch('telemetry.interface_ipv4', return_value=['192.0.2.22']), \
                patch('probes.carrier', return_value=probes.result('pass')), \
                patch('probes.check', return_value=probes.result('pass')) as probe:
            checks = monitor.round_checks(settings, None)
            probe.assert_called_once()
        self.assertEqual(checks['home_server']['result'], 'pass')
    def test_hostname_resolution_requires_an_explicit_resolver_and_caches_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.toml'
            settings = ('interface="wlan0"\n[[endpoints]]\nname="host"\nrole="host"\nping="app.example"\n'
                        'interval_s=30\n[[endpoints]]\nname="app"\nrole="service"\nurl="https://app.example/health"\n'
                        'interval_s=60\nexpected_status=204\n')
            path.write_text(settings, encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'configure dns_server'):
                config.load(path)
            path.write_text('dns_server="192.0.2.1"\n' + settings, encoding='utf-8')
            loaded = config.load(path)
            self.assertEqual(loaded['connection_medium'], 'wifi')
            self.assertEqual(loaded['endpoints'][1]['expected_status'], 204)
        dns = resolver.Resolver('192.0.2.1', 'wlan0')
        with patch.object(dns, '_query', return_value=('192.0.2.20', 30)) as query:
            self.assertEqual(dns.resolve('app.example', 1), '192.0.2.20')
            self.assertEqual(dns.resolve('app.example', 1), '192.0.2.20')
        self.assertEqual(query.call_count, 1)
        question = resolver._question('app.example')
        answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 30, 4) + b'\xc0\x00\x02\x14'
        packet = struct.pack('!6H', 123, 0x8180, 1, 1, 0, 0) + question + answer
        self.assertEqual(resolver.parse_reply(packet, 123, question), ('192.0.2.20', 30))
        with self.assertRaises(resolver.DNSError):
            resolver.parse_reply(packet[:-1], 123, question)

    def test_per_target_cadences_skip_missed_slots(self):
        endpoints = [{'name': 'host'}, {'name': 'app'}]
        intervals = {'host': 5, 'app': 30}
        deadlines = {}
        self.assertEqual(monitor.due_endpoints(endpoints, intervals, deadlines, 100), endpoints)
        self.assertEqual(monitor.due_endpoints(endpoints, intervals, deadlines, 105), endpoints[:1])
        self.assertEqual(monitor.due_endpoints(endpoints, intervals, deadlines, 136), endpoints)
        self.assertEqual(deadlines, {'host': 140, 'app': 160})

    def test_wifi_metadata_and_rate_do_not_turn_link_rate_into_a_speed_test(self):
        settings = {'interface': 'wlan0', 'connection_medium': 'wifi', 'connection_name': 'Home Wi-Fi'}
        report = 'Connected to aa:bb:cc:dd:ee:ff (on wlan0)\n\tSSID: private\n\tfreq: 5745\n\tsignal: -60 dBm\n\ttx bitrate: 263.2 MBit/s\n'
        sampler = telemetry.ConnectionSampler(settings)
        initial = dict.fromkeys(telemetry.COUNTERS, 0)
        second = {**initial, 'rx_bytes': 625000, 'rx_dropped': 2}
        with patch('telemetry._ipv4', return_value=(['192.0.2.10'], '192.0.2.1')), \
                patch('telemetry._command', return_value=report), patch('telemetry._counters', side_effect=[initial, second]):
            first = sampler.capture(50, 'time-1', 'pass')
            latest = sampler.capture(55, 'time-2', 'pass')
        self.assertEqual(first['wifi']['tx_link_mbps'], 263.2)
        self.assertNotIn('ssid', first['wifi'])
        self.assertEqual(latest['traffic']['rx_mbps'], 1.0)
        self.assertEqual(latest['traffic']['rx_dropped'], 2)
        self.assertEqual(latest['metadata_observed_at'], 'time-1')

    def test_manual_request_obeys_budget_and_expires(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'capture.sqlite3'
            settings = {'database': path, 'speed': {'automatic': False}, 'baseline_hour': 3,
                        'hourly_interval_s': 3600, 'hourly_speed': True}
            monitor.queue_speed(settings)
            at = time.time()
            request = monitor.queued_speed(settings, at)
            self.assertIsNotNone(request)
            self.assertIsNone(monitor.queued_speed(settings, at + 901, remove_expired=True))
            self.assertFalse(monitor.speed_request_path(settings).exists())

    def test_functional_url_cannot_add_a_new_host_or_change_readiness_history(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'config.toml'
            ready = '[[endpoints]]\nname="app"\nrole="service"\nurl="http://192.0.2.20/ready"\n'
            path.write_text(ready, encoding='utf-8')
            original = config.load(path)['configuration_id']
            path.write_text(ready + 'hourly_url="http://192.0.2.20:8080/check"\n', encoding='utf-8')
            self.assertEqual(config.load(path)['configuration_id'], original)
            path.write_text(ready + 'hourly_url="http://192.0.2.21/check"\n', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'same IPv4 address'):
                config.load(path)

    def test_daily_window_waits_for_the_full_reporting_period(self):
        settings = {'baseline_hour': 3, 'baseline_window_min': 30, 'baseline_speed': False,
                    'hourly_interval_s': 3600, 'hourly_speed': False}
        at = datetime(2026, 12, 6, 3, 15).timestamp()
        self.assertIsNone(baselines.daily_window(settings, at))
        window = baselines.daily_window(settings, at + 15 * 60)
        self.assertEqual(window['slot'], 'window:2026-12-06')
        self.assertEqual(window['end'] - window['start'], 1800)

    def test_scheduled_speed_waits_for_cooldown_or_a_busy_transfer(self):
        at = 3600
        settings = {'interval_s': 30, 'speed': {'cooldown_s': 300, 'max_tests_per_day': 1}}
        self.assertTrue(monitor.defer_speed(settings, 'speed_cooldown', at + 30, at, at + 1800))
        self.assertFalse(monitor.defer_speed(settings, 'speed_cooldown', at + 30, at, at + 300))
        self.assertTrue(monitor.defer_speed(settings, 'speed_transfer_busy', at + 30, None, at + 300))
        self.assertFalse(monitor.defer_speed(settings, 'speed_transfer_busy', at + 270, None, at + 300))
        self.assertFalse(monitor.defer_speed(settings, 'speed_budget_exhausted', at, None, at + 1800))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'state.sqlite3'
            storage.initialize(path)
            with closing(storage.connect(path)) as db, db, ExitStack() as first, ExitStack() as second, \
                    patch.object(monitor, 'SPEED_LOCK', path.parent / 'transfer'):
                self.assertIsNone(monitor.reserve_speed(first, settings, db, at, None, True, None))
                self.assertEqual(monitor.reserve_speed(second, settings, db, at, None, True, None),
                                 'speed_transfer_busy')
                first.close()
                self.assertIsNone(monitor.reserve_speed(second, settings, db, at, None, True, None))
                storage.begin_diagnostic(db, 'manual', '1', at, True)
                self.assertEqual(monitor.speed_block_reason(settings, db, at + 301, at), 'speed_budget_exhausted')

    def test_daily_snapshot_runs_configured_checks_and_is_included_in_the_reference(self):
        settings = config.load(Path('config.example.toml'))
        settings['endpoints'][1].update(hourly_url='http://192.0.2.20/check', hourly_expected_status=204)
        at = datetime(2026, 12, 6, 3, 0, 10).timestamp()
        with tempfile.TemporaryDirectory() as directory:
            settings['database'] = Path(directory) / 'baseline.sqlite3'
            storage.initialize(settings['database'])
            with closing(storage.connect(settings['database'])) as db:
                self.assertIsNone(monitor.baseline_work(db, settings, at - 11))
                window = monitor.baseline_work(db, settings, at)
                self.assertEqual(window['kind'], 'daily_snapshot')
                with (patch('probes.carrier', return_value=probes.result('pass')),
                      patch('probes.check', return_value=probes.result('pass')) as check):
                    _, snapshot = monitor.run_baseline(settings, window, 'baseline_speed_disabled', None, None, None)
                self.assertEqual(len(snapshot['checks']), 4)
                self.assertEqual(check.call_args.args[0]['expected_status'], 204)
                self.assertIn('service_1', snapshot['program_checks'])
                with db:
                    identifier = storage.begin_diagnostic(db, 'baseline_snapshot', window['slot'], at, False)
                    storage.finish_diagnostic(db, identifier, at + 1, snapshot, 2)
                self.assertIsNone(monitor.baseline_work(db, settings, at + 30))
                daily = monitor.baseline_work(db, settings, window['end'])
                _, reference = monitor.run_baseline(settings, daily, 'passive_baseline', None, None, None)
                self.assertEqual(reference['snapshot']['checks'], snapshot['checks'])
                self.assertEqual(reference['snapshot']['program_checks'], snapshot['program_checks'])

    def test_wan_trigger_needs_a_healthy_reference_and_three_slow_replies_on_one_path(self):
        settings = {'configuration_id': 'wired', 'baseline_min_coverage': .8}
        targets, streaks = {'wan'}, {}
        route = {'destination_ipv4': '198.51.100.20', 'next_hop': '192.0.2.1'}
        with closing(storage.connect(Path(':memory:'))) as db:
            db.executescript(storage.SCHEMA)

            def baseline(slot, count):
                identifier = storage.begin_diagnostic(db, 'baseline', slot, int(slot), False)
                report = {'speed': None, 'kind': 'daily', 'valid_baseline': True, 'configuration_id': 'wired',
                          'summary': {'wan': {'expected': 60, 'paths': [
                              {'route': route, 'state': 'usable', 'stats_ms': {'p95': 25, 'count': count}}]}}}
                storage.finish_diagnostic(db, identifier, int(slot), report, 2)
                return identifier

            def observe(at, latency, path=route, state='pass'):
                checks = {'wan': probes.result(state, latency_ms=latency, route=path)}
                return monitor.wan_latency_evidence(db, settings, targets, checks, streaks, at)

            baseline('100', 47)
            self.assertFalse(observe(130, 95))
            reference = baseline('200', 48)
            self.assertFalse(observe(230, 95))
            self.assertFalse(observe(260, 95))
            self.assertFalse(observe(290, 95, {**route, 'next_hop': '192.0.2.2'}))
            self.assertFalse(observe(320, 95))
            self.assertFalse(observe(350, None, state='fail'))
            self.assertFalse(observe(380, 95))
            self.assertFalse(observe(410, 75))
            self.assertFalse(observe(440, 95))
            self.assertFalse(observe(470, 96))
            evidence = observe(500, 97)['wan']
            self.assertEqual(evidence['baseline_id'], reference)
            self.assertEqual(evidence['threshold_ms'], 75)
            self.assertEqual([row['latency_ms'] for row in evidence['readings']], [95, 96, 97])

    def test_hourly_http_incident_tracks_separately_and_breaks_confirmation_across_a_gap(self):
        with closing(storage.connect(Path(':memory:'))) as db:
            db.executescript(storage.SCHEMA)

            def hourly(slot, state):
                identifier = storage.begin_diagnostic(db, 'hourly', str(slot), slot * 3600, False)
                storage.finish_diagnostic(db, identifier, slot * 3600 + 1, {
                    'speed': None, 'program_checks': {'app': probes.result(state, http_status=503 if state == 'fail' else 204)}
                }, 2, hourly_policy=(2, 2))

            hourly(1, 'fail')
            hourly(3, 'fail')
            self.assertEqual(storage.incidents(db, 10), [])
            hourly(4, 'fail')
            opened = storage.incidents(db, 1)[0]
            self.assertEqual((opened['kind'], opened['target'], opened['status']), ('hourly_http', 'app', 'open'))
            hourly(5, 'pass')
            hourly(6, 'pass')
            closed = storage.incidents(db, 1)[0]
            self.assertEqual((closed['id'], closed['status']), (opened['id'], 'closed'))

    def test_down_carrier_skips_bound_network_checks(self):
        settings = config.load(Path('config.example.toml'))
        with ThreadPoolExecutor() as workers, patch('probes.check') as probe, \
                patch('probes.carrier', return_value=probes.result('fail', 'carrier_down')):
            readings = monitor.round_checks(settings, workers)
        self.assertEqual(readings['ethernet']['result'], 'fail')
        self.assertEqual(readings['service_1']['result'], 'skipped')
        probe.assert_not_called()

    def test_baseline_records_missing_partial_and_degraded_data_without_mixing_routes(self):
        settings = {'interface': None, 'speed': None, 'configuration_id': 'bench-a', 'interval_s': 5,
                    'baseline_min_coverage': .8, 'endpoints': [{'name': 'web'}, {'name': 'slow', 'interval_s': 15}]}
        window = {'kind': 'manual', 'start': 10, 'end': 40}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'temp.sqlite3'
            storage.initialize(path)
            with closing(storage.connect(path)) as db, db:
                self.assertEqual(baselines.evaluate(db, settings, window)['state'], 'missing')
                for at in range(10, 40, 5):
                    checks = {'web': probes.result('pass', latency_ms=at, route={'next_hop': '192.0.2.1'})}
                    if at == 10:
                        checks['slow'] = probes.result('pass', latency_ms=3)
                    elif at == 25:
                        checks['slow'] = probes.result('fail', 'timeout')
                    storage.add_sample(db, at, {'checks': checks, 'missed_rounds': 0, 'configuration_id': 'bench-a'}, 2, 2)
                    if at == 15:
                        self.assertEqual(baselines.evaluate(db, settings, window)['state'], 'partial')
                report = baselines.evaluate(db, settings, window)
        self.assertEqual(report['state'], 'degraded')
        self.assertTrue(report['valid_baseline'])
        self.assertEqual(report['summary']['slow']['state'], 'degraded')
        self.assertEqual(report['summary']['web']['paths'][0]['stats_ms']['median'], 22.5)
        self.assertEqual(report['summary']['web']['paths'][0]['route']['next_hop'], '192.0.2.1')


class LiveLoopbackTest(unittest.TestCase):
    def test_speed_reports_download_and_acknowledged_upload_separately(self):
        payload_size = 65536
        requests = []

        class Peer(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'x' * payload_size)

            def do_POST(self):
                amount = int(self.headers['Content-Length'])
                requests.append((self.path, self.headers['Content-Type'], len(self.rfile.read(amount))))
                self.send_response(204 if self.path == '/upload' else 403)
                self.end_headers()

        server = self.enterContext(http.server.ThreadingHTTPServer(('127.0.0.1', 0), Peer))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        base = f'http://127.0.0.1:{server.server_port}'
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / 'test.toml'
            profile.write_text(f'[speed]\nurl="{base}/download"\nbytes={payload_size}\nmin_mbps=0.01\n'
                               f'upload_url="{base}/upload"\nupload_bytes={payload_size}\n'
                               f'[[endpoints]]\nname="peer"\nrole="service"\nurl="{base}/"\n', encoding='utf-8')
            settings = config.load(profile)['speed']
        reading = probes.measure_speed(settings, None)
        self.assertEqual((reading['result'], reading['bytes']), ('pass', payload_size))
        self.assertEqual(requests, [('/upload', 'application/octet-stream', payload_size)])
        self.assertEqual((reading['upload']['result'], reading['upload']['http_status'], reading['upload']['bytes']),
                         ('pass', 204, payload_size))
        self.assertGreater(reading['upload']['mbps'], 0)

        refused = probes.measure_speed({**settings, 'upload_url': base + '/refused'}, None)
        self.assertEqual(refused['result'], 'pass')
        self.assertEqual((refused['upload']['reason'], refused['upload']['http_status']), ('unexpected_status', 403))
        self.assertNotIn('mbps', refused['upload'])

        with patch('probes._http') as transfer:
            refused_route = probes.measure_speed(settings, None, require_routed=True)
        transfer.assert_not_called()
        self.assertEqual(refused_route['reason'], 'routed_path_required')
        self.assertEqual(refused_route['upload']['reason'], 'routed_path_required')

    def test_collector_and_api_with_disposable_service(self):
        class Demo(http.server.BaseHTTPRequestHandler):
            code = 200
            functional_calls = 0

            def do_GET(self):
                if self.path == '/health.txt':
                    time.sleep(0.02)
                if self.path == '/functional':
                    Demo.functional_calls += 1
                body = b'x' * 65536 if self.path == '/speed.bin' else b'ok\n'
                code = {'/health.txt': self.code, '/functional': 500}.get(self.path, 200)
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with tempfile.TemporaryDirectory() as directory, http.server.ThreadingHTTPServer(('127.0.0.1', 0), Demo) as demo:
            path = Path(directory) / 'test.toml'
            base = f'http://127.0.0.1:{demo.server_port}'
            path.write_text(f'interval_s = 1\nprobe_timeout_s = 0.5\nbaseline_hour = {(datetime.now().hour + 1) % 24}\n'
                            f'[[endpoints]]\nname="web"\nrole="service"\n'
                            f'url="{base}/health.txt"\nexpected_body="ok"\n'
                            f'hourly_url="{base}/functional"\n'
                            f'[[endpoints]]\nname="control"\nrole="gateway"\nurl="{base}/control"\n'
                            f'[speed]\nurl="{base}/speed.bin"\nbytes=65536\nmin_mbps=0.01\n',
                            encoding='utf-8')
            settings = config.load(path)
            ethernet_config = Path(directory) / 'ethernet.toml'
            ethernet_config.write_text(f'database="ethernet.sqlite3"\ninterface="eth0"\n'
                                       f'[[endpoints]]\nname="wired_app"\nrole="service"\nurl="{base}/control"\n',
                                       encoding='utf-8')
            ethernet = config.load(ethernet_config)
            storage.initialize(ethernet['database'])

            class QuietAPI(monitor.api_handler(settings, [ethernet])):
                def log_message(self, *args):
                    pass

            with monitor.ThreadingHTTPServer(('127.0.0.1', 0), QuietAPI) as api:
                workers = [threading.Thread(target=server.serve_forever, daemon=True) for server in (demo, api)]
                for worker in workers:
                    worker.start()
                process = subprocess.Popen([sys.executable, 'monitor.py', '--config', str(path), 'collect'],
                                           stdout=subprocess.DEVNULL)
                opener = build_opener(ProxyHandler({}))

                def fetch(route):
                    with opener.open(f'http://127.0.0.1:{api.server_port}/v1/{route}', timeout=1) as response:
                        return response.read()

                def wait_for(route, condition):
                    deadline = time.monotonic() + 8
                    while time.monotonic() < deadline:
                        self.assertIsNone(process.poll(), 'Collector stopped unexpectedly')
                        try:
                            data = json.loads(fetch(route))
                        except HTTPError as exc:
                            exc.close()
                            if exc.code != 503:
                                raise
                        else:
                            if condition(data):
                                return data
                        time.sleep(0.1)
                    self.fail(f'Timed out waiting for {route}')

                try:
                    status = wait_for('status', lambda data: data['status'] == 'normal')
                    self.assertEqual(status['uplink']['reason'], 'not_configured')
                    overview = json.loads(fetch('connections'))['profiles']
                    self.assertEqual(overview['system']['status'], 'normal')
                    self.assertEqual(overview['eth0']['connection']['interface'], 'eth0')
                    self.assertIn('wired_app', json.loads(fetch('status?profile=eth0'))['monitored_services'])
                    monitor.queue_speed(settings)
                    diagnostics = wait_for('diagnostics', lambda data: any(item['kind'] == 'manual' and item['measurements']
                                                                          for item in data['diagnostics']))
                    self.assertFalse(any(item['kind'] == 'triggered' for item in diagnostics['diagnostics']))
                    speed = next(item['measurements']['speed'] for item in diagnostics['diagnostics']
                                 if item['kind'] == 'manual')
                    self.assertEqual((speed['result'], speed['bytes']), ('pass', 65536))
                    Demo.code = 503
                    wait_for('incidents', lambda data: data['incidents'] and data['incidents'][0]['status'] == 'open')
                    Demo.code = 200
                    closed = wait_for('incidents', lambda data: data['incidents'][0]['status'] == 'closed')
                    report = fetch(f"incidents/{closed['incidents'][0]['id']}/report")
                    self.assertIn(b'| web | fail (unexpected_status) | pass |', report)
                    self.assertIn(b'| control | pass | pass |', report)
                    self.assertGreaterEqual(json.loads(fetch('summary'))['targets']['web']['failed'], 2)
                    self.assertIsNone(json.loads(fetch('baseline-comparison'))['baseline'])
                    payload = wait_for('diagnostics', lambda data: any(item['kind'] == 'hourly' and item['completed_at']
                                                                       for item in data['diagnostics']))
                    hourly = next(item['measurements'] for item in payload['diagnostics'] if item['kind'] == 'hourly')
                    self.assertEqual(hourly['program_checks']['web']['http_status'], 500)
                    self.assertEqual(Demo.functional_calls, 1)
                    with self.assertRaises(HTTPError) as error:
                        fetch('samples?limit=121')
                    self.assertEqual(error.exception.code, 400)
                    error.exception.close()
                finally:
                    process.terminate()
                    process.wait(timeout=5)
                    for server, worker in zip((demo, api), workers):
                        server.shutdown()
                        worker.join()

    def test_wired_simulator_keeps_control_service_up_in_each_fault(self):
        server = self.enterContext(bench_host.BenchServer(('127.0.0.1', 0), '127.0.0.1', 65536))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.shutdown)
        base = f'http://127.0.0.1:{server.server_port}'

        def check(path, body=None):
            endpoint = {'url': base + path}
            if body:
                endpoint['expected_body'] = body
            return probes.check(endpoint, None, 2)

        self.assertFalse(server.verify_request(None, ('127.0.0.2', 1234)))
        self.assertEqual(check('/service-1/check', 'result=42')['result'], 'pass')
        server.mode = 'appfail'
        self.assertEqual(check('/service-1/ready', 'ok')['result'], 'pass')
        self.assertEqual(check('/service-1/check')['http_status'], 500)
        server.mode = 'down'
        self.assertEqual(check('/service-1/ready')['http_status'], 503)
        self.assertEqual(check('/service-2/check', 'result=63')['result'], 'pass')
        server.mode = 'lag'
        self.assertGreater(check('/service-1/ready')['latency_ms'], 350)
        server.mode = 'slow'
        speed = probes.measure_speed({'url': base + '/speed.bin', 'bytes': 65536, 'timeout_s': 2, 'min_mbps': 8}, None)
        self.assertEqual((speed['result'], speed['bytes'], speed['complete']), ('fail', 65536, True))
        self.assertEqual(check('/service-2/ready', 'ok')['result'], 'pass')


if __name__ == '__main__':
    unittest.main()
