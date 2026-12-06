import json
import struct
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import field_tools
import insights
import probes
import resolver
import storage


class FieldToolsTest(unittest.TestCase):
    def setUp(self):
        self.route = {'source_ipv4': '192.0.2.4', 'next_hop': None}
        self.enterContext(patch('network_check._interface_files'))
        self.enterContext(patch('probes.carrier', return_value=probes.result('pass')))
        self.routes = self.enterContext(patch('telemetry.RouteInspector')).return_value
        self.routes.lookup.return_value = self.route

    def test_wifi_cached_survey_and_station_counter_zero(self):
        radio = '*:net\\:two:00\\:11\\:22\\:33\\:44\\:55:44:5220 MHz:90:WPA2\n'
        station = '\ttx failed:\t0\n\ttx retries:\t7\n'
        with patch('network_check._nmcli', return_value=radio) as nmcli, \
             patch('telemetry._command', side_effect=['Connected to 00:11:22:33:44:55\n\tSSID: net:two', station]):
            report = field_tools.wifi_survey('wlan0')
        self.assertEqual(nmcli.call_args.args[-2:], ('--rescan', 'no'))
        self.assertEqual(report['access_points'][0]['ssid'], 'net:two')
        self.assertEqual(report['access_points'][0]['channel'], 44)
        self.assertEqual(report['association']['tx_failed'], 0)
        self.assertEqual(report['association']['tx_retries'], 7)

    def test_dns_comparison_does_not_query_server_without_interface_route(self):
        self.routes.lookup.side_effect = [self.route, None]
        with patch('field_tools.Resolver') as client:
            client.return_value.resolve_all_ipv4.return_value = ['192.0.2.3']
            report = field_tools.compare_dns('eth0', 'host.example', ['192.0.2.1', '192.0.2.2'])
        client.assert_called_once_with('192.0.2.1', 'eth0')
        self.assertIsNone(report['same_ipv4_answers'])

    def test_dns_parser_returns_all_a_answers_without_changing_monitor_default(self):
        question = resolver._question('host.example')
        header = struct.pack('!6H', 10, 0x8180, 1, 2, 0, 0)
        entry = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 60, 4)
        packet = header + question + entry + bytes([192, 0, 2, 5]) + entry + bytes([192, 0, 2, 3])
        self.assertEqual(resolver.parse_reply(packet, 10, question), ('192.0.2.5', 60))
        self.assertEqual(resolver.parse_reply(packet, 10, question, all_addresses=True)[0], ['192.0.2.3', '192.0.2.5'])

    def test_throughput_requires_on_link_route_and_limits_transfer(self):
        with patch('field_tools.subprocess.run') as run:
            self.route['next_hop'] = '192.0.2.1'
            self.assertEqual(field_tools.throughput('eth0', '192.0.2.20', 5201, False)['measurement']['reason'],
                             'on_link_route_required')
            run.assert_not_called()
            self.route['next_hop'] = None
            run.return_value.returncode = 0
            run.return_value.stdout = '{"end":{"sum_received":{"bytes":100,"seconds":4,"bits_per_second":200}}}'
            report = field_tools.throughput('eth0', '192.0.2.20', 5201, True)
        args = run.call_args.args[0]
        self.assertEqual(args[args.index('-B') + 1], '192.0.2.4%eth0')
        self.assertEqual(args[args.index('-b') + 1], '10M')
        self.assertIn('-R', args)
        self.assertEqual(report['measurement']['bytes'], 100)

    def test_same_target_snapshot_shows_route_and_http_changes(self):
        with TemporaryDirectory() as scratch:
            reports = [Path(scratch) / filename for filename in ('before.json', 'after.json')]
            for path, status in zip(reports, (200, 503)):
                report = {'schema_version': 1, 'observed_at': '2026-01-01T00:00:00Z', 'interface': 'eth0',
                          'mode': 'application', 'target': {'host': '192.0.2.20'}, 'route': self.route, 'link': {},
                          'checks': {'route': probes.result('pass'), 'http': probes.result('pass', http_status=status)}}
                path.write_text(json.dumps(report), encoding='utf-8')
            comparison = field_tools.compare_snapshots(*reports)
        self.assertEqual(list(comparison['changes']), ['check.http'])
        self.assertEqual(comparison['changes']['check.http']['after']['http_status'], 503)

    def test_observe_only_named_ipv4_and_distinguish_missing_cache_data(self):
        ip = '192.0.2.5'
        rows = [{'dst': ip, 'lladdr': 'AA:BB:CC:DD:EE:FF', 'state': ['STALE']},
                {'dst': '192.0.2.6', 'lladdr': '00:11:22:33:44:55', 'state': ['REACHABLE']}]
        with patch('telemetry._ip_json', side_effect=[rows, [{'dst': ip, 'state': ['FAILED']}], [], None]) as cache:
            results = [field_tools.observe_neighbor('eth0', ip) for _ in range(4)]
        cache.assert_called_with('neigh', 'show', 'to', ip, 'dev', 'eth0', missing=None)
        self.assertEqual(results[0]['entries'], [{'mac': 'aa:bb:cc:dd:ee:ff', 'cache_states': ['STALE']}])
        self.assertEqual([item['state'] for item in results], ['observed', 'unresolved', 'not_cached', 'unavailable'])

    def test_compare_requires_same_ip_and_interface_and_handles_missing_mac(self):
        with TemporaryDirectory() as scratch:
            before, after = [Path(scratch) / name for name in ('before.json', 'after.json')]
            record = {'schema_version': 1, 'kind': 'neighbor_observation', 'state': 'observed',
                      'observed_at': '2026-01-01T00:00:00Z', 'interface': 'eth0', 'target': '192.0.2.5',
                      'entries': [{'mac': '00:11:22:33:44:55'}]}
            before.write_text(json.dumps(record), encoding='utf-8')
            for update, expected in (({}, 'unchanged'), ({'entries': [{'mac': 'aa:bb:cc:dd:ee:ff'}]}, 'changed'),
                                     ({'entries': [], 'state': 'not_cached'}, 'unknown')):
                after.write_text(json.dumps({**record, **update}), encoding='utf-8')
                changes = field_tools.compare_snapshots(before, after)['changes']
                self.assertEqual(changes['mac']['status'], expected)
            for update in ({'target': '192.0.2.6'}, {'interface': 'wlan0'}):
                after.write_text(json.dumps({**record, **update}), encoding='utf-8')
                with self.assertRaises(ValueError):
                    field_tools.compare_snapshots(before, after)


class QualityTest(unittest.TestCase):
    def test_loss_and_variation_keep_paths_and_gaps_separate(self):
        route = {'destination_ipv4': '192.0.2.8', 'next_hop': None}
        moved = {**route, 'next_hop': '192.0.2.1'}
        samples = [(0, probes.result('pass', latency_ms=3, route=route)),
                   (5, probes.result('pass', latency_ms=9, route=route)),
                   (10, probes.result('fail', route=route)),
                   (15, probes.result('pass', latency_ms=80, route=route)),
                   (25, probes.result('pass', latency_ms=120, route=route)),
                   (30, probes.result('pass', latency_ms=200, route=moved))]
        direct, routed = insights._icmp_quality(samples, 5)
        self.assertEqual((direct['no_echo_pct'], direct['variation_pairs'], direct['median_absolute_rtt_change_ms']),
                         (20, 1, 6))
        self.assertEqual((routed['attempted'], routed['variation_pairs']), (1, 0))

    def test_threshold_advice_needs_healthy_path_and_enough_samples(self):
        temporary = self.enterContext(TemporaryDirectory())
        database = Path(temporary) / 'samples.sqlite3'
        storage.initialize(database)
        with closing(storage.connect(database)) as db, db:
            route = {'destination_ipv4': '192.0.2.8', 'next_hop': None}
            settings = {'configuration_id': 'profile', 'interface': None, 'endpoints': [{'name': 'peer', 'ping': '192.0.2.8'}],
                        'interval_s': 5, 'speed': None}
            storage.add_sample(db, 999, {'configuration_id': 'profile', 'missed_rounds': 0,
                                         'checks': {'peer': probes.result('pass', latency_ms=10, route=route)}}, 2, 2)
            for count in (19, 20):
                identifier = storage.begin_diagnostic(db, 'baseline', str(count), 900 + count, False)
                storage.finish_diagnostic(db, identifier, 901 + count, {
                    'configuration_id': 'profile', 'valid_baseline': True, 'speed': None,
                    'summary': {'peer': {'paths': [{'route': route, 'state': 'usable', 'median_latency_ms': 10,
                                                    'stats_ms': {'p95': 20, 'count': count}}]}}
                }, 2)
                target = insights.baseline_comparison(db, 1000, settings)['targets']['peer']
                self.assertEqual(target['suggested_latency_review_ms'], 30 if count == 20 else None)
