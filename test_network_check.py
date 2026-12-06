import json
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import network_check
from probes import result


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.interface = 'eth0'
        self.address = '192.0.2.10'
        self.resolver = '192.0.2.1'
        self.link = {'carrier': result('pass'), 'addresses': ['192.0.2.20/24'], 'dns_servers': [self.resolver]}
        self.route = {'interface': self.interface, 'source_ipv4': '192.0.2.20', 'next_hop': self.resolver,
                      'destination_ipv4': self.address}
        for name, value in (('_interface_files', Path('eth0')), ('_link', self.link)):
            self.enterContext(patch.object(network_check, name, return_value=value))
        self.routes = self.enterContext(patch.object(network_check.telemetry, 'RouteInspector')).return_value
        self.routes.lookup.return_value = self.route

    def test_no_carrier_skips_all_active_work(self):
        self.link['carrier'] = result('fail', 'carrier_down')
        with patch.object(network_check, 'Resolver') as resolver, patch.object(network_check, '_trace') as trace:
            report = network_check.run(self.interface, 'example.test', trace=True)
        resolver.assert_not_called()
        trace.assert_not_called()
        self.routes.lookup.assert_not_called()
        self.assertEqual(report['checks']['trace']['reason'], 'carrier_not_ready')

    def test_named_target_uses_selected_interface_and_keeps_trace_opt_in(self):
        with patch.object(network_check, 'Resolver') as resolver, \
             patch.object(network_check.probes, '_ping', return_value=result('pass')) as ping, \
             patch.object(network_check, '_trace') as trace:
            resolver.return_value.resolve.return_value = self.address
            report = network_check.run(self.interface, 'example.test')
        resolver.assert_called_once_with(self.resolver, self.interface)
        ping.assert_called_once_with(self.address, self.interface, network_check.TIMEOUT)
        trace.assert_not_called()
        self.assertEqual(report['checks']['dns']['ipv4'], self.address)

    def test_dns_server_without_interface_route_is_never_contacted(self):
        self.routes.lookup.return_value = None
        with patch.object(network_check, 'Resolver') as resolver:
            report = network_check.run(self.interface, 'example.test', port=443)
        resolver.assert_not_called()
        self.assertEqual(report['checks']['dns']['reason'], 'dns_server_has_no_interface_route')
        self.assertEqual(report['checks']['tcp']['result'], 'skipped')

    def test_verified_tcp_and_failed_tls_are_reported_separately(self):
        def fail_tls(*args, stages, expected_status):
            stages['tcp'] = result('pass', latency_ms=3)
            return result('fail', 'certificate_invalid')

        with patch.object(network_check.probes, '_http', side_effect=fail_tls):
            report = network_check.run(self.interface, f'https://{self.address}/health?secret=private')
        self.assertEqual(report['checks']['tcp']['result'], 'pass')
        self.assertEqual(report['checks']['tls']['reason'], 'certificate_invalid')
        self.assertEqual(report['checks']['http']['reason'], 'tls_did_not_complete')
        encoded = network_check.render(report, as_json=True)
        self.assertNotIn('secret', encoded)
        self.assertEqual(json.loads(encoded), report)

    def test_link_expectations_can_run_without_a_target_or_any_probes(self):
        self.link.update(gateway_ipv4=self.resolver, lldp={'neighbors': [{'advertised_pvid': 20}]})
        with patch.object(network_check, '_check_target') as probe:
            report = network_check.run(self.interface, expect_subnet='192.0.2.0/24',
                                       expect_gateway='192.0.2.254', expect_vlan=20)
        probe.assert_not_called()
        self.routes.lookup.assert_not_called()
        self.assertEqual({key: item['status'] for key, item in report['expectations'].items()},
                         {'subnet': 'match', 'gateway': 'mismatch', 'advertised_pvid': 'match'})

    def test_prefix_length_mismatch_and_conflicting_vlan_advertisements(self):
        self.link['lldp'] = {'neighbors': [{'advertised_pvid': 20}, {'advertised_pvid': 30}]}
        report = network_check.run(self.interface, expect_subnet='192.0.0.0/16', expect_vlan=20)
        self.assertEqual(report['expectations']['subnet']['status'], 'mismatch')
        self.assertEqual(report['expectations']['advertised_pvid']['status'], 'unknown')
        self.assertEqual(report['expectations']['advertised_pvid']['observed'], [20, 30])

    def test_link_down_and_missing_http_observation_are_unknown(self):
        self.link['carrier'] = result('fail', 'carrier_down')
        report = network_check.run(self.interface, f'http://{self.address}/health',
                                   expect_subnet='192.0.2.0/24', expect_http_status=204)
        self.assertEqual([item['status'] for item in report['expectations'].values()], ['unknown', 'unknown'])
        self.assertEqual(report['checks']['http']['reason'], 'carrier_not_ready')

    def test_real_http_denial_and_service_refusal(self):
        class Denied(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response_only(403)
                self.end_headers()

        with HTTPServer(('127.0.0.1', 0), Denied) as server:
            url = f'http://127.0.0.1:{server.server_port}/health'
            server.timeout = 3
            worker = threading.Thread(target=server.handle_request, daemon=True)
            worker.start()
            with patch.object(network_check.probes, '_bind'):
                report = network_check.run(self.interface, url, expect_http_status=403)
            worker.join(3)
        self.assertEqual(report['checks']['tcp']['result'], 'pass')
        self.assertEqual(report['checks']['http']['http_status'], 403)
        self.assertEqual(report['checks']['http']['result'], 'pass')
        self.assertEqual(report['expectations']['http_status']['status'], 'match')
        with patch.object(network_check.probes, '_bind'):
            stopped = network_check.run(self.interface, url)
        self.assertEqual(stopped['checks']['tcp']['result'], 'fail')
        self.assertIn(stopped['checks']['tcp']['reason'], ('connection_refused', 'timeout'))
        self.assertEqual(stopped['checks']['http']['reason'], 'tcp_did_not_complete')

    def test_trace_keeps_silent_hops_and_never_assigns_firewall_role(self):
        replies = [subprocess.CompletedProcess([], 1, stdout=f'From {self.resolver} icmp_seq=1 Time to live exceeded\n'),
                   subprocess.CompletedProcess([], 1, stdout=''),
                   subprocess.CompletedProcess([], 0, stdout=f'64 bytes from {self.address}: icmp_seq=1 ttl=62 time=5.6 ms')]
        with patch.object(network_check.subprocess, 'run', side_effect=replies) as run:
            report = network_check.run(self.interface, self.address, trace=True)
        args = run.call_args.args[0]
        self.assertEqual(args[-1], self.address)
        self.assertIn(self.interface, args)
        self.assertEqual(args[args.index('-t') + 1], '3')
        self.assertEqual(report['checks']['trace']['result'], 'pass')
        self.assertEqual(report['checks']['trace']['hops'][0]['ipv4'], self.resolver)
        self.assertIsNone(report['checks']['trace']['hops'][1]['ipv4'])
        self.assertEqual(report['firewall']['state'], 'unknown')


class LocalMetadataTest(unittest.TestCase):
    def test_lldp_preserves_escaped_identifiers_and_unknown_vlan(self):
        with patch.object(network_check, '_nmcli', return_value='eth0:aa\\:bb:Gi1/0/2:edge\\:west:20\neth0:bb:5::\n'):
            lldp = network_check._lldp('eth0')
        self.assertEqual(lldp['state'], 'observed')
        self.assertEqual(lldp['neighbors'][0], {'chassis_id': 'aa:bb', 'port_id': 'Gi1/0/2',
                                               'system_name': 'edge:west', 'advertised_pvid': 20})
        self.assertIsNone(lldp['neighbors'][1]['advertised_pvid'])

    def test_lldp_absence_is_distinct_from_an_unavailable_tool(self):
        for output, state in (('', 'no_advertisement'), (None, 'unavailable')):
            with self.subTest(state=state), patch.object(network_check, '_nmcli', return_value=output):
                self.assertEqual(network_check._lldp('eth0')['state'], state)

    def test_cli_handles_invalid_interface_before_reading_a_config(self):
        run = subprocess.run([sys.executable, 'monitor.py', '--config', 'missing.toml', 'network-check',
                              '--interface', '../eth0', '192.0.2.1'],
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 1)
        self.assertIn('Linux network interface name', run.stderr)
