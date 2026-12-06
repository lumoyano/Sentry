import http.server
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import ProxyHandler, build_opener

import bench_host
import config
import insights
import monitor
import probes
import storage


class IncidentsTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / 'history.sqlite3'
        storage.initialize(self.path)

    def sample(self, db, at, result, missed=0):
        storage.add_sample(db, at, {'checks': {'service_1': probes.result(result)},
                                    'flag': result == 'fail', 'missed_rounds': missed}, 2, 2)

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

    def test_daily_then_hourly_then_triggered_with_shared_speed_cooldown(self):
        settings = {'baseline_hour': 3, 'hourly_interval_s': 3600, 'hourly_speed': False}
        at = datetime(2026, 12, 6, 3, 15).timestamp()
        ready = list(monitor.diagnostic_candidates(settings, at, at - 10, None, True))
        self.assertEqual([item[0] for item in ready], ['baseline', 'hourly', 'triggered'])
        self.assertEqual(ready[0][1:], ('2026-12-06', None))
        cooling = list(monitor.diagnostic_candidates(settings, at, at - 10, 'speed_cooldown', True))
        self.assertEqual(cooling, [('baseline', '2026-12-06', 'speed_cooldown'), ready[1]])
        self.assertEqual([item[0] for item in monitor.diagnostic_candidates(settings, at, at - 3600, None, False)],
                         ['hourly'])
        later = list(monitor.diagnostic_candidates(settings, at + 3600, at + 3590, None, False))
        self.assertEqual([item[0] for item in later], ['hourly'])

    def test_down_carrier_skips_bound_network_checks(self):
        settings = config.load(Path('config.example.toml'))
        with ThreadPoolExecutor() as workers, patch('probes.check') as probe, \
                patch('probes.carrier', return_value=probes.result('fail', 'carrier_down')):
            readings = monitor.round_checks(settings, workers)
        self.assertEqual(readings['ethernet']['result'], 'fail')
        self.assertEqual(readings['service_1']['result'], 'skipped')
        probe.assert_not_called()

    def test_daily_baseline_marks_degraded_attempt_and_keeps_medians(self):
        rounds = [(10 + i, {'web': probes.result('pass', latency_ms=ms)}) for i, ms in enumerate((20, 5, 10))]
        settings = {'interface': None, 'speed': None, 'configuration_id': 'bench-a'}
        with patch('probes.check') as probe:
            _, baseline = monitor.run_diagnostic(settings, 'baseline', rounds, 'no_speed_peer', [])
        probe.assert_not_called()
        self.assertTrue(baseline['valid_baseline'])
        self.assertEqual(baseline['summary']['web'], {'passed': 3, 'median_latency_ms': 10})
        self.assertEqual(baseline['sampled_at'], [storage.utc(at) for at, _ in rounds])
        rounds[-1][1]['web'] = probes.result('fail', 'timeout')
        _, baseline = monitor.run_diagnostic(settings, 'baseline', rounds, 'no_speed_peer', [])
        self.assertFalse(baseline['valid_baseline'])


class LiveLoopbackTest(unittest.TestCase):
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
                            f'latency_threshold_ms = 5\n[[endpoints]]\nname="web"\nrole="service"\n'
                            f'url="{base}/health.txt"\nexpected_body="ok"\n'
                            f'hourly_url="{base}/functional"\n'
                            f'[[endpoints]]\nname="control"\nrole="gateway"\nurl="{base}/control"\n'
                            f'[speed]\nurl="{base}/speed.bin"\nbytes=65536\nmin_mbps=0.01\n',
                            encoding='utf-8')
            settings = config.load(path)

            class QuietAPI(monitor.api_handler(settings)):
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
                    diagnostics = wait_for('diagnostics', lambda data: any(item['kind'] == 'triggered' and item['measurements']
                                                                          for item in data['diagnostics']))
                    triggered = next(item['measurements'] for item in diagnostics['diagnostics'] if item['kind'] == 'triggered')
                    self.assertIn('web', triggered['trigger_endpoints'])
                    speed = triggered['speed']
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
