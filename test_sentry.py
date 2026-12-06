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

import config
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


class ScheduleTest(unittest.TestCase):
    def test_daily_then_hourly_then_triggered_with_shared_speed_cooldown(self):
        settings = {'baseline_hour': 3, 'hourly_interval_s': 3600, 'hourly_speed': False,
                    'speed': {'cooldown_s': 60}}
        at = datetime(2026, 12, 6, 3, 15).timestamp()
        ready = list(monitor.diagnostic_candidates(settings, at, at - 60, False, True))
        self.assertEqual([item[0] for item in ready], ['baseline', 'hourly', 'triggered'])
        self.assertEqual(ready[0][1:], ('2026-12-06', True))
        cooling = list(monitor.diagnostic_candidates(settings, at, at - 30, True, False))
        self.assertEqual(cooling, [ready[1]])
        later = list(monitor.diagnostic_candidates(settings, at + 3600, None, False, False))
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
        rounds = [{'web': probes.result('pass', latency_ms=ms)} for ms in (20, 5, 10)]
        settings = {'interface': None, 'speed': None}
        with patch('monitor.round_checks', side_effect=rounds):
            _, baseline = monitor.run_diagnostic(settings, None, 'baseline', False, [])
        self.assertTrue(baseline['valid_baseline'])
        self.assertEqual(baseline['summary']['web'], {'passed': 3, 'median_latency_ms': 10})
        rounds[-1] = {'web': probes.result('fail', 'timeout')}
        with patch('monitor.round_checks', side_effect=rounds):
            _, baseline = monitor.run_diagnostic(settings, None, 'baseline', False, [])
        self.assertFalse(baseline['valid_baseline'])


class LiveLoopbackTest(unittest.TestCase):
    def test_collector_and_api_with_disposable_service(self):
        class Demo(http.server.BaseHTTPRequestHandler):
            code = 200

            def do_GET(self):
                if self.path == '/health.txt':
                    time.sleep(0.02)
                body = b'x' * 65536 if self.path == '/speed.bin' else b'ok\n'
                self.send_response(self.code)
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
                    self.assertEqual(triggered['trigger_endpoints'], ['web'])
                    speed = triggered['speed']
                    self.assertEqual((speed['result'], speed['bytes']), ('pass', 65536))
                    Demo.code = 503
                    wait_for('incidents', lambda data: data['incidents'] and data['incidents'][0]['status'] == 'open')
                    Demo.code = 200
                    closed = wait_for('incidents', lambda data: data['incidents'][0]['status'] == 'closed')
                    self.assertIn(b'## Evidence', fetch(f"incidents/{closed['incidents'][0]['id']}/report"))
                    wait_for('diagnostics', lambda data: any(item['kind'] == 'hourly' and item['completed_at']
                                                              for item in data['diagnostics']))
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


if __name__ == '__main__':
    unittest.main()
