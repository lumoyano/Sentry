"""Run Sentry's collector or serve its read-only testing API."""

import argparse
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median
from urllib.parse import parse_qs, urlsplit

import config
import probes
import storage


@contextmanager
def collector_lock(database):
    database.parent.mkdir(parents=True, exist_ok=True)
    with database.with_suffix(database.suffix + '.lock').open('a+b') as lock:
        try:
            import fcntl
        except ImportError:
            import msvcrt

            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def round_checks(settings, workers):
    interface = settings['interface']
    checks = {'ethernet': probes.carrier(interface)} if interface else {}
    endpoints = settings['endpoints']
    if interface and checks['ethernet']['result'] != 'pass':
        reason = checks['ethernet']['reason']
        state = 'skipped' if reason == 'carrier_down' else 'unavailable'
        checks.update((endpoint['name'], probes.result(state, reason)) for endpoint in endpoints)
    else:
        jobs = {endpoint['name']: workers.submit(probes.check, endpoint, interface, settings['probe_timeout_s'])
                for endpoint in endpoints}
        checks.update((name, job.result()) for name, job in jobs.items())
    return checks


def run_diagnostic(settings, workers, kind, run_speed, trigger_endpoints):
    readings = [round_checks(settings, workers) for _ in range(3)] if kind != 'triggered' else []
    speed = None
    if run_speed:
        interface = settings['interface']
        if interface and probes.carrier(interface)['result'] != 'pass':
            speed = probes.result('skipped', 'carrier_not_ready')
        else:
            speed = probes.measure_speed(settings['speed'], interface)
    summary = {}
    for name in readings[0] if readings else ():
        checks = [reading[name] for reading in readings]
        latencies = [check['latency_ms'] for check in checks if check['result'] == 'pass' and check['latency_ms'] is not None]
        summary[name] = {'passed': sum(check['result'] == 'pass' for check in checks),
                         'median_latency_ms': round(median(latencies), 2) if latencies else None}
    valid_baseline = kind == 'baseline' and all(item['passed'] == 3 for item in summary.values()) and (
        speed is None or speed['result'] == 'pass')
    return time.time(), {'rounds': readings, 'summary': summary, 'speed': speed,
                         'valid_baseline': valid_baseline, 'trigger_endpoints': trigger_endpoints}


def diagnostic_candidates(settings, now, last_speed, trigger, speed_pending):
    local = datetime.fromtimestamp(now)
    speed = settings['speed']
    ready = speed is not None and (last_speed is None or 0 <= now - last_speed >= speed['cooldown_s'])
    if local.hour == settings['baseline_hour'] and (speed is None or ready):
        yield 'baseline', local.date().isoformat(), ready
    hourly_slot = int(now // settings['hourly_interval_s'])
    yield 'hourly', str(hourly_slot), ready and settings['hourly_speed']
    if ready and (trigger or speed_pending):
        yield 'triggered', str(int(now * 1000)), True


def collect(settings):
    path = settings['database']
    interval = settings['interval_s']
    with collector_lock(path):
        storage.initialize(path)
        with closing(storage.connect(path)) as db, ThreadPoolExecutor(max_workers=32) as probes_pool, \
                ThreadPoolExecutor(max_workers=1) as diagnostics_pool:
            deadline = time.monotonic()
            missed = 0
            previous = None
            pending = None
            trigger_endpoints = set()
            last_speed = storage.last_speed(db)
            last_prune = float('-inf')
            print(f'Collecting into {path} every {interval} s', flush=True)
            while True:
                time.sleep(max(0, deadline - time.monotonic()))
                monotonic = time.monotonic()
                observed = time.time()
                late = max(0, int((monotonic - deadline) // interval))
                deadline += (late + 1) * interval
                missed += late
                if previous and abs((observed - previous[0]) - (monotonic - previous[1])) > interval:
                    missed = max(1, missed)
                previous = observed, monotonic
                checks = round_checks(settings, probes_pool)
                slow = [name for name, check in checks.items() if check['result'] == 'pass'
                        and check['latency_ms'] is not None and check['latency_ms'] > settings['latency_threshold_ms']]
                if settings['speed']:
                    trigger_endpoints.update(slow)
                sample = {'checks': checks, 'missed_rounds': missed, 'slow_endpoints': slow,
                          'flag': any(check['result'] in ('fail', 'unavailable') for check in checks.values())}
                with db:
                    storage.add_sample(db, observed, sample, settings['failure_confirmations'], settings['recovery_confirmations'])
                    if pending and pending[1].done():
                        completed_at, payload = pending[1].result()
                        storage.finish_diagnostic(db, pending[0], completed_at, payload,
                                                  (settings['speed'] or {}).get('confirmations', 2))
                        pending = None
                    if monotonic - last_prune >= 60:
                        storage.prune(db, observed - settings['raw_retention_days'] * 86400)
                        last_prune = monotonic
                if pending is None:
                    speed_pending = storage.monitoring_speed(db)
                    for kind, slot, run_speed in diagnostic_candidates(settings, time.time(), last_speed, trigger_endpoints, speed_pending):
                        if storage.has_diagnostic(db, kind, slot):
                            continue
                        at = time.time()
                        with db:
                            identifier = storage.begin_diagnostic(db, kind, slot, at, run_speed)
                        if identifier is not None:
                            triggers = sorted(trigger_endpoints) if run_speed else []
                            pending = identifier, diagnostics_pool.submit(
                                run_diagnostic, settings, probes_pool, kind, run_speed, triggers,
                            )
                            if run_speed:
                                last_speed = at
                                trigger_endpoints.clear()
                            break
                missed = 0
                finished = time.monotonic()
                if finished >= deadline:
                    missed = int((finished - deadline) // interval) + 1
                    deadline += missed * interval


def api_handler(settings):
    class Handler(BaseHTTPRequestHandler):
        def send_payload(self, status, payload, content_type='application/json'):
            content = (json.dumps(payload, allow_nan=False) + '\n' if content_type == 'application/json' else payload).encode('utf-8')
            self.send_response(status)
            self.send_header('Content-Type', content_type + '; charset=utf-8')
            self.send_header('Content-Length', str(len(content)))
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self):
            request = urlsplit(self.path)
            route = request.path
            readers = {'/v1/samples': storage.samples, '/v1/incidents': storage.incidents,
                       '/v1/diagnostics': storage.diagnostics, '/v1/baselines': storage.diagnostics}
            segments = route.strip('/').split('/')
            report = len(segments) == 4 and segments[:2] == ['v1', 'incidents'] and segments[3] == 'report'
            if route != '/v1/status' and route not in readers and not report:
                self.send_payload(404, {'error': 'not_found'})
                return
            try:
                if route in readers:
                    parameters = parse_qs(request.query, keep_blank_values=True)
                    limits = parameters.get('limit', ['60'])
                    limit = int(limits[0])
                    if len(limits) != 1 or not 1 <= limit <= 120:
                        raise ValueError
                if report:
                    identifier = int(segments[2])
                    if not 1 <= identifier <= 2**63 - 1:
                        raise ValueError
            except ValueError:
                self.send_payload(400, {'error': 'invalid_id' if report else 'invalid_limit'})
                return

            try:
                with closing(storage.connect(settings['database'], read_only=True)) as db:
                    if route == '/v1/status':
                        payload = storage.status(db, time.time(), settings['interval_s'] * 3, settings['endpoints'])
                    elif report:
                        row = db.execute('SELECT report FROM incidents WHERE id=?', (identifier,)).fetchone()
                        if row is None:
                            self.send_payload(404, {'error': 'incident_not_found'})
                        elif row['report'] is None:
                            self.send_payload(409, {'error': 'incident_still_open'})
                        else:
                            self.send_payload(200, row['report'], 'text/markdown')
                        return
                    else:
                        name = route.removeprefix('/v1/')
                        payload = {name: (storage.diagnostics(db, limit, baseline_only=True) if name == 'baselines'
                                          else readers[route](db, limit))}
            except sqlite3.OperationalError:
                self.send_payload(503, {'error': 'storage_unavailable'})
                return
            self.send_payload(200, payload)

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=Path('config.toml'))
    subcommands = parser.add_subparsers(dest='command', required=True)
    subcommands.add_parser('collect')
    serve = subcommands.add_parser('serve')
    serve.add_argument('--port', type=int, default=8765)
    options = parser.parse_args()
    try:
        settings = config.load(options.config)
        if options.command == 'collect':
            collect(settings)
        else:
            with ThreadingHTTPServer(('127.0.0.1', options.port), api_handler(settings)) as server:
                print(f'API listening at http://127.0.0.1:{server.server_port}/v1/status', flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        return
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, f'Sentry: {exc}\n')


if __name__ == '__main__':
    main()
