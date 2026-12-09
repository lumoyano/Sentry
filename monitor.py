"""Run Sentry's collector or serve its read-only testing API."""

import argparse
import getpass
import json
import os
import signal
import socket
import sqlite3
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, ExitStack
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from statistics import median
from urllib.parse import parse_qs, urlsplit

import config
import baselines
import admin_console
import admin_connection
import dashboard_history
import field_tools
import insights
import network_check
import probes
import storage
import target_details
import telemetry
from resolver import Resolver


SPEED_REQUEST_TTL = 900
SPEED_LOCK = (Path(tempfile.gettempdir()) if os.name == 'nt' else Path.home() / '.cache') / 'sentry' / 'transfer'
STATUS_ROLES = {'gateway': 'gateway', 'uplink': 'uplink', 'host': 'monitored_hosts', 'service': 'monitored_services'}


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


def round_checks(settings, workers, endpoints=None, resolver=None, network_ready=None, routes=None):
    interface = settings['interface']
    key = telemetry.link_key(settings)
    checks = {key: probes.carrier(interface)} if interface else {}
    endpoints = settings.get('collection_targets', settings['endpoints']) if endpoints is None else endpoints
    ready = telemetry.in_configured_subnet(settings) if network_ready is None else network_ready

    def mark_targets(state, reason):
        checks.update((endpoint['name'], probes.result(state, reason,
                      destination=target_details.display_destination(endpoint.get('ping') or endpoint['url'])))
                      for endpoint in endpoints)

    if not ready:
        checks = {name: probes.result('skipped', 'outside_configured_subnet') for name in checks}
        mark_targets('skipped', 'outside_configured_subnet')
        return checks
    if interface and checks[key]['result'] != 'pass':
        reason = checks[key]['reason']
        state = 'skipped' if reason == 'carrier_down' else 'unavailable'
        mark_targets(state, reason)
        if routes and settings.get('route_anchor'):
            routes.observe_anchor('skipped', settings['interval_s'])
        return checks

    anchor = settings.get('route_anchor')
    if routes and anchor:
        reference = next((endpoint for endpoint in endpoints if endpoint['name'] == anchor), None)
        if reference:
            reading = probes.check(reference, interface, settings['probe_timeout_s'], resolver, routes)
            checks[anchor] = reading
            routes.observe_anchor(reading['result'], reference.get('interval_s', settings['interval_s']) * 3)
            endpoints = [endpoint for endpoint in endpoints if endpoint['name'] != anchor]

    if workers is None:
        for endpoint in endpoints:
            checks[endpoint['name']] = probes.check(endpoint, interface, settings['probe_timeout_s'], resolver, routes, bool(anchor))
    else:
        jobs = {endpoint['name']: workers.submit(probes.check, endpoint, interface, settings['probe_timeout_s'],
                                                 resolver, routes, bool(anchor))
                for endpoint in endpoints}
        checks.update((name, job.result()) for name, job in jobs.items())
    return checks


def run_diagnostic(settings, kind, samples, speed_blocker, trigger_endpoints, speed_context=None, resolver=None, routes=None):
    readings = [sample[1] for sample in samples]
    program_checks = {}
    if kind in ('hourly', 'baseline_snapshot') and settings['hourly_checks']:
        programs = []
        for endpoint in settings['collection_targets']:
            if 'hourly_url' in endpoint:
                program = {'name': endpoint['name'], 'url': endpoint['hourly_url'],
                           'expected_status': endpoint.get('hourly_expected_status', 200),
                           'label': endpoint.get('label', endpoint['name']),
                           'incident_on_failure': endpoint.get('incident_on_failure', True)}
                if 'hourly_expected_body' in endpoint:
                    program['expected_body'] = endpoint['hourly_expected_body']
                programs.append(program)
        if programs:
            program_checks = round_checks(settings, None, programs, resolver, routes=routes)
            program_checks.pop(telemetry.link_key(settings), None)
            for program in programs:
                program_checks[program['name']].update(label=program['label'],
                                                      incident_on_failure=program['incident_on_failure'])
    speed = None
    if speed_blocker is None:
        interface = settings['interface']
        if not telemetry.in_configured_subnet(settings):
            speed = probes.result('skipped', 'outside_configured_subnet')
        elif interface and probes.carrier(interface)['result'] != 'pass':
            speed = probes.result('skipped', 'carrier_not_ready')
        else:
            cloudflare = settings['speed']['provider'] == 'cloudflare'
            if cloudflare and resolver is None:
                servers, _ = network_check._network_manager(interface)
                resolver = Resolver(next(iter(servers), None), interface)
            speed = probes.measure_speed(settings['speed'], interface, resolver, routes,
                                         bool(settings.get('route_anchor')), require_routed=cloudflare)
        speed.setdefault('destination', target_details.display_destination(settings['speed']['url']))
    summary = {}
    for name in dict.fromkeys(name for reading in readings for name in reading):
        checks = [reading[name] for reading in readings if name in reading]
        latencies = [check['latency_ms'] for check in checks if check['result'] == 'pass' and check['latency_ms'] is not None]
        summary[name] = {'observations': len(checks), 'passed': sum(check['result'] == 'pass' for check in checks),
                         'median_latency_ms': round(median(latencies), 2) if latencies else None}
    return time.time(), {'rounds': readings, 'summary': summary, 'speed': speed,
                         'sampled_at': [storage.utc(sample[0]) for sample in samples],
                         'speed_skip_reason': speed_blocker,
                         'trigger_endpoints': trigger_endpoints, 'speed_context': speed_context,
                         'configuration_id': settings['configuration_id'], 'program_checks': program_checks}


def speed_block_reason(settings, db, now, last_speed):
    speed = settings['speed']
    if speed is None:
        return 'no_speed_peer'
    if last_speed is not None and not 0 <= now - last_speed >= speed['cooldown_s']:
        return 'speed_cooldown'
    if storage.speed_attempts_since(db, now - 86400) >= speed['max_tests_per_day']:
        return 'speed_budget_exhausted'
    return None


def speed_request_path(settings):
    database = settings['database']
    return database.with_suffix(database.suffix + '.speed-request')


def queued_speed(settings, now, remove_expired=False):
    path = speed_request_path(settings)
    try:
        queued = path.stat()
    except FileNotFoundError:
        return None
    if now - queued.st_mtime > SPEED_REQUEST_TTL:
        if remove_expired:
            path.unlink(missing_ok=True)
        return None
    return {'slot': str(queued.st_mtime_ns), 'queued_at': storage.utc(queued.st_mtime),
            'expires_at': storage.utc(queued.st_mtime + SPEED_REQUEST_TTL)}


def queue_speed(settings):
    if not settings['speed']:
        raise ValueError('Configure [speed] before requesting a test')
    path = speed_request_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.touch(mode=0o600, exist_ok=False)
    except FileExistsError:
        print('A speed request is already queued. Check /v1/speed for details.')
        return False
    print('Speed test queued for the collector. Check /v1/speed for status and results.')
    return True


def cooldown_clears_before(settings, reason, last_speed, deadline):
    return (reason == 'speed_cooldown' and last_speed is not None
            and last_speed + settings['speed']['cooldown_s'] + settings['interval_s'] < deadline)


def hourly_window(settings, now):
    interval = settings['hourly_interval_s']
    phase = interval // 2 if settings['connection_medium'] == 'ethernet' else 0
    slot = int((now - phase) // interval)
    start = slot * interval + phase
    window = interval if settings['connection_medium'] == 'system' else interval // 2
    return str(slot), start, start + window


def defer_speed(settings, reason, now, last_speed, deadline):
    return now + settings['interval_s'] < deadline and (
        reason == 'speed_transfer_busy' or cooldown_clears_before(settings, reason, last_speed, deadline))


def reserve_speed(stack, settings, db, now, last_speed, network_ready, speed_path_blocker):
    reason = speed_block_reason(settings, db, now, last_speed)
    if reason:
        return reason
    if not network_ready:
        return 'outside_configured_subnet'
    if speed_path_blocker:
        return speed_path_blocker
    try:
        stack.enter_context(collector_lock(SPEED_LOCK))
    except BlockingIOError:
        return 'speed_transfer_busy'
    except OSError as error:
        if error.errno == 13 and os.name == 'nt':
            return 'speed_transfer_busy'
        return 'speed_lock_unavailable'
    return None


def speed_path_reason(settings, routes=None, resolver=None):
    speed = settings['speed']
    if not speed or speed['provider'] != 'cloudflare':
        return None
    interface = settings['interface']
    if probes.carrier(interface)['result'] != 'pass':
        return 'carrier_not_ready'
    routes = routes or telemetry.RouteInspector(interface)
    if not routes.gateway():
        return 'routed_path_required'
    server = resolver.server if resolver else settings['dns_server']
    if not server:
        servers, _ = network_check._network_manager(interface)
        server = next(iter(servers), None)
    if not server:
        return 'dns_not_configured'
    if not routes.lookup(server):
        return 'dns_no_interface_route'
    return None


def run_reserved(stack, job, *args):
    with stack:
        return job(*args)


def run_baseline(settings, window, reason, context, resolver, routes):
    if window['kind'] == 'daily_snapshot':
        started = time.time()
        checks = round_checks(settings, None, resolver=resolver, routes=routes)
        observed_at = storage.utc(started)
        evidence = {**context, 'observed_at': observed_at, 'checks': checks} if context is not None else None
        completed, snapshot = run_diagnostic(settings, 'baseline_snapshot', (), reason, [], evidence, resolver, routes)
        snapshot.update(observed_at=observed_at, checks=checks)
        return completed, snapshot
    with closing(storage.connect(settings['database'], read_only=True)) as reader:
        report = baselines.evaluate(reader, settings, window)
        if window['kind'] == 'daily':
            row = reader.execute("SELECT payload FROM diagnostics WHERE kind='baseline_snapshot' AND slot=?",
                                 (window['slot'],)).fetchone()
            transfer = reader.execute("SELECT payload FROM diagnostics WHERE kind='daily_speed' AND slot=?",
                                      (window['slot'],)).fetchone()
    if window['kind'] == 'daily':
        diagnostics = json.loads(row['payload']) if row and row['payload'] else {
            'speed': None, 'speed_context': None, 'speed_skip_reason': 'baseline_snapshot_missed'}
        report['snapshot'] = ({key: diagnostics[key] for key in ('observed_at', 'checks', 'program_checks')}
                              if 'observed_at' in diagnostics else {'state': 'missed'})
        if transfer and transfer['payload']:
            diagnostics = json.loads(transfer['payload'])
    else:
        _, diagnostics = run_diagnostic(settings, 'baseline_speed', (), reason, [], context, resolver, routes)
    report.update({key: diagnostics[key] for key in ('speed', 'speed_context', 'speed_skip_reason')})
    return time.time(), report


def baseline_work(db, settings, now):
    daily = baselines.daily_window(settings, now, include_open=True)
    if settings['baseline_capture'] and daily and now < daily['end'] and not storage.has_diagnostic(db, 'baseline_snapshot', daily['slot']):
        return {**daily, 'kind': 'daily_snapshot'}
    manual = baselines.queued(settings)
    if manual and manual['end'] <= now:
        if not storage.has_diagnostic(db, 'baseline', manual['slot']):
            return manual
        baselines.request_path(settings).unlink(missing_ok=True)
    if settings['baseline_capture'] and daily and now >= daily['end'] and not storage.has_diagnostic(db, 'baseline', daily['slot']):
        return daily
    return None


def scheduled_diagnostics(db, settings, now):
    interval = settings['interval_s']
    hourly_slot, hourly_start, hourly_end = hourly_window(settings, now)
    daily = baselines.daily_window(settings, now, include_open=True)
    window = baseline_work(db, settings, now)
    choices = []
    if window and window['kind'] == 'daily_snapshot':
        choices.append(('baseline_snapshot', window['slot'], False, window, None))
    current_hour = now < min(hourly_end, hourly_start + max(120, interval * 3))
    if (current_hour or settings['connection_medium'] == 'system') and (settings['hourly_checks'] or settings['hourly_speed']):
        aborted = db.execute("SELECT 1 FROM diagnostics WHERE kind='hourly_aborted' AND slot GLOB ? LIMIT 1",
                             (hourly_slot + ':*',)).fetchone()
        if not aborted:
            choices.append(('hourly', hourly_slot, False, None, None))
    if daily and now < daily['end'] and daily['speed']:
        # Profiles upgraded during the window already stored this transfer with the snapshot.
        legacy = db.execute("SELECT run_speed FROM diagnostics WHERE kind='baseline_snapshot' AND slot=?",
                            (daily['slot'],)).fetchone()
        if not legacy or not legacy[0]:
            choices.append(('daily_speed', daily['slot'], True, None, daily['end']))
    if settings['hourly_speed'] and now < hourly_end:
        legacy = db.execute("SELECT run_speed FROM diagnostics WHERE kind='hourly' AND slot=?",
                            (hourly_slot,)).fetchone()
        if legacy and not legacy[0]:
            # Phase changes retain previous slot IDs and respect recent legacy attempts.
            old_attempt = db.execute("SELECT 1 FROM diagnostics WHERE kind='hourly' AND run_speed=1 "
                                     "AND started_at>=? LIMIT 1", (hourly_start,)).fetchone()
            if not old_attempt:
                choices.append(('hourly_speed', hourly_slot, True, None, hourly_end))
    if window and window['kind'] != 'daily_snapshot':
        choices.append(('baseline', window['slot'], window['speed'] and window['kind'] != 'daily',
                        window, None))
    return choices


def wan_latency_evidence(db, settings, wan_targets, checks, streaks, observed):
    paths = {}
    for name in wan_targets & checks.keys():
        reading = checks[name]
        route = baselines.route_key(reading)
        if reading['result'] == 'pass' and reading['latency_ms'] is not None and route[0]:
            paths[name] = route
        else:
            streaks.pop(name, None)
    thresholds = baselines.wan_thresholds(db, settings, paths) if paths else {}
    confirmed = {}
    for name, path in paths.items():
        threshold = thresholds.get(name)
        latency = checks[name]['latency_ms']
        if threshold is None or latency <= threshold['threshold_ms']:
            streaks.pop(name, None)
            continue
        reference = {**threshold, 'destination_ipv4': path[0], 'next_hop': path[1]}
        previous_reference, previous_readings = streaks.get(name, (None, ()))
        readings = list(previous_readings[-2:]) if previous_reference == reference else []
        readings.append({'observed_at': storage.utc(observed), 'latency_ms': latency})
        streaks[name] = reference, readings
        if len(readings) == 3:
            confirmed[name] = {**reference, 'readings': readings}
    return confirmed


def due_endpoints(endpoints, intervals, deadlines, now):
    due = []
    for endpoint in endpoints:
        name = endpoint['name']
        deadline = deadlines.get(name, now)
        if now >= deadline:
            interval = intervals[name]
            deadlines[name] = deadline + (int((now - deadline) // interval) + 1) * interval
            due.append(endpoint)
    return due


def collect(settings):
    path = settings['database']
    interval = settings['interval_s']
    targets = settings['collection_targets']
    endpoint_options = {target['name']: target for target in targets}
    exempt_targets = tuple(target['name'] for target in settings['endpoints'] if not target.get('incident_on_failure', True))
    hourly_targets = {target['name'] for target in targets if settings['hourly_checks'] and 'hourly_url' in target}
    regular_targets = targets if settings['regular_checks'] else ()
    disabled = {target['name'] for target in settings['endpoints']}
    wan_targets = {name for name, target in endpoint_options.items() if target['role'] == 'uplink' and 'ping' in target}
    hourly_policy = settings['failure_confirmations'], settings['recovery_confirmations']
    automatic = settings['speed'] and settings['speed']['automatic']
    retention_days = settings['raw_retention_days']
    with collector_lock(path):
        storage.initialize(path, exempt_targets, interval, {telemetry.link_key(settings), *(target['name'] for target in regular_targets)},
                           hourly_targets=hourly_targets, disabled_targets=disabled, speed_enabled=bool(settings['speed']))
        with closing(storage.connect(path)) as db, ThreadPoolExecutor(max_workers=8) as probes_pool, \
                ThreadPoolExecutor(max_workers=1) as diagnostics_pool:
            deadline = time.monotonic()
            missed = 0
            starting = True
            recorded_at = storage.latest_sample_time(db)
            clock_wait = False
            previous = None
            pending = None
            network_identity = None
            recent_samples = deque(maxlen=3)
            connection = telemetry.ConnectionSampler(settings)
            key = telemetry.link_key(settings)
            resolver = Resolver(settings['dns_server'], settings['interface']) if settings['dns_server'] else None
            interface = settings['interface']
            routes = telemetry.RouteInspector(interface) if interface else None
            deadlines = {}
            intervals = {item['name']: item.get('interval_s', interval) for item in regular_targets}
            intervals[key] = interval
            wan_streaks = {}
            last_speed = storage.last_speed(db)
            last_prune = float('-inf')
            print(f'Collecting into {path} every {interval} s', flush=True)
            while True:
                time.sleep(max(0, deadline - time.monotonic()))
                monotonic = time.monotonic()
                observed = time.time()
                late = max(0, int((monotonic - deadline) // interval))
                tick_at = deadline + late * interval
                deadline += (late + 1) * interval
                missed += late
                if recorded_at is not None and observed <= recorded_at:
                    if not clock_wait:
                        print('Waiting for the wall clock to move beyond the last recorded sample.', flush=True)
                    clock_wait = True
                    continue
                if clock_wait:
                    print('Wall clock recovered; resuming collection.', flush=True)
                    clock_wait = False
                if previous and abs((observed - previous[0]) - (monotonic - previous[1])) > interval:
                    missed = max(1, missed)
                previous = observed, monotonic
                addresses = tuple(telemetry.interface_ipv4(interface)) if telemetry.configured_subnets(settings) else ()
                network_ready = telemetry.in_configured_subnet(settings, addresses)
                current_network = network_ready, addresses
                changed_network = current_network != network_identity
                network_identity = current_network
                if changed_network:
                    deadlines.clear()
                    if routes:
                        routes.reset()
                    if resolver:
                        resolver = Resolver(settings['dns_server'], interface)
                due = due_endpoints(regular_targets, intervals, deadlines, tick_at)
                checks = round_checks(settings, probes_pool, due, resolver, network_ready, routes)
                for name, reading in checks.items():
                    if name in endpoint_options:
                        target = endpoint_options[name]
                        reading['incident_on_failure'] = target.get('incident_on_failure', True)
                        if 'label' in target:
                            reading['label'] = target['label']
                connection_state = connection.capture(monotonic, storage.utc(observed),
                                                      checks.get(key, {}).get('result'), reset=bool(missed) or changed_network)
                connection_state['capture_state'] = 'active' if network_ready else 'standby'
                if missed or changed_network or not network_ready:
                    recent_samples.clear()
                    wan_streaks.clear()
                if network_ready:
                    recent_samples.append((observed, checks))
                latency_evidence = wan_latency_evidence(db, settings, wan_targets, checks, wan_streaks, observed)
                sample = {'checks': checks, 'missed_rounds': missed, 'slow_endpoints': sorted(latency_evidence),
                          'wan_latency': latency_evidence,
                          'connection': connection_state,
                          'configuration_id': settings['configuration_id']}
                with db:
                    storage.add_sample(db, observed, sample, settings['failure_confirmations'],
                                       settings['recovery_confirmations'], intervals, cadence=interval, starting=starting)
                    if pending and pending[1].done():
                        completed_at, payload = pending[1].result()
                        storage.finish_diagnostic(db, pending[0], completed_at, payload,
                                                  (settings['speed'] or {}).get('confirmations', 2),
                                                  hourly_policy=hourly_policy)
                        pending = None
                    if retention_days and monotonic - last_prune >= 60:
                        storage.prune(db, observed - retention_days * 86400)
                        last_prune = monotonic
                starting = False
                recorded_at = observed
                if pending is None:
                    now = time.time()
                    choices = scheduled_diagnostics(db, settings, now)
                    if queued := queued_speed(settings, now, remove_expired=True) if settings['speed'] else None:
                        choices.append(('manual', queued['slot'], True, None, None))
                    if automatic and (latency_evidence or storage.monitoring_speed(db)):
                        choices.append(('triggered', str(int(now * 1000)), True, None, None))
                    path_blocker = None
                    checked_path = False
                    for kind, slot, wants_speed, work, expires in choices:
                        if storage.has_diagnostic(db, kind, slot):
                            if kind == 'manual':
                                speed_request_path(settings).unlink(missing_ok=True)
                            continue
                        with ExitStack() as lock:
                            reason = 'hourly_speed_separate' if kind == 'hourly' and settings['hourly_speed'] else (
                                'hourly_speed_disabled' if kind == 'hourly' else
                                'daily_speed_separate' if kind == 'baseline_snapshot' and settings['baseline_speed'] else
                                'baseline_speed_disabled' if kind == 'baseline_snapshot' else 'passive_baseline')
                            if wants_speed:
                                if not checked_path:
                                    path_blocker = speed_path_reason(settings, routes, resolver)
                                    checked_path = True
                                reason = reserve_speed(lock, settings, db, now, last_speed, network_ready, path_blocker)
                                retry = reason in ('speed_transfer_busy', 'speed_cooldown')
                                if expires and defer_speed(settings, reason, now, last_speed, expires):
                                    continue
                                if reason and (kind in ('manual', 'triggered') or (retry and expires is None)):
                                    continue
                            run_speed = wants_speed and reason is None
                            with db:
                                identifier = storage.begin_diagnostic(db, kind, slot, now, run_speed)
                            if identifier is None:
                                continue
                            context = {'observed_at': storage.utc(observed), 'checks': checks,
                                       'connection': connection_state} if run_speed else None
                            triggers = sorted(latency_evidence) if kind == 'triggered' else []
                            if triggers:
                                context['wan_latency'] = latency_evidence
                            if kind == 'manual':
                                speed_request_path(settings).unlink(missing_ok=True)
                            samples = tuple(recent_samples) if kind == 'hourly' else ()
                            job, args = (run_baseline, (settings, work, reason, context, resolver, routes)) if work else (
                                run_diagnostic, (settings, kind, samples, reason, triggers, context, resolver, routes))
                            pending = identifier, diagnostics_pool.submit(run_reserved, lock.pop_all(), job, *args)
                            if run_speed:
                                last_speed = now
                                if triggers:
                                    wan_streaks.clear()
                            break
                missed = 0
                finished = time.monotonic()
                if finished >= deadline:
                    missed = int((finished - deadline) // interval) + 1
                    deadline += missed * interval


def next_hourly_start(settings, now):
    _, start, _ = hourly_window(settings, now)
    return start + settings['hourly_interval_s']


def next_daily_start(settings, now):
    at = datetime.fromtimestamp(now)
    start = at.replace(hour=settings['baseline_hour'], minute=0, second=0, microsecond=0)
    return (start + timedelta(days=1) if start <= at else start).timestamp()


def speed_status(db, now, settings, limit):
    speed = settings['speed']
    attempts = storage.speed_attempts_since(db, now - 86400) if speed else 0
    blocked = speed_block_reason(settings, db, now, storage.last_speed(db))
    if not blocked:
        blocked = speed_path_reason(settings) if telemetry.in_configured_subnet(settings) else 'outside_configured_subnet'
    schedules = {'hourly': bool(speed and settings['hourly_speed']),
                 'daily_baseline': bool(speed and settings['baseline_speed'])}
    outcomes = {}
    for schedule, kind, legacy_kind in (('hourly', 'hourly_speed', 'hourly'),
                                         ('daily_baseline', 'daily_speed', 'baseline_snapshot')):
        latest = db.execute("SELECT kind,started_at,completed_at,payload FROM diagnostics "
                            "WHERE kind=? OR (kind=? AND run_speed=1) ORDER BY started_at DESC,id DESC LIMIT 1",
                            (kind, legacy_kind)).fetchone()
        if latest:
            data = json.loads(latest['payload']) if latest['payload'] else {}
            reading = data.get('speed') or {}
            outcomes[schedule] = {'at': storage.utc(latest['started_at']),
                                  'result': reading.get('result') or ('skipped' if latest['completed_at'] else 'pending'),
                                  'reason': reading.get('reason') or data.get('speed_skip_reason')}
        else:
            outcomes[schedule] = None
    return {'enabled': speed is not None, 'connection': telemetry.identity(settings),
            'peer': urlsplit(speed['url']).hostname if speed else None,
            'configured_bytes': speed['bytes'] if speed else None,
            'upload_peer': urlsplit(speed['upload_url']).hostname if speed and 'upload_url' in speed else None,
            'configured_upload_bytes': speed.get('upload_bytes') if speed else None,
            'automatic': speed['automatic'] if speed else False,
            'scheduled': schedules, 'last_scheduled': outcomes,
            'next_scheduled': {'hourly': storage.utc(next_hourly_start(settings, now)) if schedules['hourly'] else None,
                               'daily_baseline': storage.utc(next_daily_start(settings, now)) if schedules['daily_baseline'] else None},
            'next_hourly_check': storage.utc(next_hourly_start(settings, now)) if settings['hourly_checks'] else None,
            'block_reason': blocked, 'queued': queued_speed(settings, now) if speed else None,
            'budget': {'used': attempts, 'limit': speed['max_tests_per_day'], 'window_s': 86400} if speed else None,
            'tests': storage.diagnostics(db, limit, speed_only=True)}


def profile_key(settings):
    return settings['interface'] or 'system'


def profile_status(db, now, settings):
    status = storage.status(db, now, settings['interval_s'] * 3, settings['endpoints'], settings['configuration_id'])
    active = {target['name'] for target in settings.get('collection_targets', settings['endpoints'])}
    if not settings.get('regular_checks', True):
        active.clear()
    for endpoint in settings['endpoints']:
        if endpoint['name'] not in active:
            status[STATUS_ROLES[endpoint['role']]][endpoint['name']].update(
                result='skipped', reason='check_disabled', stale=True)
        status[STATUS_ROLES[endpoint['role']]][endpoint['name']].setdefault(
            'destination', target_details.display_destination(endpoint.get('ping') or endpoint['url']))
    latest = status['latest'] or {}
    status['connection'] = latest.get('connection') or telemetry.identity(settings)
    if not status['stale'] and status['connection'].get('capture_state') == 'standby':
        status['status'] = 'standby'
    if settings['speed']:
        status['speed_budget'] = {'window_s': 86400, 'used': storage.speed_attempts_since(db, now - 86400),
                                  'limit': settings['speed']['max_tests_per_day']}
    return status


def connection_overview(profiles, now):
    connections = {}
    for key, settings in profiles.items():
        try:
            with closing(storage.connect(settings['database'], read_only=True)) as db:
                status = profile_status(db, now, settings)
        except sqlite3.OperationalError:
            status = {'connection': telemetry.identity(settings), 'status': 'unavailable', 'stale': True, 'latest': None}
        connections[key] = {field: status[field] for field in ('connection', 'status', 'stale')}
        connections[key]['last_sample_at'] = status['latest']['observed_at'] if status['latest'] else None
    return {'profiles': connections}


def paths_overview(profiles, now):
    grouped = {}
    for key, settings in profiles.items():
        try:
            with closing(storage.connect(settings['database'], read_only=True)) as db:
                status = profile_status(db, now, settings)
        except sqlite3.OperationalError:
            status = {'status': 'unavailable'}
        for endpoint in settings['endpoints']:
            name = endpoint['name']
            target = endpoint.get('ping') or endpoint['url']
            # Each interface gateway is its own target even though the selector has the same spelling.
            group_key = name, target if target != '@gateway' else key
            destination = target_details.display_destination(target)
            group = grouped.setdefault(group_key, {'name': name, 'label': endpoint.get('label', name),
                                                   'destination': destination, 'paths': {}})
            reading = status.get(STATUS_ROLES[endpoint['role']], {}).get(name, {})
            group['paths'][key] = {'connection': telemetry.identity(settings)['name'], 'profile_status': status['status'],
                                   'result': reading.get('result', 'unavailable'), 'reason': reading.get('reason'),
                                   'observed_at': reading.get('observed_at'), 'stale': reading.get('stale', True) or status.get('stale', True),
                                   'destination': destination, 'destination_ipv4': target_details.destination_ipv4(reading),
                                   'route': reading.get('route'), 'incident_on_failure': endpoint.get('incident_on_failure', True)}
    for group in grouped.values():
        readings = list(group['paths'].values())
        passed = sum(not path['stale'] and path['result'] == 'pass' for path in readings)
        failed = sum(not path['stale'] and path['result'] == 'fail' for path in readings)
        blocked = any(not path['stale'] and path['reason'] == 'upstream_path_unverified' for path in readings)
        if passed == len(readings):
            state = 'reachable_all_paths'
        elif passed:
            state = 'reachable_degraded' if failed or blocked else 'reachable_partial'
        elif failed == len(readings):
            state = 'unreachable_all_paths'
        else:
            state = 'unverified'
        group['state'] = state
    return {'targets': list(grouped.values())}


def api_handler(settings, included=(), console=None):
    default_profiles = {profile_key(item): item for item in (settings, *included)}
    if len(default_profiles) != 1 + len(included):
        raise ValueError('Each served profile must use a distinct interface')
    if len({item['database'] for item in default_profiles.values()}) != len(default_profiles):
        raise ValueError('Each served profile must use a separate SQLite database')

    class Handler(BaseHTTPRequestHandler):
        timeout = 5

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
            if console and (route == '/admin' or route.startswith('/admin/')):
                try:
                    query = parse_qs(request.query, max_num_fields=8)
                except ValueError:
                    self.send_payload(400, {'error': 'Invalid query'})
                    return
                console.handle(self, route, 'GET', query)
                return
            profiles = console.profiles if console else default_profiles
            if route == '/v1/connections':
                self.send_payload(200, connection_overview(profiles, time.time()))
                return
            if route == '/v1/paths':
                self.send_payload(200, paths_overview(profiles, time.time()))
                return
            readers = {'/v1/samples': storage.samples, '/v1/incidents': storage.incidents,
                       '/v1/diagnostics': storage.diagnostics, '/v1/baselines': storage.diagnostics,
                       '/v1/gaps': storage.gaps}
            views = {'/v1/summary': insights.recent_summary, '/v1/baseline-comparison': insights.baseline_comparison,
                     '/v1/neighbors': insights.recent_neighbors}
            segments = route.strip('/').split('/')
            dashboard = segments[2] if len(segments) == 3 and segments[:2] == ['v1', 'dashboard'] else None
            if dashboard == 'profiles':
                roles = console.roles.roles if console and console.roles else {}
                overview = connection_overview(profiles, time.time())['profiles']
                self.send_payload(200, dashboard_history.profiles(overview, profiles, roles))
                return
            dashboard = dashboard if dashboard in ('targets', *dashboard_history.HISTORY) else None
            report = len(segments) == 4 and segments[:2] == ['v1', 'incidents'] and segments[3] == 'report'
            if (route not in ('/v1/status', '/v1/speed', '/v1/baseline-status') and route not in readers
                    and route not in views and not report and dashboard is None):
                self.send_payload(404, {'error': 'not_found'})
                return
            try:
                parameters = parse_qs(request.query, keep_blank_values=True, max_num_fields=8)
            except ValueError:
                self.send_payload(400, {'error': 'invalid_query'})
                return
            selected = parameters.get('profile', [profile_key(settings)])
            if len(selected) != 1 or selected[0] not in profiles:
                self.send_payload(404, {'error': 'unknown_profile'})
                return
            profile = profiles[selected[0]]
            if dashboard is not None:
                self.dashboard(dashboard, profile, parameters)
                return
            try:
                if route in readers or route == '/v1/speed':
                    limits = parameters.get('limit', ['12' if route == '/v1/speed' else '60'])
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
                with closing(storage.connect(profile['database'], read_only=True)) as db:
                    if route == '/v1/status':
                        payload = profile_status(db, time.time(), profile)
                    elif route == '/v1/speed':
                        payload = speed_status(db, time.time(), profile, limit)
                    elif route == '/v1/baseline-status':
                        payload = {'queued': baselines.queued(profile), 'recent': storage.diagnostics(db, 3, baseline_only=True)}
                    elif route in views:
                        payload = views[route](db, time.time(), profile)
                    elif report:
                        incident = storage.incident_report(db, identifier)
                        if incident is None:
                            self.send_payload(404, {'error': 'incident_not_found'})
                        elif incident['status'] == 'open':
                            self.send_payload(409, {'error': 'incident_still_open'})
                        else:
                            self.send_payload(200, storage._report(incident), 'text/markdown')
                        return
                    else:
                        name = route.removeprefix('/v1/')
                        payload = {name: (storage.diagnostics(db, limit, baseline_only=True) if name == 'baselines'
                                          else readers[route](db, limit))}
            except sqlite3.OperationalError:
                self.send_payload(503, {'error': 'storage_unavailable'})
                return
            self.send_payload(200, payload)

        def dashboard(self, view, profile, parameters):
            now = time.time()
            try:
                query = dashboard_history.HistoryQuery.parse(parameters, now)
            except (ValueError, OverflowError) as exc:
                self.send_payload(400, {'error': 'invalid_dashboard_query', 'message': str(exc)})
                return
            try:
                with closing(storage.connect(profile['database'], read_only=True)) as db:
                    if view == 'targets':
                        payload = dashboard_history.targets(profile, profile_status(db, now, profile))
                    elif view == 'metrics':
                        payload = dashboard_history.metrics(db, query, profile)
                    else:
                        payload = dashboard_history.HISTORY[view](db, query)
            except sqlite3.OperationalError:
                if profile['database'].exists():
                    self.send_payload(503, {'error': 'storage_unavailable'})
                    return
                payload = dashboard_history.targets(profile, {}) if view == 'targets' else {'rows': []}
            self.send_payload(200, payload)

        def do_POST(self):
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 <= length <= admin_console.MAX_BODY:
                    raise ValueError
                data = self.rfile.read(length)
                if len(data) != length:
                    raise ValueError
            except (ValueError, TimeoutError):
                self.send_payload(400, {'error': 'Invalid request size'})
                return
            route = urlsplit(self.path).path
            if console and route.startswith('/admin/'):
                console.handle(self, route, 'POST', {}, data)
            else:
                self.send_payload(404, {'error': 'not_found'})

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, default=Path('config.toml'))
    subcommands = parser.add_subparsers(dest='command', required=True)
    subcommands.add_parser('collect')
    subcommands.add_parser('request-speed')
    subcommands.add_parser('admin-token', help='show the local console token at the terminal')
    announcement = subcommands.add_parser('announce-admin', help='answer admin discovery on one local IPv4 interface')
    announcement.add_argument('--interface', required=True)
    announcement.add_argument('--name', default=socket.gethostname())
    announcement.add_argument('--ssh-user', default=getpass.getuser())
    announcement.add_argument('--ssh-port', type=int, default=22)
    announcement.add_argument('--api-port', type=int, default=8766)
    check = subcommands.add_parser('network-check', help='read a link or test one destination on a selected interface')
    check.add_argument('--tcp-port', type=int, help='check one TCP port on a bare host instead of ping')
    check.add_argument('--expect-subnet', help='expected assigned IPv4 subnet in CIDR notation')
    check.add_argument('--expect-gateway', help='expected IPv4 default gateway')
    check.add_argument('--expect-vlan', type=int, help='expected LLDP-advertised port VLAN ID')
    check.add_argument('--expect-http-status', type=int, help='expected HTTP status for the URL, default 200')
    check.add_argument('target', nargs='?', help='IPv4 address, DNS name, or HTTP/HTTPS URL')
    trace = subcommands.add_parser('trace-path', help='actively trace one destination on a selected interface')
    trace.add_argument('target', help='IPv4 address or DNS name')
    for command in (check, trace):
        command.add_argument('--interface', required=True, help='Linux interface, for example eth0')
        command.add_argument('--dns-server', help='use this IPv4 DNS server on the selected interface')
        command.add_argument('--json', action='store_true', help='print the machine-readable report')
    wifi = subcommands.add_parser('wifi-survey', help='show Wi-Fi association and nearby access points as JSON')
    wifi.add_argument('--refresh', action='store_true', help='request a fresh Wi-Fi scan')
    devices = subcommands.add_parser('local-devices', help='show current IPv4 neighbors without probing them')
    neighbor = subcommands.add_parser('observe-neighbor', help='read the cached MAC for one IPv4 address as JSON')
    neighbor.add_argument('target', help='IPv4 address to look up in the local cache')
    dns = subcommands.add_parser('compare-dns', help='query exactly two named IPv4 resolvers on one interface')
    dns.add_argument('name', help='DNS name to look up')
    dns.add_argument('servers', nargs=2, metavar='SERVER', help='IPv4 DNS servers')
    throughput = subcommands.add_parser('lan-throughput', help='run a bounded TCP iperf3 test to one on-link peer')
    throughput.add_argument('target', help='on-link IPv4 iperf3 peer')
    throughput.add_argument('--port', type=int, default=5201)
    throughput.add_argument('--download', action='store_true', help='reverse the transfer direction')
    wan = subcommands.add_parser('wan-speed', help='run bounded HTTP download and upload tests over a routed interface')
    wan.add_argument('--download-url', required=True, help='URL that serves at least 2 MiB')
    wan.add_argument('--upload-url', required=True, help='URL that accepts a 1 MiB HTTP POST')
    wan.add_argument('--dns-server', help='use this IPv4 DNS server on the selected interface')
    for command in (wifi, devices, neighbor, dns, throughput, wan):
        command.add_argument('--interface', required=True)
    compare = subcommands.add_parser('compare-snapshots', help='compare two saved JSON checks or neighbor observations')
    compare.add_argument('before', type=Path)
    compare.add_argument('after', type=Path)
    baseline = subcommands.add_parser('request-baseline')
    baseline.add_argument('--minutes', type=int)
    baseline.add_argument('--fresh', action='store_true', help='collect the window starting now')
    baseline.add_argument('--speed', action='store_true', help='include one budgeted speed measurement')
    serve = subcommands.add_parser('serve')
    serve.add_argument('--port', type=int, default=8765)
    serve.add_argument('--include', type=Path, action='append', default=[], help='also expose this connection config')
    serve.add_argument('--admin', action='store_true', help='enable the authenticated desktop administration API')
    serve.add_argument('--manage-roles', action='store_true', help='manage the supervised Pi interface roles')
    options = parser.parse_args()
    try:
        if options.command == 'announce-admin':
            network_check._interface_files(options.interface)
            admin_connection.announce(lambda: telemetry.interface_ipv4_prefixes(options.interface), options.name,
                                      options.ssh_user, options.ssh_port, options.api_port)
            return
        if options.command in ('network-check', 'trace-path'):
            expect = {key: value for key, value in vars(options).items() if key.startswith('expect_')}
            report = network_check.run(options.interface, options.target, port=getattr(options, 'tcp_port', None),
                                       dns_server=options.dns_server, trace=options.command == 'trace-path', **expect)
            print(network_check.render(report, as_json=options.json))
            return
        field_commands = {
            'wifi-survey': field_tools.wifi_survey, 'local-devices': field_tools.local_devices,
            'observe-neighbor': field_tools.observe_neighbor,
            'compare-dns': field_tools.compare_dns, 'lan-throughput': field_tools.throughput,
            'wan-speed': field_tools.wan_speed,
            'compare-snapshots': field_tools.compare_snapshots,
        }
        if options.command in field_commands:
            arguments = {name: value for name, value in vars(options).items() if name not in ('command', 'config')}
            with ExitStack() as lock:
                if options.command == 'wan-speed':
                    try:
                        lock.enter_context(collector_lock(SPEED_LOCK))
                    except BlockingIOError as error:
                        raise ValueError('Another Sentry speed test is running. Try again after it completes.') from error
                result = field_commands[options.command](**arguments)
            print(json.dumps(result, indent=2, ensure_ascii=True))
            return
        settings = config.load(options.config)
        if options.command == 'collect':
            signal.signal(signal.SIGTERM, _stop)
            collect(settings)
        elif options.command == 'request-speed':
            queue_speed(settings)
        elif options.command == 'admin-token':
            print(admin_console.ensure_token(options.config))
        elif options.command == 'request-baseline':
            minutes = options.minutes if options.minutes is not None else settings['baseline_window_min']
            if not 10 <= minutes <= 60:
                raise ValueError('Baseline window must be 10–60 minutes')
            baselines.queue(settings, minutes, options.fresh, options.speed)
        else:
            included = [config.load(path) for path in options.include]
            if options.manage_roles and not options.admin:
                raise ValueError('--manage-roles requires --admin')
            console = admin_console.Console([options.config, *options.include], queue_speed,
                                          manage_roles=options.manage_roles) if options.admin else None
            handler = api_handler(settings, included, console)
            with ThreadingHTTPServer(('127.0.0.1', options.port), handler) as server:
                if console:
                    signal.signal(signal.SIGTERM, _stop)
                    console.start_dashboard(handler)
                    if console.roles and console.roles.setup_applied:
                        threading.Thread(
                            target=admin_connection.announce,
                            args=(lambda: telemetry.interface_ipv4_prefixes('wlan0'), socket.gethostname(),
                                  getpass.getuser(), 22, server.server_port),
                            kwargs={'active': lambda: console.roles.setup_applied}, daemon=True,
                            name='setup-wifi-discovery').start()
                try:
                    print(f'API listening at http://127.0.0.1:{server.server_port}/v1/status', flush=True)
                    server.serve_forever()
                finally:
                    if console:
                        console.close()
    except KeyboardInterrupt:
        return
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.exit(1, f'Sentry: {exc}\n')


def _stop(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == '__main__':
    main()
