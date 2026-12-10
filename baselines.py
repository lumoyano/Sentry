"""Daily and on-demand reference windows built from stored observations."""

import json
import math
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from statistics import median

from storage import utc
from telemetry import identity, link_key


def route_key(reading):
    route = reading.get('route') or {}
    return (route.get('destination_ipv4'), route.get('next_hop'))


def daily_window(settings, now, *, include_open=False):
    local = datetime.fromtimestamp(now)
    start = local.replace(hour=settings['baseline_hour'], minute=0, second=0, microsecond=0)
    end = start + timedelta(minutes=settings['baseline_window_min'])
    if now < (start if include_open else end).timestamp():
        return None
    return {'slot': f'window:{start.date().isoformat()}', 'kind': 'daily',
            'start': start.timestamp(), 'end': end.timestamp(), 'speed': settings['baseline_speed']}


def wan_thresholds(db, settings, paths):
    """Pick the most recent usable overnight reference for each observed WAN path."""
    thresholds = {}
    rows = db.execute(
        "SELECT id,payload FROM diagnostics WHERE kind='baseline' AND completed_at IS NOT NULL "
        "AND json_extract(payload,'$.valid_baseline')=1 AND json_extract(payload,'$.kind')='daily' "
        "AND json_extract(payload,'$.configuration_id')=? ORDER BY completed_at DESC,id DESC",
        (settings['configuration_id'],))
    for row in rows:
        summary = json.loads(row['payload'])['summary']
        for name, route in paths.items():
            if name in thresholds:
                continue
            entry = summary.get(name, {})
            for path in entry.get('paths', []):
                stats = path['stats_ms']
                minimum = math.ceil(entry['expected'] * max(.8, settings['baseline_min_coverage']))
                if (path['state'] == 'usable' and route == route_key(path) and stats['count'] >= minimum
                        and stats['p95'] is not None):
                    p95 = stats['p95']
                    thresholds[name] = {'baseline_id': row['id'], 'threshold_ms': round(max(2 * p95, p95 + 50), 3)}
                    break
        if len(thresholds) == len(paths):
            break
    return thresholds


def request_path(settings):
    db = settings['database']
    return db.with_suffix(db.suffix + '.baseline-request')


def queue(settings, minutes, fresh=False, speed=False):
    path = request_path(settings)
    if speed and not settings['speed']:
        raise ValueError('Configure [speed] before requesting a baseline speed test')
    path.parent.mkdir(parents=True, exist_ok=True)
    start = time.time()
    end = start + minutes * 60 if fresh else start
    request = {'slot': f'manual:{time.time_ns()}', 'kind': 'manual',
               'start': end - minutes * 60, 'end': end, 'speed': speed}
    try:
        with path.open('x', encoding='utf-8') as handle:
            handle.write(json.dumps(request))
    except FileExistsError:
        print('A baseline is already queued. Check /v1/baseline-status.')
        return False
    print(f"Baseline queued. Window {utc(request['start'])} to {utc(end)}.")
    return True


def queued(settings):
    try:
        return json.loads(request_path(settings).read_text(encoding='utf-8'))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def _stats(values):
    if not values:
        return {'count': 0, 'median': None, 'p95': None, 'min': None}
    values = sorted(values)
    return {'count': len(values), 'median': round(median(values), 3),
            'p95': values[math.ceil(len(values) * .95) - 1], 'min': values[0]}


def evaluate(db, settings, window):
    start, end = window['start'], window['end']
    scope = settings['configuration_id']
    slots = max(1, int((end - start) / settings['interval_s']))
    rows = db.execute('SELECT observed_at,payload FROM samples WHERE observed_at>=? AND observed_at<? '
                      'ORDER BY observed_at,id LIMIT ?', (start, end, slots + 20)).fetchall()
    endpoints = settings.get('collection_targets', settings['endpoints']) if settings.get('regular_checks', True) else ()
    intervals = {endpoint['name']: endpoint.get('interval_s', settings['interval_s']) for endpoint in endpoints}
    if settings['interface']:
        intervals[link_key(settings)] = settings['interval_s']
    readings = {name: defaultdict(list) for name in intervals}
    radio = {}
    coverage = 0
    for row in rows:
        payload = json.loads(row['payload'])
        if payload.get('configuration_id', scope) != scope:
            continue
        coverage += 1
        for name, reading in payload['checks'].items():
            if name in readings:
                readings[name][route_key(reading)].append(reading)
        connection = payload.get('connection') or {}
        if connection.get('wifi') and connection.get('metadata_observed_at'):
            radio[connection['metadata_observed_at']] = connection['wifi']

    expected_coverage = settings['baseline_min_coverage']
    enough_rounds = coverage >= math.ceil(slots * expected_coverage)
    summary = {}
    for name, groups in readings.items():
        expected = max(1, int((end - start) / intervals[name]))
        choices = []
        for key, items in groups.items():
            counts = Counter(item['result'] for item in items)
            latencies = _stats([item['latency_ms'] for item in items
                                if item['result'] == 'pass' and item['latency_ms'] is not None])
            attempted = counts['pass'] + counts['fail']
            state = ('insufficient' if not enough_rounds or attempted < math.ceil(expected * expected_coverage)
                     else 'degraded' if counts['fail'] else 'usable')
            choices.append({'route': {'destination_ipv4': key[0], 'next_hop': key[1]}, 'state': state,
                            'attempted': attempted, 'passed': counts['pass'], 'failed': counts['fail'],
                            'skipped': counts['skipped'], 'unavailable': counts['unavailable'], 'stats_ms': latencies,
                            'median_latency_ms': latencies['median']})
        choices.sort(key=lambda route: (route['state'] != 'usable', -route['attempted']))
        summary[name] = {'expected': expected, 'state': choices[0]['state'] if choices else 'missing',
                         'median_latency_ms': choices[0]['median_latency_ms'] if choices else None, 'paths': choices}
    state = ('missing' if not coverage else 'partial' if not enough_rounds else
             'usable' if summary and all(item['state'] == 'usable' for item in summary.values()) else 'degraded')
    return {'kind': window['kind'], 'from': utc(start), 'through': utc(end), 'state': state,
            'rounds': coverage, 'expected_rounds': slots, 'minimum_coverage': expected_coverage,
            'connection': identity(settings), 'summary': summary,
            'wifi': {key: _stats([value[key] for value in radio.values() if value.get(key) is not None])
                     for key in ('signal_dbm', 'rx_link_mbps', 'tx_link_mbps')},
            'valid_baseline': any(target['state'] == 'usable' for target in summary.values()),
            'configuration_id': scope}
